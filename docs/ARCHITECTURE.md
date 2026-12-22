# Arquitetura e Decisões de Projeto — `pfsense-mcp`

Documentação técnica detalhada do `pfsense-mcp` v1.0.0.

## 1. Fluxo de Execução

Cada chamada de tool executa o seguinte pipeline síncrono (serializado por `_ssh_lock` para evitar sobrecarga de leituras paralelas no `pfctl`):

1. **Validação de entrada (Pydantic):** parâmetros como `lines`, `server`, `log` e `pattern` são validados antes de qualquer composição de comando.
2. **Sanitização de parâmetros:** padrões `grep` passam por `guardrails.escape_grep_pattern()` (`[A-Za-z0-9 ._:/+@%=,*?-]`, máx. 200 chars); nomes de alias aceitam apenas `[A-Za-z0-9_-]`; leitura de arquivos aceita apenas caminhos exatos de `SAFE_FILE_PATHS`.
3. **Verificação em `guardrails.validate_command()`:**
   - Limite de 512 caracteres;
   - Checagem contra `FORBIDDEN_SUBSTRINGS` (deny-list);
   - Casamento exato (`fullmatch`) contra a allowlist `ALLOWED`.
4. **Execução SSH isolada (`ssh.py`):**
   - `subprocess.run(argv)` sem `shell=True`;
   - `BatchMode=yes`, `ConnectTimeout=5`, `StrictHostKeyChecking` (`accept-new` ou `yes`);
   - Separador `--` antes do alias SSH para impedir injeção de flags;
   - Timeout configurável (`PFSENSE_MCP_TIMEOUT`) e limite de saída (`PFSENSE_MCP_MAX_BYTES`).
5. **Auditoria append-only:** toda tentativa (sucesso, erro ou timeout) grava uma linha JSON em `PFSENSE_MCP_AUDIT_LOG`.
6. **Redação e parsing:** `config.xml` passa por `redactor.redact_config_xml()` antes do parsing tolerante (`lxml` com `recover=True`); demais comandos passam por parsers em `parsers.py`.

---

## 2. Envelope Padrão (`ToolResponse`)

Todas as tools de consulta devolvem o mesmo envelope JSON:

```json
{
  "host": "acme",
  "command_executed": "pfctl -sr -vv",
  "truncated": false,
  "duration_ms": 412,
  "result": []
}
```

- `host`: slug do firewall configurado.
- `command_executed`: comando exato rodado via SSH.
- `truncated`: indica se a saída atingiu `PFSENSE_MCP_MAX_BYTES`.
- `duration_ms`: latência da execução SSH.
- `result`: payload estruturado específico da tool.

---

## 3. Audit Log JSONL

Cada execução adiciona uma linha em `~/.local/state/pfsense-mcp/audit.jsonl` (ou no caminho configurado em `PFSENSE_MCP_AUDIT_LOG`):

```json
{"ts": "2026-12-21T14:20:05.123456+00:00", "ssh_alias": "pfsense-acme", "tool": "firewall_list_rules", "command": "pfctl -sr -vv", "exit_code": 0, "bytes_out": 18420, "truncated": false, "duration_ms": 412, "error": null}
```

---

## 4. Compatibilidade Multi-Versão (pfSense 2.5 / 2.6 / 2.7+ / Plus)

A versão real é detectada sob demanda via `cat /etc/version` e cacheada em memória (com fallback para o campo `pfsense_version` do YAML e, por fim, `2.7`).

- **pfSense ≥ 2.7:** logs gravados em texto puro → `firewall_search_log` executa `grep -E` direto.
- **pfSense ≤ 2.6:** logs circulares em formato `clog` → `firewall_search_log` executa `/usr/local/sbin/clog /var/log/<log>.log | grep -E` usando o caminho absoluto (já que sessões SSH não-interativas frequentemente não incluem `/usr/local/sbin` no `$PATH`).
- **Zero matches no `grep`:** exit code `1` sem `stderr` é tratado como lista vazia (`[]`) em vez de erro SSH.

---

## 5. Redação de Segredos (`redactor.py`)

Ao consultar `/cf/conf/config.xml` (`firewall_get_config_xml`) ou arquivos de pacotes (`firewall_read_file`), o redator aplica **duas camadas**:

1. **Por tag XML:** substitui por `[REDACTED]` tags sensíveis (incluindo buffers truncados):
   - Chaves privadas e TLS: `prv`, `tls`, `privatekey`, `wg_privatekey`, `sharedkey`, `passphrase`, `sshkey`
   - VPN / IPsec / HA: `pre-shared-key`, `presharedkey`, `syncpassword`, `ha_password`
   - Credenciais e hashes: `bcrypt-hash`, `md5-hash`, `nt-hash`, `password`, `passwordfld`, `auth_pass`, `authpass`, `proxy_pass`, `smtp_pass`, `bindpw`, `ldap_bindpw`, `radius_secret`, `client_secret`, `secret`
   - APIs e SNMP: `apikey`, `api_key`, `telegram_api`, `pushover_apikey`, `token`, `snmpcommunity`, `rocommunity`, `rwcommunity`, `trapstring`
2. **Por padrão de valor (texto livre):** mascara segredos mesmo fora das tags padrão (ex.: em `<descr>` de regras, notas de túnel, blocos customizados de HAProxy/FreeRADIUS ou `squid.conf`):
   - Blocos PEM (`-----BEGIN ... PRIVATE KEY-----`)
   - Headers `Authorization: Bearer/Basic`, tokens `Bearer` e JWTs
   - Tokens com prefixo conhecido (`ghp_`, `github_pat_`, `sk-`, `xoxb-`, `AIza`, `AKIA`)
   - URLs com credenciais (`scheme://user:pass@host`)
   - Pares `key=value` / `key: value` (`password`, `senha`, `secret`, `shared_secret`, `psk`, `api_key`, `token`, `bindpw`, `client_secret`)

---

## 6. Estrutura do Projeto

```text
pfsense-mcp/
├── pfsense_mcp/
│   ├── __init__.py      # Versão do pacote (1.1.0)
│   ├── __main__.py      # Entry point `python -m pfsense_mcp`
│   ├── config.py        # Loader single-client (CLIENT_CONFIG / PFSENSE_SSH_HOST)
│   ├── guardrails.py    # Allowlist, deny-list, validação de grep e paths seguros
│   ├── models.py        # Modelos Pydantic de resposta
│   ├── parsers.py       # Parsers tolerantes (pfctl, ifconfig/CARP, swanctl, wg, dhcpd, arp, sockstat, OpenVPN)
│   ├── redactor.py      # Redação em duas camadas (tags XML + padrões em texto livre)
│   ├── server.py        # MCPServer (SDK v2) com 28 tools read-only
│   └── ssh.py           # Executor SSH (BatchMode, lock, timeout, cap, audit JSONL)
├── clients/
│   └── example.yaml     # Template de configuração por firewall
├── docs/
│   └── ARCHITECTURE.md  # Esta documentação
├── tests/
│   ├── fixtures/        # Saídas sintéticas sanitizadas (RFC 5737 / RFC 1918)
│   └── test_*.py        # Suíte de testes unitários e de contrato de segurança
├── Dockerfile
├── pyproject.toml
└── README.md
```

---

## 7. Troubleshooting

| Sintoma | Causa provável | Solução |
|---|---|---|
| `PFSENSE_MCP_READONLY=1 não está definida` | Flag de segurança ausente no ambiente | Definir `PFSENSE_MCP_READONLY=1` |
| `CommandRejected: Comando fora do allowlist` | Comando não previsto pela política read-only | Comportamento esperado; apenas comandos auditados passam |
| `truncated: true` na resposta | Saída maior que `PFSENSE_MCP_MAX_BYTES` | Aumentar `PFSENSE_MCP_MAX_BYTES` ou aplicar filtro (`interface`, `filter`, `xpath`) |
| `Timeout (15s) executando...` | Firewall lento ou link congestionado | Aumentar `PFSENSE_MCP_TIMEOUT` |
| `Permission denied (publickey)` | Chave SSH ausente ou alias incorreto | Testar `ssh <alias> uname -a` manualmente |
