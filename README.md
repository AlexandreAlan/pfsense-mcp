# pfsense-mcp

[![CI](https://github.com/AlexandreAlan/pfsense-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexandreAlan/pfsense-mcp/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![MCP SDK v2](https://img.shields.io/badge/MCP-SDK%20v2-8b5cf6.svg)](https://modelcontextprotocol.io)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Read-only MCP (Model Context Protocol) server para diagnóstico e auditoria de firewalls pfSense via SSH.**

Permite que assistentes de IA (Claude Desktop, Cursor, Antigravity, Gemini CLI, etc.) consultem regras de firewall com contadores reais, NAT, tabela de estados, aliases (inclusive de porta), VPN, DHCP, ARP, rotas, CPU/IRQ, logs e configurações de pacotes — **sem nenhum caminho de escrita no código**, com allowlist rígida, redação automática de segredos do `config.xml` e audit log JSONL.

---

## Arquitetura

```mermaid
flowchart LR
    Client["MCP Client (Claude / Cursor / CLI)"]
    Server["pfsense-mcp (1 processo = 1 firewall)"]
    Guard["guardrails.py (allowlist + deny-list)"]
    SSH["ssh.py (OpenSSH BatchMode + lock + timeout)"]
    Redact["redactor.py (scrub de segredos XML)"]
    Parse["parsers.py (JSON estruturado)"]
    FW["pfSense (CE 2.5 / 2.6 / 2.7+ / Plus)"]
    Audit[("audit.jsonl (append-only)")]

    Client <-->|stdio / JSON-RPC| Server
    Server --> Guard --> SSH --> FW
    SSH --> Audit
    FW --> Redact --> Parse --> Server
```

### Princípios de projeto
- **1 processo = 1 firewall:** não existe parâmetro `host` nas tools — o alvo é fixado na inicialização (`CLIENT_CONFIG` ou `PFSENSE_SSH_HOST`), impedindo que uma sessão pivote por engano para outro firewall.
- **Somente leitura por design:** zero comandos de escrita, reload ou reinício no código; todas as 25 tools expõem MCP annotations `read_only_hint=True` e `destructive_hint=False`.
- **Saída estruturada, não texto cru:** parsers tolerantes (*forgiving*) devolvem JSON tipado com Pydantic para reduzir alucinação do LLM.
- **Multi-versão automático:** detecta `/etc/version` no firewall para alternar entre logs texto puro (`grep`, pfSense ≥ 2.7) e `clog` (`/usr/local/sbin/clog`, pfSense ≤ 2.6).

---

## Modelo de Segurança (5 camadas)

1. **Flag obrigatória de read-only:** `PFSENSE_MCP_READONLY=1` é exigida no boot (`assert_readonly_env()`). Sem ela o servidor aborta.
2. **Deny-list explícita:** bloqueia `pfctl -F/-d/-e`, `/etc/rc.*`, `pfSsh.php`, `reboot`, `shutdown`, redirecionamentos (`>`, `>>`), pipes para shell (`| sh`, `| bash`), `;`, `&&`, `` ` ``, `$(` e quebras de linha.
3. **Allowlist hard-coded (`fullmatch`):** todo comando SSH precisa casar exatamente com uma regex em [`guardrails.py`](pfsense_mcp/guardrails.py), travada por testes em [`tests/test_guardrails.py`](tests/test_guardrails.py).
4. **Sem shell e sem credenciais no projeto:** `subprocess.run(argv)` sem `shell=True`, `BatchMode=yes`, `StrictHostKeyChecking` configurável e autenticação 100% delegada ao `~/.ssh/config`.
5. **Redação automática de segredos no `config.xml`:** [`redactor.py`](pfsense_mcp/redactor.py) substitui `<prv>`, `<tls>`, `<pre-shared-key>`, `<privatekey>`, `<bcrypt-hash>`, `<password>`, `<radius_secret>`, `<apikey>`, `<rocommunity>`, etc. por `[REDACTED]` antes de devolver qualquer trecho XML ao LLM (inclusive em respostas truncadas).

---

## As 25 Tools

| Categoria | Tool | O que consulta | Comando(s) |
|---|---|---|---|
| **Inventário** | `list_services` | Identidade do firewall e serviços habilitados | Lê YAML / env |
| | `firewall_system_info` | Status do `pf`, versão do kernel e uptime | `pfctl -si`, `uname -a`, `uptime` |
| | `firewall_list_packages` | Pacotes instalados | `pkg info` |
| | `firewall_list_interfaces` | Interfaces, IPs v4/v6, MAC, MTU e status | `ifconfig` |
| **Regras & NAT** | `firewall_list_rules` | Regras ativas + contadores (`evaluations/packets/bytes/states`) | `pfctl -sr -vv` |
| | `firewall_list_nat` | Port forwards (`rdr`) e outbound NAT | `pfctl -sn` |
| | `firewall_list_aliases` | Nomes das tables de IP/rede | `pfctl -sT` |
| | `firewall_get_alias` | Membros de uma table específica | `pfctl -t <nome> -T show` |
| | `firewall_list_config_aliases` | Todos os aliases do `config.xml` (inclui aliases de **porta**) | `cat /cf/conf/config.xml` |
| | `firewall_anchors` | Sub-rulesets ativos (pfBlockerNG, squid, OpenVPN...) | `pfctl -sA` |
| | `firewall_get_config_xml` | Trecho do `config.xml` por XPath (com segredos mascarados) | `cat /cf/conf/config.xml` |
| **Tráfego & Rede** | `firewall_list_states` | Tabela de estados ativos, com filtro server-side | `pfctl -ss [\| grep -E]` |
| | `firewall_routes` | Tabela de roteamento IPv4 | `netstat -rn -f inet` |
| | `firewall_arp` | Mapeamento IP → MAC na rede local | `arp -an` |
| | `firewall_listening_ports` | Portas abertas e processos em escuta | `sockstat -4 -l` |
| | `firewall_dhcp_leases` | Leases DHCP ativas (filtro por IP/MAC/hostname) | `cat /var/dhcpd/var/db/dhcpd.leases` |
| | `firewall_queues` | Filas e drops do Traffic Shaper | `pfctl -sq` |
| | `firewall_vpn_status` | Clientes OpenVPN conectados (CN, IPs, rx/tx, tempo online) | `cat /var/etc/openvpn/serverN.status` |
| **Recursos** | `firewall_top` | Consumo real de CPU (threads + kernel), modelo/cores e IRQs | `top -bSHd 2 -s 1 N`, `sysctl`, `vmstat -i` |
| | `firewall_disk` | Uso de disco e memória RAM | `df -h`, `vmstat`, `sysctl -n hw.physmem` |
| | `firewall_services` | Status de serviços (`running`/`stopped` + PIDs) | `ps -axo pid,stat,time,command` |
| **Logs** | `firewall_tail_log` | Últimas N linhas (`filter`, `system`, `dhcpd`, `resolver`, `gateways`, `openvpn`) | `tail -n N /var/log/<log>.log` |
| | `firewall_search_log` | Busca regex multi-versão (`grep` no 2.7+, `clog \| grep` no ≤ 2.6) | `grep -E` / `clog \| grep -E` |
| | `firewall_squidguard_log` | Log de decisões de ACL do squidGuard | `tail`/`grep` em `/var/squidGuard/log/block.log` |
| **Configs** | `firewall_read_file` | Lê arquivos de pacotes em lista fixa (`squid.conf`, `squidGuard.conf`, `snort.conf`, `crontab`, `clamd.conf`, `c-icap.conf`) | `cat <SAFE_FILE_PATH>` |

---

## Instalação Rápida

### 1. Pré-requisitos no pfSense e SSH

Configure um alias em `~/.ssh/config` usando autenticação apenas por chave:

```sshconfig
Host pfsense-acme
    HostName 198.51.100.10
    Port 22
    User mcp-ro
    IdentityFile ~/.ssh/id_ed25519
    BatchMode yes
```

Teste a conectividade manualmente antes de ligar o MCP:

```bash
ssh pfsense-acme "uname -a"
```

### 2. Instalar o pacote

```bash
git clone https://github.com/AlexandreAlan/pfsense-mcp.git
cd pfsense-mcp
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

### 3. Configurar o alvo

**Opção A — Via YAML por firewall (recomendado para múltiplos clientes):**

```bash
cp clients/example.yaml clients/acme.yaml
# Edite clients/acme.yaml (ignorado pelo .gitignore)
```

**Opção B — Modo rápido sem YAML (1 firewall):**

Basta definir `PFSENSE_SSH_HOST=pfsense-acme`.

---

## Integração com Clientes MCP

### Claude Desktop / Cursor / Antigravity

Adicione um bloco por firewall no seu arquivo de configuração MCP (ex.: `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "pfsense-acme": {
      "command": "/caminho/para/pfsense-mcp/.venv/bin/pfsense-mcp",
      "env": {
        "CLIENT_CONFIG": "/caminho/para/pfsense-mcp/clients/acme.yaml",
        "PFSENSE_MCP_READONLY": "1"
      }
    }
  }
}
```

### Rodar via Docker

```bash
docker build -t pfsense-mcp .
docker run --rm -i \
  -e PFSENSE_MCP_READONLY=1 \
  -e PFSENSE_SSH_HOST=pfsense-acme \
  -v ~/.ssh:/home/mcpuser/.ssh:ro \
  pfsense-mcp
```

---

## Variáveis de Ambiente

| Variável | Default | Descrição |
|---|---|---|
| `PFSENSE_MCP_READONLY` | *(obrigatória)* | Deve ser `1`, caso contrário o servidor recusa iniciar |
| `CLIENT_CONFIG` | *(vazio)* | Caminho para o YAML do firewall (ex.: `clients/acme.yaml`) |
| `PFSENSE_SSH_HOST` | *(vazio)* | Alias em `~/.ssh/config` (fallback quando `CLIENT_CONFIG` não é usado) |
| `PFSENSE_MCP_AUDIT_LOG` | `~/.local/state/pfsense-mcp/audit.jsonl` | Caminho do log de auditoria JSONL |
| `PFSENSE_MCP_TIMEOUT` | `15` | Timeout por comando SSH em segundos |
| `PFSENSE_MCP_MAX_BYTES` | `2097152` (2 MiB) | Limite de saída por comando (sinalizado em `truncated: true`) |
| `PFSENSE_MCP_STRICT_HOST_KEY` | `accept-new` | Política OpenSSH (`accept-new` ou `yes`) |

---

## Desenvolvimento e Testes

```bash
.venv/bin/ruff check pfsense_mcp tests
.venv/bin/pytest -v
```

Para detalhes completos da arquitetura, formato do envelope JSON e troubleshooting, consulte [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Licença

[MIT](LICENSE)
