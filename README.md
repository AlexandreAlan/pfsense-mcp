<div align="right">
  <strong>English</strong> · <a href="README.pt-BR.md">Português (BR)</a>
</div>

# pfsense-mcp (`pfsense-ssh-mcp`)

[![CI](https://github.com/AlexandreAlan/pfsense-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/AlexandreAlan/pfsense-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/pfsense-ssh-mcp.svg)](https://pypi.org/project/pfsense-ssh-mcp/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![MCP SDK v2](https://img.shields.io/badge/MCP-SDK%20v2-8b5cf6.svg)](https://modelcontextprotocol.io)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Read-only MCP (Model Context Protocol) server for pfSense diagnostics and security auditing over OpenSSH — zero third-party packages required on the firewall.**

Unlike REST API wrappers that require installing unofficial packages on production firewalls, `pfsense-ssh-mcp` connects directly via key-only SSH (`~/.ssh/config`) and works out of the box across **pfSense CE 2.5, 2.6, 2.7+ and pfSense Plus**. It gives AI assistants (Claude Desktop, Cursor, Antigravity, Gemini CLI, etc.) structured, typed access to firewall rules with live hit counters, NAT, active state tables, IP & port aliases, OpenVPN clients, DHCP leases, ARP, routes, CPU/IRQ profiling, logs, and package configs — with **zero write paths**, a strict command allowlist, automatic `config.xml` secret redaction, and append-only JSONL audit logging.

---

## Quick Start (`uvx`)

### 1. Configure key-only SSH in `~/.ssh/config`

```sshconfig
Host pfsense-acme
    HostName 198.51.100.10
    Port 22
    User mcp-ro
    IdentityFile ~/.ssh/id_ed25519
    BatchMode yes
```

Verify connectivity before starting the MCP server:

```bash
ssh pfsense-acme "uname -a"
```

### 2. Add to your MCP client (Claude Desktop, Cursor, Antigravity, etc.)

**Zero-YAML mode (single firewall):**

```json
{
  "mcpServers": {
    "pfsense-acme": {
      "command": "uvx",
      "args": ["pfsense-ssh-mcp"],
      "env": {
        "PFSENSE_SSH_HOST": "pfsense-acme",
        "PFSENSE_MCP_READONLY": "1"
      }
    }
  }
}
```

**Multi-firewall / MSP mode (1 isolated process per firewall via YAML):**

Copy [`clients/example.yaml`](clients/example.yaml) to `clients/acme.yaml` (gitignored) and point `CLIENT_CONFIG` to it:

```json
{
  "mcpServers": {
    "pfsense-acme": {
      "command": "uvx",
      "args": ["pfsense-ssh-mcp"],
      "env": {
        "CLIENT_CONFIG": "/path/to/clients/acme.yaml",
        "PFSENSE_MCP_READONLY": "1"
      }
    }
  }
}
```

> **Tip:** You can also run straight from GitHub without PyPI using `uvx --from git+https://github.com/AlexandreAlan/pfsense-mcp.git pfsense-ssh-mcp`.

---

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (Claude / Cursor / CLI)"]
    Server["pfsense-ssh-mcp (1 process = 1 firewall)"]
    Guard["guardrails.py (allowlist + deny-list)"]
    SSH["ssh.py (OpenSSH BatchMode + lock + timeout)"]
    Redact["redactor.py (XML secret scrubbing)"]
    Parse["parsers.py (structured Pydantic JSON)"]
    FW["pfSense (CE 2.5 / 2.6 / 2.7+ / Plus)"]
    Audit[("audit.jsonl (append-only)")]

    Client <-->|stdio / JSON-RPC| Server
    Server --> Guard --> SSH --> FW
    SSH --> Audit
    FW --> Redact --> Parse --> Server
```

### Design Principles
- **One process = one firewall:** tools intentionally have no `host` parameter. The target is bound at startup (`CLIENT_CONFIG` or `PFSENSE_SSH_HOST`), preventing an LLM session from pivoting across firewalls.
- **Read-only by construction:** no write, reload, or reboot commands exist anywhere in the codebase. All 28 tools expose MCP annotations `read_only_hint=True` and `destructive_hint=False`.
- **Structured output over raw dumps:** forgiving parsers return typed Pydantic JSON (e.g., per-rule `evaluations/packets/bytes/states` counters) to reduce LLM hallucination.
- **Automatic multi-version handling:** detects `/etc/version` on the live firewall to switch between plain-text logs (`grep`, pfSense ≥ 2.7) and circular binary logs (`/usr/local/sbin/clog`, pfSense ≤ 2.6).

---

## 5-Layer Security Model

1. **Mandatory read-only boot flag:** `PFSENSE_MCP_READONLY=1` is required at startup (`assert_readonly_env()`). Misconfigured deployments fail loudly.
2. **Explicit deny-list:** rejects `pfctl -F/-d/-e`, `/etc/rc.*`, `pfSsh.php`, `reboot`, `shutdown`, file redirects (`>`, `>>`), shell pipes (`| sh`, `| bash`), `;`, `&&`, `` ` ``, `$(`, and newlines before allowlist evaluation.
3. **Hard-coded regex allowlist (`fullmatch`):** every SSH command must match an audited regex in [`guardrails.py`](pfsense_mcp/guardrails.py), locked by security-contract tests in [`tests/test_guardrails.py`](tests/test_guardrails.py). Even WireGuard strictly uses `wg show` (never `wg show all dump` or `wg showconf`) so private keys never leave the firewall.
4. **No shell & no credentials in code:** `subprocess.run(argv)` without `shell=True`, OpenSSH `BatchMode=yes`, `--` option terminator before SSH aliases, and credential management kept entirely inside `~/.ssh/config`.
5. **Two-layer automatic secret redaction:** [`redactor.py`](pfsense_mcp/redactor.py) scrubs both known XML secret tags (`<prv>`, `<tls>`, `<pre-shared-key>`, `<syncpassword>`, `<privatekey>`, `<bcrypt-hash>`, `<password>`, `<radius_secret>`, `<apikey>`, `<rocommunity>`, etc.) **and** freeform secret patterns (PEM private keys, JWTs, `Bearer` headers, `user:pass@host` URLs, `password=`/`psk=`/`token=`/`bindpw=` in rule `<descr>`, tunnel notes, HAProxy/FreeRADIUS custom blocks, and `firewall_read_file` outputs).

---

## Available Tools (28)

| Category | Tool | What it inspects | Underlying command(s) |
|---|---|---|---|
| **Inventory** | `list_services` | Firewall identity and enabled services | Reads YAML / env |
| | `firewall_system_info` | `pf` status, kernel version, and uptime | `pfctl -si`, `uname -a`, `uptime` |
| | `firewall_list_packages` | Installed FreeBSD/pfSense packages | `pkg info` |
| | `firewall_list_interfaces` | Network interfaces, IPv4/IPv6, MAC, MTU, link status | `ifconfig` |
| **Rules & NAT** | `firewall_list_rules` | Active rules + live hit counters (`evaluations/packets/bytes/states`) | `pfctl -sr -vv` |
| | `firewall_list_nat` | Port forwards (`rdr`) and outbound NAT rules | `pfctl -sn` |
| | `firewall_list_aliases` | IP/network pf table names | `pfctl -sT` |
| | `firewall_get_alias` | Members of a specific pf table | `pfctl -t <name> -T show` |
| | `firewall_list_config_aliases` | All aliases in `config.xml` (including **port aliases** invisible to `pfctl -sT`) | `cat /cf/conf/config.xml` |
| | `firewall_anchors` | Active pf anchors/sub-rulesets (pfBlockerNG, squid, OpenVPN...) | `pfctl -sA` |
| | `firewall_get_config_xml` | XPath slice or full `config.xml` (tag + freeform secret redaction) | `cat /cf/conf/config.xml` |
| **Traffic, VPN & HA** | `firewall_list_states` | Active pf state table with server-side filtering | `pfctl -ss [\| grep -E]` |
| | `firewall_routes` | IPv4 routing table (default gateway, static routes, failover) | `netstat -rn -f inet` |
| | `firewall_arp` | ARP table (`IP → MAC` per interface) | `arp -an` |
| | `firewall_listening_ports` | Listening TCP/UDP sockets and owning processes | `sockstat -4 -l` |
| | `firewall_dhcp_leases` | Active DHCP leases (filterable by IP/MAC/hostname) | `cat /var/dhcpd/var/db/dhcpd.leases` |
| | `firewall_queues` | Traffic Shaper queues, packets, bytes, and drops | `pfctl -sq` |
| | `firewall_vpn_status` | Connected OpenVPN clients (CN, real/virtual IP, rx/tx, uptime) | `cat /var/etc/openvpn/serverN.status` |
| | `firewall_ipsec_status` | Active IPsec IKE SAs, Child SAs, traffic selectors & byte/packet counters | `/usr/local/sbin/swanctl --list-sas` |
| | `firewall_wireguard_status` | Active WireGuard interfaces, peers, handshakes & transfer (no private keys) | `/usr/local/bin/wg show` |
| | `firewall_gateways_carp` | CARP VIP states (`MASTER`/`BACKUP`/VHID), `net.inet.carp`, routes & `dpinger` events | `ifconfig`, `sysctl net.inet.carp`, `netstat`, `gateways.log` |
| **Resources** | `firewall_top` | Real CPU usage (threads `-H` + kernel `-S`), CPU model/cores, and IRQs | `top -bSHd 2 -s 1 N`, `sysctl`, `vmstat -i` |
| | `firewall_disk` | Disk partitions and RAM usage | `df -h`, `vmstat`, `sysctl -n hw.physmem` |
| | `firewall_services` | Running/stopped status & PIDs for core pfSense services | `ps -axo pid,stat,time,command` |
| **Logs** | `firewall_tail_log` | Last N lines (`filter`, `system`, `dhcpd`, `resolver`, `gateways`, `openvpn`) | `tail -n N /var/log/<log>.log` |
| | `firewall_search_log` | Multi-version regex log search (`grep` on 2.7+, `clog \| grep` on ≤ 2.6) | `grep -E` / `clog \| grep -E` |
| | `firewall_squidguard_log` | squidGuard ACL decision log (filterable by user/IP) | `tail`/`grep` `/var/squidGuard/log/block.log` |
| **Configs** | `firewall_read_file` | Read allowlisted package configs (`squid.conf`, `squidGuard.conf`, `snort.conf`, `crontab`, `clamd.conf`, `c-icap.conf`) with inline secret scrubbing | `cat <SAFE_FILE_PATH>` |

---

## Other Installation Methods

### Via `pip`

```bash
pip install pfsense-ssh-mcp
PFSENSE_MCP_READONLY=1 PFSENSE_SSH_HOST=pfsense-acme pfsense-ssh-mcp
```

### Via Docker

```bash
docker build -t pfsense-ssh-mcp .
docker run --rm -i \
  -e PFSENSE_MCP_READONLY=1 \
  -e PFSENSE_SSH_HOST=pfsense-acme \
  -v ~/.ssh:/home/mcpuser/.ssh:ro \
  pfsense-ssh-mcp
```

### From Source (Development)

```bash
git clone https://github.com/AlexandreAlan/pfsense-mcp.git
cd pfsense-mcp
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check pfsense_mcp tests
.venv/bin/pytest -v
```

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `PFSENSE_MCP_READONLY` | *(required)* | Must be `1`; otherwise the server refuses to start |
| `CLIENT_CONFIG` | *(empty)* | Path to the firewall YAML file (e.g. `clients/acme.yaml`) |
| `PFSENSE_SSH_HOST` | *(empty)* | Alias in `~/.ssh/config` (zero-YAML fallback when `CLIENT_CONFIG` is unset) |
| `PFSENSE_MCP_AUDIT_LOG` | `~/.local/state/pfsense-mcp/audit.jsonl` | Path to append-only JSONL audit log |
| `PFSENSE_MCP_TIMEOUT` | `15` | SSH command timeout in seconds |
| `PFSENSE_MCP_MAX_BYTES` | `2097152` (2 MiB) | Max output cap per command (sets `truncated: true` if exceeded) |
| `PFSENSE_MCP_STRICT_HOST_KEY` | `accept-new` | OpenSSH host key policy (`accept-new` or `yes`) |

---

## Glama MCP Server

You can view **`pfsense-ssh-mcp`** on the [Glama MCP directory](https://glama.ai/mcp/servers/AlexandreAlan/pfsense-mcp) to:

- Browse all 28 read-only tools and inspect the server's quality score
- Test the server online using the [MCP Inspector](https://glama.ai/mcp/inspector)

<a href="https://glama.ai/mcp/servers/AlexandreAlan/pfsense-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/AlexandreAlan/pfsense-mcp/badge" alt="pfsense-ssh-mcp MCP server" />
</a>

---

## Documentation

- Deep-dive architecture, response envelope, and troubleshooting: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Documentação em Português: [`README.pt-BR.md`](README.pt-BR.md)

## License

[MIT](LICENSE)
