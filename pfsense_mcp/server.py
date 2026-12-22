"""Read-only MCP server per pfSense firewall.

Each server process targets exactly one pfSense firewall. The firewall
identity (name, slug, ssh_alias, services) is loaded from the YAML file
pointed to by ``CLIENT_CONFIG`` (or from ``PFSENSE_SSH_HOST`` in zero-YAML
mode).

Tool naming convention: ``firewall_<action>`` (plus ``list_services``).
There is intentionally no ``host`` parameter on tools so an LLM session
cannot pivot across firewalls.
"""

from __future__ import annotations

import re
from functools import lru_cache
from typing import Literal

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__, config, guardrails, parsers, redactor, ssh
from .models import Interface, LogLine, NATEntry, Rule, State, ToolResponse

LogName = Literal["filter", "system", "dhcpd", "resolver", "gateways", "openvpn"]

READONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=True,
)


def _initial_server_name() -> str:
    """Resolve MCP server name without crashing on import when env is unset."""
    try:
        return config.load_client_config().name
    except config.ClientConfigMissingError:
        return "pfsense-mcp"


mcp = MCPServer(
    _initial_server_name(),
    version=__version__,
    instructions=(
        "Read-only pfSense diagnostic MCP server over SSH. "
        "Call list_services first in a new conversation to inspect the target "
        "firewall identity and enabled services. All tools are strictly read-only."
    ),
)


def _alias() -> str:
    """Return the SSH alias for the configured firewall."""
    return config.load_client_config().ssh_alias


@lru_cache(maxsize=8)
def _pfsense_version(alias: str) -> tuple[int, int]:
    """Detect (major, minor) from ``/etc/version``, cached per host.

    Source of truth is the live firewall rather than the YAML (which can drift).
    Falls back to the YAML version, then to ``(2, 7)`` as the modern default.
    """
    try:
        res = ssh.run(alias, "cat /etc/version", tool_name="_version_detect")
        m = re.search(r"(\d+)\.(\d+)", res.stdout)
        if m:
            return int(m.group(1)), int(m.group(2))
    except ssh.SSHError:
        pass
    m = re.search(r"(\d+)\.(\d+)", config.load_client_config().pfsense_version)
    if m:
        return int(m.group(1)), int(m.group(2))
    return (2, 7)


def _logs_are_plaintext(alias: str) -> bool:
    """pfSense >= 2.7 stores logs as plain text (clog removed). <= 2.6 uses clog."""
    return _pfsense_version(alias) >= (2, 7)


def _clog_bin() -> str:
    """Full path to clog — avoids 'not found' when /usr/local/sbin is not in SSH $PATH."""
    return "/usr/local/sbin/clog"


def _xpath_normalize(xpath: str) -> str:
    """Normalize XPath for ``findall()`` called on the ``<pfsense>`` root element.

    ElementTree/lxml ``findall()`` is relative to root. Since root IS
    ``<pfsense>``, a caller passing ``pfsense/system`` would otherwise look for
    ``<pfsense><pfsense><system>`` and match nothing.
    """
    if xpath.startswith("//"):
        return "." + xpath
    if xpath.startswith("/pfsense/"):
        return xpath[len("/pfsense/") :]
    if xpath.startswith("pfsense/"):
        return xpath[len("pfsense/") :]
    return xpath


def _envelope(run_result: ssh.SSHResult, result: object) -> dict:
    """Wrap a tool payload in the standard ``ToolResponse`` envelope."""
    client = config.load_client_config()
    return ToolResponse(
        host=client.slug,
        command_executed=run_result.command_executed,
        truncated=run_result.truncated,
        duration_ms=run_result.duration_ms,
        result=result,
    ).model_dump()


# ---------------------------------------------------------------------------
# Tools (28 strictly read-only tools)
# ---------------------------------------------------------------------------


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def list_services() -> dict:
    """Lista a identidade do firewall e os serviços habilitados neste MCP server.

    Sempre chame esta tool primeiro em uma conversa nova para entender
    qual firewall está conectado e o que está disponível.
    """
    client = config.load_client_config()
    return {
        "client": client.name,
        "slug": client.slug,
        "pfsense_version": client.pfsense_version,
        "description": client.description,
        "services": {
            name: {"enabled": svc.enabled, "type": svc.type}
            for name, svc in client.services.items()
        },
    }


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_system_info() -> dict:
    """Versão, uptime e status do pf no pfSense conectado."""
    alias = _alias()
    si = ssh.run(alias, "pfctl -si", tool_name="firewall_system_info")
    uname = ssh.run(alias, "uname -a", tool_name="firewall_system_info")
    uptime = ssh.run(alias, "uptime", tool_name="firewall_system_info")

    result = {
        "pfctl_status": si.stdout,
        "uname": uname.stdout.strip(),
        "uptime": uptime.stdout.strip(),
    }
    return _envelope(si, result)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_rules(
    interface: str | None = Field(
        None,
        description="Filtra por interface (ex: 'wan', 'lan', 'igb0'). None = todas.",
    ),
) -> dict:
    """Regras de firewall ativas com contadores reais (evaluations/packets/bytes/states)."""
    alias = _alias()
    run_result = ssh.run(alias, "pfctl -sr -vv", tool_name="firewall_list_rules")
    rules: list[Rule] = parsers.parse_rules(run_result.stdout)
    if interface:
        rules = [r for r in rules if r.interface == interface]
    return _envelope(run_result, [r.model_dump() for r in rules])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_nat() -> dict:
    """Port forwards e outbound NAT em formato estruturado."""
    alias = _alias()
    run_result = ssh.run(alias, "pfctl -sn", tool_name="firewall_list_nat")
    entries: list[NATEntry] = parsers.parse_nat(run_result.stdout)
    return _envelope(run_result, [e.model_dump() for e in entries])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_aliases() -> dict:
    """Lista nomes de aliases (tables IP/rede). Para membros, use firewall_get_alias."""
    alias = _alias()
    run_result = ssh.run(alias, "pfctl -sT", tool_name="firewall_list_aliases")
    names = parsers.parse_alias_names(run_result.stdout)
    return _envelope(run_result, names)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_get_alias(
    name: str = Field(..., description="Nome do alias (ex: 'bogons', 'BlockedIPs')"),
) -> dict:
    """Membros de um alias (table) específico."""
    if not name or not all(c.isalnum() or c in "_-" for c in name):
        raise ValueError(f"Nome de alias inválido: {name!r}")
    alias = _alias()
    run_result = ssh.run(alias, f"pfctl -t {name} -T show", tool_name="firewall_get_alias")
    parsed = parsers.parse_alias_table(name, run_result.stdout)
    return _envelope(run_result, parsed.model_dump())


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_interfaces() -> dict:
    """Interfaces de rede com IPs, MAC, MTU e status."""
    alias = _alias()
    run_result = ssh.run(alias, "ifconfig", tool_name="firewall_list_interfaces")
    interfaces: list[Interface] = parsers.parse_interfaces(run_result.stdout)
    return _envelope(run_result, [i.model_dump() for i in interfaces])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_get_config_xml(
    xpath: str | None = Field(
        None,
        description=(
            "XPath opcional para extrair um trecho (ex: '/pfsense/system/hostname'). "
            "None retorna o XML inteiro (pode estourar o cap)."
        ),
    ),
) -> dict:
    """Retorna o config.xml inteiro ou um trecho via XPath, com segredos automaticamente mascarados.

    Usa parser tolerante (recover): mesmo um config.xml truncado pelo cap de
    transporte devolve os nós lidos. Tags sensíveis (chaves privadas, PSKs,
    hashes de senha, tokens e senhas) são substituídas por ``[REDACTED]``.
    """
    alias = _alias()
    run_result = ssh.run(alias, "cat /cf/conf/config.xml", tool_name="firewall_get_config_xml")
    scrubbed_xml, redacted_count = redactor.redact_config_xml(run_result.stdout)

    if xpath:
        root = parsers.parse_xml_recover(scrubbed_xml)
        if root is None:
            return _envelope(
                run_result,
                {
                    "xpath": xpath,
                    "matches": [],
                    "secrets_redacted": redacted_count,
                    "error": "config.xml não pôde ser parseado",
                },
            )
        redacted_count += redactor.redact_xml_element(root)
        normalized = _xpath_normalize(xpath)
        try:
            from lxml import etree  # noqa: PLC0415

            matches = [etree.tostring(m, encoding="unicode") for m in root.findall(normalized)]
        except Exception:  # noqa: BLE001 — stdlib root or unsupported xpath
            import xml.etree.ElementTree as ET  # noqa: PLC0415

            matches = [ET.tostring(m, encoding="unicode") for m in root.findall(normalized)]
        return _envelope(
            run_result,
            {
                "xpath": xpath,
                "normalized_xpath": normalized,
                "secrets_redacted": redacted_count,
                "matches": matches,
            },
        )

    return _envelope(
        run_result,
        {"xml": scrubbed_xml, "secrets_redacted": redacted_count},
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_tail_log(
    log: LogName = Field("system", description="Qual log ler"),
    lines: int = Field(200, ge=1, le=2000, description="Quantas últimas linhas"),
) -> dict:
    """Últimas N linhas de um log do pfSense."""
    alias = _alias()
    command = f"tail -n {lines} /var/log/{log}.log"
    run_result = ssh.run(alias, command, tool_name="firewall_tail_log")
    parsed: list[LogLine] = parsers.parse_log_lines(run_result.stdout)
    return _envelope(run_result, [line.model_dump() for line in parsed])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_search_log(
    log: LogName = Field("filter", description="Qual log buscar"),
    pattern: str = Field(..., description="Padrão grep -E. Charset restrito por segurança."),
) -> dict:
    """Grep em um log do pfSense. Pattern é validado contra charset restrito.

    Auto-detecta a versão: pfSense >= 2.7 usa log texto (grep direto);
    <= 2.6 usa clog (/usr/local/sbin/clog). Retorna lista vazia quando não há matches.
    """
    alias = _alias()
    safe_pattern = guardrails.escape_grep_pattern(pattern)
    if _logs_are_plaintext(alias):
        command = f"grep -E -- '{safe_pattern}' /var/log/{log}.log"
    else:
        command = f"{_clog_bin()} /var/log/{log}.log | grep -E -- '{safe_pattern}'"
    run_result = ssh.run(
        alias,
        command,
        tool_name="firewall_search_log",
        ok_exit_codes=(0, 1),
    )
    parsed: list[LogLine] = parsers.parse_log_lines(run_result.stdout, limit=500)
    return _envelope(run_result, [line.model_dump() for line in parsed])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_squidguard_log(
    lines: int = Field(200, ge=1, le=2000, description="Quantas últimas linhas (se pattern=None)."),
    pattern: str | None = Field(
        None,
        description="Padrão grep -E opcional (ex: 'john.doe' ou '192.168.10.25'). None = tail.",
    ),
) -> dict:
    """Log de bloqueio/liberação do squidGuard (/var/squidGuard/log/block.log).

    Lê o log próprio do squidGuard — onde ficam registradas as decisões reais
    de ACL por usuário/URL. Use ``pattern`` para filtrar por usuário ou IP.
    """
    alias = _alias()
    if pattern:
        safe_pattern = guardrails.escape_grep_pattern(pattern)
        command = f"grep -E -- '{safe_pattern}' /var/squidGuard/log/block.log"
        ok_codes: tuple[int, ...] = (0, 1)
    else:
        command = f"tail -n {lines} /var/squidGuard/log/block.log"
        ok_codes = (0,)
    run_result = ssh.run(
        alias,
        command,
        tool_name="firewall_squidguard_log",
        ok_exit_codes=ok_codes,
    )
    raw_lines = [line for line in run_result.stdout.splitlines() if line.strip()]
    return _envelope(run_result, raw_lines)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_packages() -> dict:
    """Pacotes instalados (útil para detectar third-party não esperado)."""
    alias = _alias()
    run_result = ssh.run(alias, "pkg info", tool_name="firewall_list_packages")
    return _envelope(run_result, {"pkg_info": run_result.stdout})


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_top(
    processes: int = Field(
        20, ge=1, le=50, description="Quantos processos/threads listar (ordenados por CPU)."
    ),
) -> dict:
    """Diagnóstico de CPU: quem está consumindo processador no firewall.

    Roda ``top`` em batch com 2 amostras (1s de intervalo) — a 2ª traz o %CPU
    instantâneo real (igual ao Diagnostics > System Activity do GUI), incluindo
    threads (-H) e processos de sistema/kernel (-S). Também devolve modelo/cores
    e interrupções por device (pressão de IRQ de rede).
    """
    alias = _alias()
    top_res = ssh.run(alias, f"top -bSHd 2 -s 1 {processes}", tool_name="firewall_top")
    model = ssh.run(alias, "sysctl -n hw.model", tool_name="firewall_top")
    ncpu = ssh.run(alias, "sysctl -n hw.ncpu", tool_name="firewall_top")
    irq = ssh.run(alias, "vmstat -i", tool_name="firewall_top")
    result = {
        "cpu_model": model.stdout.strip(),
        "ncpu": ncpu.stdout.strip(),
        "top": top_res.stdout,
        "interrupts": irq.stdout,
    }
    return _envelope(top_res, result)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_states(
    filter: str | None = Field(
        None,
        description=(
            "Filtro opcional (IP, porta ou texto) aplicado server-side via grep. "
            "Ex: '1194', '192.168.10.20', ':443'. None = tudo (pode ser enorme)."
        ),
    ),
) -> dict:
    """Tabela de estados ativos do pf (pfctl -ss).

    Mostra conexões reais em andamento. Sempre prefira passar um filtro —
    a tabela inteira pode ter dezenas de milhares de linhas.
    """
    alias = _alias()
    if filter:
        safe = guardrails.escape_grep_pattern(filter)
        command = f"pfctl -ss | grep -E -- '{safe}'"
        ok_codes: tuple[int, ...] = (0, 1)
    else:
        command = "pfctl -ss"
        ok_codes = (0,)
    run_result = ssh.run(
        alias,
        command,
        tool_name="firewall_list_states",
        ok_exit_codes=ok_codes,
    )
    states: list[State] = parsers.parse_states(run_result.stdout, limit=2000)
    return _envelope(run_result, [s.model_dump() for s in states])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_list_config_aliases(
    name: str | None = Field(
        None, description="Filtra por nome do alias (substring). None = todos."
    ),
) -> dict:
    """Todos os aliases definidos no config.xml — inclui aliases de PORTA.

    Diferente de firewall_list_aliases (pfctl -sT), que só enxerga tables de
    IP/rede, esta tool lê o config e devolve também aliases de porta
    (ex: 'Web_Ports'), com tipo, membros e descrição.
    """
    alias = _alias()
    run_result = ssh.run(alias, "cat /cf/conf/config.xml", tool_name="firewall_list_config_aliases")
    aliases = parsers.parse_config_aliases(run_result.stdout)
    if name:
        needle = name.lower()
        aliases = [a for a in aliases if needle in a.name.lower()]
    return _envelope(run_result, [a.model_dump() for a in aliases])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_services() -> dict:
    """Status dos serviços pfSense: running/stopped, PIDs e comando.

    Equivalente à página Status > Services do GUI. Detecta snort, suricata,
    squid, squidGuard, unbound, openvpn, ntpd, sshd, dhcpd, kea-dhcp4,
    radiusd, bsnmpd, dpinger, pfBlockerNG, lighttpd, nginx, php-fpm e mais.
    """
    alias = _alias()
    run_result = ssh.run(alias, "ps -axo pid,stat,time,command", tool_name="firewall_services")
    services = parsers.parse_services(run_result.stdout)
    return _envelope(run_result, [s.model_dump() for s in services])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_dhcp_leases(
    filter: str | None = Field(
        None,
        description="Filtro opcional: IP, MAC ou hostname (substring). None = todos.",
    ),
) -> dict:
    """Leases DHCP ativas: IP, MAC, hostname e expiração."""
    alias = _alias()
    run_result = ssh.run(
        alias,
        "cat /var/dhcpd/var/db/dhcpd.leases",
        tool_name="firewall_dhcp_leases",
    )
    leases = parsers.parse_dhcp_leases(run_result.stdout, filter_text=filter)
    return _envelope(run_result, [lease.model_dump() for lease in leases])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_routes() -> dict:
    """Tabela de roteamento IPv4 ativa (netstat -rn -f inet)."""
    alias = _alias()
    run_result = ssh.run(alias, "netstat -rn -f inet", tool_name="firewall_routes")
    return _envelope(run_result, {"routes": run_result.stdout})


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_arp() -> dict:
    """Tabela ARP: mapeamento IP -> MAC na rede local (arp -an)."""
    alias = _alias()
    run_result = ssh.run(alias, "arp -an", tool_name="firewall_arp")
    entries = parsers.parse_arp(run_result.stdout)
    return _envelope(run_result, [e.model_dump() for e in entries])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_listening_ports() -> dict:
    """Portas TCP/UDP abertas e qual serviço está escutando (sockstat -4 -l)."""
    alias = _alias()
    run_result = ssh.run(alias, "sockstat -4 -l", tool_name="firewall_listening_ports")
    entries = parsers.parse_listening_ports(run_result.stdout)
    return _envelope(run_result, [e.model_dump() for e in entries])


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_disk() -> dict:
    """Uso de disco e memória RAM do firewall (df -h + vmstat + hw.physmem)."""
    alias = _alias()
    df_res = ssh.run(alias, "df -h", tool_name="firewall_disk")
    vm_res = ssh.run(alias, "vmstat", tool_name="firewall_disk")
    mem_res = ssh.run(alias, "sysctl -n hw.physmem", tool_name="firewall_disk")

    return _envelope(
        df_res,
        {
            "disk": df_res.stdout,
            "vmstat": vm_res.stdout,
            "physmem_bytes": mem_res.stdout.strip(),
        },
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_vpn_status(
    server: int = Field(
        1,
        ge=1,
        le=99,
        description=(
            "Número do servidor OpenVPN (1=ovpns1, 2=ovpns2...). "
            "Use firewall_list_interfaces para ver quais ovpnsN existem."
        ),
    ),
) -> dict:
    """Clientes OpenVPN conectados: CN, IP real, IP virtual, bytes rx/tx e tempo online."""
    alias = _alias()
    path = f"/var/etc/openvpn/server{server}.status"
    run_result = ssh.run(alias, f"cat {path}", tool_name="firewall_vpn_status")
    clients = parsers.parse_vpn_status(run_result.stdout)
    return _envelope(
        run_result,
        {"server": server, "path": path, "clients": [c.model_dump() for c in clients]},
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_queues() -> dict:
    """Estatísticas do Traffic Shaper: filas, pacotes, bytes e drops (pfctl -sq)."""
    alias = _alias()
    run_result = ssh.run(alias, "pfctl -sq", tool_name="firewall_queues")
    return _envelope(run_result, {"queues": run_result.stdout})


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_anchors() -> dict:
    """Lista de anchors (sub-rulesets) ativos no pf (pfctl -sA)."""
    alias = _alias()
    run_result = ssh.run(alias, "pfctl -sA", tool_name="firewall_anchors")
    anchors = [line.strip() for line in run_result.stdout.splitlines() if line.strip()]
    return _envelope(run_result, anchors)


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_read_file(
    path: str = Field(
        ...,
        description=(
            "Caminho absoluto do arquivo de configuração a ler. "
            "Caminhos permitidos: " + ", ".join(guardrails.SAFE_FILE_PATHS)
        ),
    ),
) -> dict:
    """Lê um arquivo de configuração de pacote permitido no pfSense (com redação de segredos).

    Caminhos aceitos estão em uma lista fixa de segurança — path traversal
    e caminhos arbitrários são rejeitados antes de qualquer comando SSH.
    Credenciais inline (chaves PEM, senhas, tokens, URLs com senha) são
    automaticamente mascaradas antes do retorno ao LLM.
    """
    alias = _alias()
    safe_path = guardrails.validate_file_path(path)
    run_result = ssh.run(alias, f"cat {safe_path}", tool_name="firewall_read_file")
    scrubbed, redacted_count = redactor.redact_text_secrets(run_result.stdout)
    return _envelope(
        run_result,
        {"path": safe_path, "secrets_redacted": redacted_count, "content": scrubbed},
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_ipsec_status() -> dict:
    """Túneis IPsec ativos (strongSwan ``swanctl --list-sas``): IKE SAs, Child SAs e tráfego.

    Retorna o estado estruturado de cada fase 1 (IKE) e fase 2 (Child SA),
    incluindo sub-redes locais/remotas e contadores de bytes/pacotes.
    """
    alias = _alias()
    run_result = ssh.run(
        alias,
        "/usr/local/sbin/swanctl --list-sas",
        tool_name="firewall_ipsec_status",
    )
    sas = parsers.parse_ipsec_sas(run_result.stdout)
    return _envelope(
        run_result,
        {"sas": [sa.model_dump() for sa in sas], "raw": run_result.stdout},
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_wireguard_status() -> dict:
    """Interfaces e peers WireGuard ativos (``wg show`` — nunca expõe chaves privadas).

    Retorna interfaces, portas de escuta, chaves públicas, endpoints, allowed IPs,
    último handshake e contadores de transferência (rx/tx) por peer.
    """
    alias = _alias()
    run_result = ssh.run(
        alias,
        "/usr/local/bin/wg show",
        tool_name="firewall_wireguard_status",
    )
    interfaces = parsers.parse_wireguard_status(run_result.stdout)
    return _envelope(
        run_result,
        {"interfaces": [iface.model_dump() for iface in interfaces]},
    )


@mcp.tool(annotations=READONLY_ANNOTATIONS)
def firewall_gateways_carp(
    log_lines: int = Field(
        50,
        ge=1,
        le=500,
        description="Quantas linhas recentes de /var/log/gateways.log incluir.",
    ),
) -> dict:
    """Status de High Availability (CARP VIPs + sysctl) e saúde de gateways (dpinger).

    Combina VIPs CARP (MASTER/BACKUP/vhid) extraídos do ``ifconfig``, estado do
    kernel ``net.inet.carp``, rotas IPv4 ativas (default gateway) e eventos
    recentes do ``dpinger`` em ``/var/log/gateways.log``.
    """
    alias = _alias()
    if_res = ssh.run(alias, "ifconfig", tool_name="firewall_gateways_carp")
    carp_sysctl = ssh.run(alias, "sysctl net.inet.carp", tool_name="firewall_gateways_carp")
    routes_res = ssh.run(alias, "netstat -rn -f inet", tool_name="firewall_gateways_carp")
    gw_log = ssh.run(
        alias,
        f"tail -n {log_lines} /var/log/gateways.log",
        tool_name="firewall_gateways_carp",
    )

    vips = parsers.parse_carp_vips(if_res.stdout)
    events = parsers.parse_log_lines(gw_log.stdout)
    return _envelope(
        if_res,
        {
            "carp_vips": [vip.model_dump() for vip in vips],
            "carp_sysctl": carp_sysctl.stdout.strip(),
            "routes": routes_res.stdout,
            "gateway_events": [ev.model_dump() for ev in events],
        },
    )


def run_server() -> None:
    """Validate safety flags and target config, then start the stdio MCP server."""
    guardrails.assert_readonly_env()
    config.load_client_config()
    mcp.run()
