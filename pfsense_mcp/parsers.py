"""Parsers that turn pfctl / ifconfig / FreeBSD raw output into structured models.

Each parser is forgiving: unknown lines become ``raw``-only entries instead of
crashing. The MCP layer prefers degraded data over a hard failure.
"""

from __future__ import annotations

import re

from .models import (
    Alias,
    ARPEntry,
    CARPVirtualIP,
    ConfigAlias,
    DHCPLease,
    Interface,
    IPsecChildSA,
    IPsecSA,
    ListeningPort,
    LogLine,
    NATEntry,
    Rule,
    ServiceProcess,
    ServiceStatus,
    State,
    VPNClient,
    WireGuardInterface,
    WireGuardPeer,
)

_RULE_ACTIONS = {"pass", "block", "match", "rdr", "scrub"}
# `pfctl -sr -vv` prefixes each rule with `@N ` and follows with stats lines
_RULE_NUM_RE = re.compile(r"^@\d+\s+(.+)$")
# Statistics / metadata continuation lines (start with `[`)
_STATS_LINE_RE = re.compile(r"^\s*\[")
# The counters line: [ Evaluations: N  Packets: N  Bytes: N  States: N  ... ]
_COUNTER_RE = re.compile(
    r"Evaluations:\s*(\d+).*?Packets:\s*(\d+).*?Bytes:\s*(\d+).*?States:\s*(\d+)"
)

_SYSLOG_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<program>[\w./\[\]\-]+):\s*"
    r"(?P<message>.*)$"
)
_STATE_ARROW_RE = re.compile(r"\s(->|<-|<>)\s")
_ARP_LINE_RE = re.compile(r"\(([\d.]+)\) at ([0-9a-f:]+|\(incomplete\)) on (\S+)")
_DHCP_LEASE_RE = re.compile(r"^lease\s+([\d.]+)\s+\{")

KNOWN_SERVICES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("snort", ("snort",)),
    ("suricata", ("suricata",)),
    ("squid", ("/usr/local/sbin/squid",)),
    ("squidGuard", ("squidGuard",)),
    ("unbound", ("unbound",)),
    ("openvpn", ("openvpn",)),
    ("ntpd", ("ntpd",)),
    ("sshd", ("sshd",)),
    ("dhcpd", ("dhcpd",)),
    ("kea-dhcp4", ("kea-dhcp4",)),
    ("radiusd", ("radiusd",)),
    ("bsnmpd", ("bsnmpd",)),
    ("dpinger", ("dpinger",)),
    ("lightsquid", ("lighttpd_ls",)),
    ("pfb_dnsbl", ("pfb_dnsbl",)),
    ("filterlog", ("filterlog",)),
    ("filterdns", ("filterdns",)),
    ("syslogd", ("syslogd",)),
    ("cron", ("cron",)),
    ("php-fpm", ("php-fpm",)),
    ("lighttpd", ("/usr/local/sbin/lighttpd",)),
    ("nginx", ("nginx:",)),
)


def parse_rules(text: str) -> list[Rule]:
    """Parse ``pfctl -sr -vv`` output including per-rule traffic counters."""
    rules: list[Rule] = []
    rule_num = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if _STATS_LINE_RE.match(raw):
            cm = _COUNTER_RE.search(raw)
            if cm and rules:
                rules[-1].evaluations = int(cm.group(1))
                rules[-1].packets = int(cm.group(2))
                rules[-1].bytes = int(cm.group(3))
                rules[-1].states = int(cm.group(4))
            continue

        m = _RULE_NUM_RE.match(raw)
        if m:
            stripped = m.group(1).strip()
            rule_num += 1
        else:
            stripped = raw.strip()
            if not stripped:
                continue
            rule_num += 1

        first = stripped.split()[0].lower() if stripped.split() else ""
        action = first if first in _RULE_ACTIONS else "unknown"

        direction = "any"
        if " in " in stripped:
            direction = "in"
        elif " out " in stripped:
            direction = "out"

        iface_match = re.search(r" on (\S+)", stripped)
        proto_match = re.search(r" proto (\S+)", stripped)
        from_match = re.search(r" from (\S+)", stripped)
        to_match = re.search(r" to (\S+)", stripped)
        port_match = re.search(r" port[=\s]+(\S+)", stripped)

        rules.append(
            Rule(
                line=rule_num,
                action=action,  # type: ignore[arg-type]
                direction=direction,  # type: ignore[arg-type]
                interface=iface_match.group(1) if iface_match else None,
                protocol=proto_match.group(1) if proto_match else None,
                source=from_match.group(1) if from_match else None,
                destination=to_match.group(1) if to_match else None,
                port=port_match.group(1) if port_match else None,
                raw=stripped,
            )
        )
    return rules


def parse_nat(text: str) -> list[NATEntry]:
    entries: list[NATEntry] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped:
            continue
        first = stripped.split()[0].lower()
        if first in {"nat-anchor", "rdr-anchor"}:
            kind = "unknown"
        else:
            kind = first if first in {"rdr", "nat", "binat", "no"} else "unknown"

        iface = re.search(r" on (\S+)", stripped)
        proto = re.search(r" proto (\S+)", stripped)
        external = re.search(r" to (\S+(?: port \S+)?)", stripped)
        internal = re.search(r" -> (\S+(?: port \S+)?)", stripped)

        entries.append(
            NATEntry(
                line=idx,
                kind=kind,  # type: ignore[arg-type]
                interface=iface.group(1) if iface else None,
                protocol=proto.group(1) if proto else None,
                external=external.group(1) if external else None,
                internal=internal.group(1) if internal else None,
                raw=stripped,
            )
        )
    return entries


def parse_alias_names(text: str) -> list[str]:
    """``pfctl -sT`` returns one alias name per line."""
    return [line.strip() for line in text.splitlines() if line.strip()]


def parse_alias_table(name: str, text: str) -> Alias:
    """``pfctl -t <name> -T show`` returns one member per line."""
    members = [line.strip() for line in text.splitlines() if line.strip()]
    return Alias(name=name, members=members)


def parse_interfaces(text: str) -> list[Interface]:
    interfaces: list[Interface] = []
    current: dict | None = None

    def flush() -> None:
        if current:
            interfaces.append(Interface(**current))

    for raw_line in text.splitlines():
        if not raw_line:
            continue
        if not raw_line.startswith(("\t", " ")):
            flush()
            name = raw_line.split(":", 1)[0].strip()
            mtu_match = re.search(r"mtu (\d+)", raw_line)
            current = {
                "name": name,
                "status": "unknown",
                "ipv4": [],
                "ipv6": [],
                "mac": None,
                "mtu": int(mtu_match.group(1)) if mtu_match else None,
                "raw": raw_line,
            }
        else:
            stripped = raw_line.strip()
            if current is None:
                continue
            if stripped.startswith("inet ") and "inet6" not in stripped:
                addr = stripped.split()[1]
                current["ipv4"].append(addr)
            elif stripped.startswith("inet6 "):
                current["ipv6"].append(stripped.split()[1])
            elif stripped.startswith("ether "):
                current["mac"] = stripped.split()[1]
            elif stripped.startswith("status:"):
                status = stripped.split(":", 1)[1].strip().lower()
                if status in {"active", "inactive", "no carrier"}:
                    current["status"] = status
            current["raw"] += "\n" + stripped
    flush()
    return interfaces


def parse_states(text: str, limit: int | None = None) -> list[State]:
    """Parse ``pfctl -ss`` (live state table)."""
    states: list[State] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue
        parts = stripped.split()
        iface = parts[0] if parts else None
        proto = parts[1] if len(parts) > 1 else None
        src = dst = direction = state = None
        arrow = _STATE_ARROW_RE.search(stripped)
        if arrow and len(parts) >= 5:
            direction = arrow.group(1)
            try:
                ai = parts.index(direction)
                src = parts[ai - 1]
                dst = parts[ai + 1]
            except (ValueError, IndexError):
                pass
            state = parts[-1] if ":" in parts[-1] else None
        states.append(
            State(
                interface=iface,
                protocol=proto,
                direction=direction,
                src=src,
                dst=dst,
                state=state,
                raw=stripped,
            )
        )
        if limit and len(states) >= limit:
            break
    return states


def parse_config_aliases(xml_text: str) -> list[ConfigAlias]:
    """Extract every alias from config.xml — host, network, AND port aliases."""
    root = parse_xml_recover(xml_text)
    if root is None:
        return []
    out: list[ConfigAlias] = []
    for alias in root.findall(".//aliases/alias"):
        name = alias.findtext("name")
        if not name:
            continue
        addr_raw = (alias.findtext("address") or "").strip()
        out.append(
            ConfigAlias(
                name=name,
                type=alias.findtext("type"),
                address=addr_raw.split() if addr_raw else [],
                descr=alias.findtext("descr") or None,
            )
        )
    return out


def parse_xml_recover(xml_text: str):
    """Best-effort XML parse using lxml's recovering parser (handles truncation)."""
    try:
        from lxml import etree  # noqa: PLC0415

        parser = etree.XMLParser(recover=True, resolve_entities=False)
        return etree.fromstring(xml_text.encode("utf-8", "ignore"), parser=parser)
    except Exception:  # noqa: BLE001 — lxml missing or unparseable
        pass
    try:
        import xml.etree.ElementTree as ET  # noqa: PLC0415

        return ET.fromstring(xml_text)
    except Exception:  # noqa: BLE001
        return None


# Backwards-compatible alias
_parse_xml_recover = parse_xml_recover


def parse_log_lines(text: str, limit: int | None = None) -> list[LogLine]:
    lines: list[LogLine] = []
    for raw in text.splitlines():
        m = _SYSLOG_RE.match(raw)
        if m:
            lines.append(
                LogLine(
                    raw=raw,
                    timestamp=m.group("ts"),
                    host=m.group("host"),
                    program=m.group("program"),
                    message=m.group("message"),
                )
            )
        else:
            lines.append(LogLine(raw=raw))
        if limit and len(lines) >= limit:
            break
    return lines


def parse_services(ps_output: str) -> list[ServiceStatus]:
    """Detect known pfSense services from ``ps -axo pid,stat,time,command``."""
    lines = ps_output.strip().splitlines()
    proc_lines = lines[1:] if len(lines) > 1 else []
    services: list[ServiceStatus] = []
    for name, patterns in KNOWN_SERVICES:
        procs: list[ServiceProcess] = []
        for line in proc_lines:
            if any(pat in line for pat in patterns):
                parts = line.split(None, 3)
                procs.append(
                    ServiceProcess(
                        pid=parts[0] if parts else "?",
                        stat=parts[1] if len(parts) > 1 else "?",
                        time=parts[2] if len(parts) > 2 else "?",
                        command=parts[3][:100] if len(parts) > 3 else "?",
                    )
                )
        services.append(ServiceStatus(name=name, running=len(procs) > 0, processes=procs))
    return services


def parse_dhcp_leases(text: str, filter_text: str | None = None) -> list[DHCPLease]:
    """Parse ISC DHCP ``dhcpd.leases`` entries."""
    leases: list[DHCPLease] = []
    cur: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = _DHCP_LEASE_RE.match(line)
        if m:
            cur = {
                "ip": m.group(1),
                "mac": "",
                "hostname": "",
                "starts": "",
                "ends": "",
                "state": "",
            }
        elif line.startswith("hardware ethernet"):
            cur["mac"] = line.split()[-1].rstrip(";")
        elif line.startswith("client-hostname"):
            cur["hostname"] = line.split('"')[1] if '"' in line else ""
        elif line.startswith("starts "):
            p = line.split()
            cur["starts"] = f"{p[2]} {p[3].rstrip(';')}" if len(p) >= 4 else ""
        elif line.startswith("ends "):
            p = line.split()
            cur["ends"] = f"{p[2]} {p[3].rstrip(';')}" if len(p) >= 4 else ""
        elif line.startswith("binding state"):
            cur["state"] = line.split()[-1].rstrip(";")
        elif line == "}" and cur.get("ip"):
            leases.append(DHCPLease(**cur))
            cur = {}

    if filter_text:
        needle = filter_text.lower()
        leases = [
            lease
            for lease in leases
            if needle in lease.ip.lower()
            or needle in lease.mac.lower()
            or needle in lease.hostname.lower()
        ]
    return leases


def parse_arp(text: str) -> list[ARPEntry]:
    """Parse ``arp -an`` output."""
    entries: list[ARPEntry] = []
    for line in text.splitlines():
        m = _ARP_LINE_RE.search(line)
        if m:
            entries.append(ARPEntry(ip=m.group(1), mac=m.group(2), interface=m.group(3)))
    return entries


def parse_listening_ports(text: str) -> list[ListeningPort]:
    """Parse ``sockstat -4 -l`` output."""
    entries: list[ListeningPort] = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 6:
            entries.append(
                ListeningPort(
                    user=parts[0],
                    command=parts[1],
                    pid=parts[2],
                    proto=parts[4],
                    local_address=parts[5],
                    foreign_address=parts[6] if len(parts) > 6 else "*",
                )
            )
    return entries


def parse_vpn_status(text: str) -> list[VPNClient]:
    """Parse OpenVPN status v2/v3 ``CLIENT_LIST`` lines."""
    clients: list[VPNClient] = []
    for line in text.splitlines():
        if line.startswith("CLIENT_LIST,"):
            p = line.split(",")
            if len(p) >= 8:
                clients.append(
                    VPNClient(
                        common_name=p[1],
                        real_address=p[2],
                        virtual_address=p[3],
                        bytes_received=p[5],
                        bytes_sent=p[6],
                        connected_since=p[7],
                        username=p[9] if len(p) > 9 else "",
                    )
                )
    return clients


_IPSEC_IKE_RE = re.compile(
    r"^(?P<name>\S+):\s+#(?P<id>\d+),\s+(?P<state>[A-Z_]+),\s+(?P<ver>IKEv\d)"
)
_IPSEC_CHILD_RE = re.compile(
    r"^\s{2}(?P<name>\S+):\s+#\d+,\s+(?:reqid\s+\d+,\s+)?(?P<state>[A-Z_]+),\s+(?P<mode>[A-Z]+)"
)
_IPSEC_BYTES_IN_RE = re.compile(r"^\s+in\s+\S+,\s+(\d+)\s+bytes,\s+(\d+)\s+packets")
_IPSEC_BYTES_OUT_RE = re.compile(r"^\s+out\s+\S+,\s+(\d+)\s+bytes,\s+(\d+)\s+packets")
_CARP_RE = re.compile(
    r"carp:\s+(?P<state>[A-Z]+)\s+vhid\s+(?P<vhid>\d+)"
    r"(?:\s+advbase\s+(?P<advbase>\d+)\s+advskew\s+(?P<advskew>\d+))?"
)


def parse_ipsec_sas(text: str) -> list[IPsecSA]:
    """Parse ``swanctl --list-sas`` output into structured IKE + Child SA records."""
    sas: list[IPsecSA] = []
    cur_sa: IPsecSA | None = None
    cur_child: IPsecChildSA | None = None

    for raw in text.splitlines():
        if not raw.strip():
            continue

        ike_match = _IPSEC_IKE_RE.match(raw)
        if ike_match:
            cur_sa = IPsecSA(
                name=ike_match.group("name"),
                ike_id=ike_match.group("id"),
                state=ike_match.group("state"),
                ike_version=ike_match.group("ver"),
            )
            sas.append(cur_sa)
            cur_child = None
            continue

        if cur_sa is None:
            continue

        stripped = raw.strip()
        if raw.startswith("  local ") and not raw.startswith("    "):
            cur_sa.local_host = stripped.split(None, 1)[1] if " " in stripped else None
            continue
        if raw.startswith("  remote ") and not raw.startswith("    "):
            cur_sa.remote_host = stripped.split(None, 1)[1] if " " in stripped else None
            continue

        child_match = _IPSEC_CHILD_RE.match(raw)
        if child_match:
            cur_child = IPsecChildSA(
                name=child_match.group("name"),
                state=child_match.group("state"),
                mode=child_match.group("mode"),
            )
            cur_sa.children.append(cur_child)
            continue

        if cur_child is not None:
            m_in = _IPSEC_BYTES_IN_RE.match(raw)
            if m_in:
                cur_child.bytes_in = int(m_in.group(1))
                cur_child.packets_in = int(m_in.group(2))
                continue
            m_out = _IPSEC_BYTES_OUT_RE.match(raw)
            if m_out:
                cur_child.bytes_out = int(m_out.group(1))
                cur_child.packets_out = int(m_out.group(2))
                continue
            if stripped.startswith("local ") and not stripped.startswith("local '"):
                cur_child.local_ts.append(stripped.split(None, 1)[1])
            elif stripped.startswith("remote ") and not stripped.startswith("remote '"):
                cur_child.remote_ts.append(stripped.split(None, 1)[1])

    return sas


def parse_wireguard_status(text: str) -> list[WireGuardInterface]:
    """Parse ``wg show`` output into structured interfaces and peers.

    ``wg show`` never outputs private keys; only public keys and peer telemetry
    are present.
    """
    interfaces: list[WireGuardInterface] = []
    cur_iface: WireGuardInterface | None = None
    cur_peer: WireGuardPeer | None = None

    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped:
            continue

        if raw.startswith("interface:"):
            name = raw.split(":", 1)[1].strip()
            cur_iface = WireGuardInterface(name=name)
            interfaces.append(cur_iface)
            cur_peer = None
            continue

        if cur_iface is None:
            continue

        if stripped.startswith("peer:"):
            cur_peer = WireGuardPeer(public_key=stripped.split(":", 1)[1].strip())
            cur_iface.peers.append(cur_peer)
            continue

        if ":" not in stripped:
            continue

        key, value = (part.strip() for part in stripped.split(":", 1))
        if cur_peer is None:
            if key == "public key":
                cur_iface.public_key = value
            elif key == "listening port" and value.isdigit():
                cur_iface.listening_port = int(value)
        else:
            if key == "endpoint":
                cur_peer.endpoint = value
            elif key == "allowed ips":
                cur_peer.allowed_ips = [ip.strip() for ip in value.split(",") if ip.strip()]
            elif key == "latest handshake":
                cur_peer.latest_handshake = value
            elif key == "transfer":
                parts = [p.strip() for p in value.split(",")]
                if parts:
                    cur_peer.transfer_rx = parts[0].removesuffix(" received").strip()
                if len(parts) > 1:
                    cur_peer.transfer_tx = parts[1].removesuffix(" sent").strip()
            elif key == "persistent keepalive":
                cur_peer.persistent_keepalive = value

    return interfaces


def parse_carp_vips(ifconfig_text: str) -> list[CARPVirtualIP]:
    """Extract CARP Virtual IP states (MASTER/BACKUP/INIT) from ``ifconfig`` output."""
    vips: list[CARPVirtualIP] = []
    cur_iface: str | None = None
    vhid_to_ip: dict[tuple[str, int], str] = {}

    # First pass: collect inet lines carrying `vhid N`
    for raw in ifconfig_text.splitlines():
        if not raw:
            continue
        if not raw.startswith(("\t", " ")):
            cur_iface = raw.split(":", 1)[0].strip()
            continue
        if cur_iface is None:
            continue
        stripped = raw.strip()
        if stripped.startswith("inet ") and "vhid " in stripped:
            parts = stripped.split()
            try:
                vhid_idx = parts.index("vhid")
                vhid_to_ip[(cur_iface, int(parts[vhid_idx + 1]))] = parts[1]
            except (ValueError, IndexError):
                pass

    # Second pass: collect `carp:` status blocks
    cur_iface = None
    for raw in ifconfig_text.splitlines():
        if not raw:
            continue
        if not raw.startswith(("\t", " ")):
            cur_iface = raw.split(":", 1)[0].strip()
            continue
        if cur_iface is None:
            continue
        m = _CARP_RE.search(raw)
        if m:
            vhid = int(m.group("vhid"))
            vips.append(
                CARPVirtualIP(
                    interface=cur_iface,
                    state=m.group("state"),
                    vhid=vhid,
                    advbase=int(m.group("advbase")) if m.group("advbase") else None,
                    advskew=int(m.group("advskew")) if m.group("advskew") else None,
                    vip=vhid_to_ip.get((cur_iface, vhid)),
                )
            )

    return vips
