"""Command allowlist and runtime safety checks.

Every command sent over SSH MUST match one of the regexes in ALLOWED.
This is the last line of defense — if a tool builder forgets to validate,
this catches it. Tests in tests/test_guardrails.py lock the contract.
"""

from __future__ import annotations

import os
import re

# Hard-coded allowlist. ADD new entries only after auditing for shell metachars.
# Every entry must:
#   - match exactly one shape of read-only command
#   - reject any form of `;`, `&&`, `|`, `>`, `<`, `` ` ``, `$(`, backticks
#
# Parameters are validated by Pydantic in the tool layer before reaching here.
_LOG = r"(filter|system|dhcpd|resolver|gateways|openvpn)"
_GREP_PAT = r"'[A-Za-z0-9 ._:/+@%=,*?-]{1,200}'"
# squidGuard's block log is not a pfSense syslog file — it lives under the
# package's own logdir (see `logdir` in squidGuard.conf), never rotated by
# clog, so it always reads as plain text regardless of pfSense version.
_SQUIDGUARD_LOG = r"/var/squidGuard/log/block\.log"

# Safe config/system files readable by firewall_read_file.
# Extend this tuple — never allow wildcards or user-controlled paths.
SAFE_FILE_PATHS: tuple[str, ...] = (
    "/usr/local/etc/squid/squid.conf",
    "/usr/local/etc/squid/squid_base.conf",
    "/usr/local/etc/squidGuard/squidGuard.conf",
    "/var/cron/tabs/root",
    "/etc/crontab",
    "/usr/local/etc/snort/snort.conf",
    "/usr/local/etc/clamav/clamd.conf",
    "/usr/local/etc/c-icap/c-icap.conf",
    "/usr/local/etc/c-icap/squidclamav.conf",
)

ALLOWED: list[re.Pattern[str]] = [
    # pfctl -si | -sr | -sn | -sa | -sT | -ss (status, rules, NAT, all, tables, states)
    re.compile(r"^pfctl -s[rinaTs]( -vv)?$"),
    # pfctl -ss | grep -E -- <pattern> (server-side filter on state table)
    re.compile(rf"^pfctl -ss \| grep -E -- {_GREP_PAT}$"),
    # pfctl -t <alias> -T show
    re.compile(r"^pfctl -t [A-Za-z0-9_-]+ -T show$"),
    # Read config.xml verbatim (secrets are redacted before returning to LLM)
    re.compile(r"^cat /cf/conf/config\.xml$"),
    # Interface state
    re.compile(r"^ifconfig$"),
    re.compile(r"^ifconfig -l$"),
    # System identity
    re.compile(r"^uname -a$"),
    re.compile(r"^cat /etc/version$"),
    re.compile(r"^uptime$"),
    # Installed packages
    re.compile(r"^pkg info$"),
    re.compile(r"^pkg info -a$"),
    # Diagnostics — CPU/process activity (read-only)
    re.compile(r"^top -bSHd 2 -s 1 [0-9]{1,2}$"),
    re.compile(r"^sysctl -n hw\.(model|ncpu|physmem)$"),
    re.compile(r"^vmstat -i$"),
    re.compile(r"^vmstat$"),
    # Services: full process list for service status detection
    re.compile(r"^ps -axo pid,stat,time,command$"),
    # DHCP active leases
    re.compile(r"^cat /var/dhcpd/var/db/dhcpd\.leases$"),
    # Routing table
    re.compile(r"^netstat -rn -f inet$"),
    re.compile(r"^netstat -rn -f inet6$"),
    # ARP table: IP -> MAC mapping on local segments
    re.compile(r"^arp -an$"),
    # Listening ports: which service is bound to which port/interface
    re.compile(r"^sockstat -4 -l$"),
    # Disk usage
    re.compile(r"^df -h$"),
    # Traffic shaper queues
    re.compile(r"^pfctl -sq$"),
    re.compile(r"^pfctl -sq -v$"),
    # Anchors list
    re.compile(r"^pfctl -sA$"),
    # OpenVPN server status files (server1..server99)
    re.compile(r"^cat /var/etc/openvpn/server[0-9]{1,2}\.status$"),
    re.compile(r"^ls -1 /var/etc/openvpn/$"),
    # IPsec (strongSwan VICI) read-only SA listing
    re.compile(r"^/usr/local/sbin/swanctl --list-sas$"),
    # WireGuard read-only status (`wg show` NEVER prints private keys;
    # `wg show all dump` and `wg showconf` are intentionally excluded)
    re.compile(r"^/usr/local/bin/wg show$"),
    # CARP / High Availability kernel state (read-only)
    re.compile(r"^sysctl net\.inet\.carp$"),
    # Logs (read-only)
    # pfSense >= 2.7 stores logs as plain text -> tail/grep directly.
    # pfSense <= 2.6 uses clog (circular binary log) -> clog reader.
    re.compile(rf"^tail -n [0-9]{{1,4}} /var/log/{_LOG}\.log$"),
    re.compile(rf"^clog /var/log/{_LOG}\.log$"),
    re.compile(rf"^/usr/local/sbin/clog /var/log/{_LOG}\.log$"),
    re.compile(rf"^grep -E -- {_GREP_PAT} /var/log/{_LOG}\.log$"),
    re.compile(rf"^clog /var/log/{_LOG}\.log \| grep -E -- {_GREP_PAT}$"),
    re.compile(rf"^/usr/local/sbin/clog /var/log/{_LOG}\.log \| grep -E -- {_GREP_PAT}$"),
    # squidGuard block log (always plain text)
    re.compile(rf"^tail -n [0-9]{{1,4}} {_SQUIDGUARD_LOG}$"),
    re.compile(rf"^grep -E -- {_GREP_PAT} {_SQUIDGUARD_LOG}$"),
    # Read known-safe config/system files (firewall_read_file)
    re.compile(
        r"^cat (?:"
        + "|".join(re.escape(p) for p in SAFE_FILE_PATHS)
        + r")$"
    ),
]

# Explicit deny — these never pass even if accidentally added above.
# Belt and suspenders: any match here aborts before the allowlist check.
FORBIDDEN_SUBSTRINGS = (
    "pfctl -F",  # flush
    "pfctl -d",  # disable
    "pfctl -e",  # enable
    "/etc/rc.",  # any rc.* script
    "pfSsh.php",  # pfSense shell helper (can write config)
    "playback",  # pfSsh playback
    "reboot",
    "shutdown",
    "halt",
    "kill",
    "rm ",
    "mv ",
    "cp ",
    "echo ",
    "tee ",
    " > ",  # any redirect-to-file
    " >> ",
    " | sh",
    " | bash",
    "&&",
    ";",
    "`",
    "$(",
    "\n",
    "\r",
)


class CommandRejected(PermissionError):
    """The proposed command is not in the allowlist."""


def assert_readonly_env() -> None:
    """Refuse to run if PFSENSE_MCP_READONLY != '1'.

    This server has no write path in code. Requiring an explicit read-only
    flag ensures misconfigured deployments abort visibly at startup.
    """
    if os.environ.get("PFSENSE_MCP_READONLY") != "1":
        raise RuntimeError(
            "PFSENSE_MCP_READONLY=1 não está definida. Server recusa subir sem essa flag."
        )


def validate_command(command: str) -> str:
    """Return the command unchanged if it passes; raise CommandRejected otherwise."""
    if not command or len(command) > 512:
        raise CommandRejected(f"Comando vazio ou >512 chars: {command!r}")

    for bad in FORBIDDEN_SUBSTRINGS:
        if bad in command:
            raise CommandRejected(
                f"Comando contém substring proibida {bad!r}: {command!r}"
            )

    for pattern in ALLOWED:
        if pattern.fullmatch(command):
            return command

    raise CommandRejected(f"Comando fora do allowlist: {command!r}")


def validate_file_path(path: str) -> str:
    """Return path unchanged if it is in SAFE_FILE_PATHS; raise ValueError otherwise."""
    if path in SAFE_FILE_PATHS:
        return path
    raise ValueError(
        f"Caminho não permitido: {path!r}. "
        f"Caminhos seguros: {', '.join(SAFE_FILE_PATHS)}"
    )


def escape_grep_pattern(pattern: str) -> str:
    """Sanitize a grep pattern to the conservative charset allowed by the regex.

    Rejects anything outside [A-Za-z0-9 ._:/+@%=,*?-]. Tools must call this
    before composing any grep command.
    """
    if not pattern or len(pattern) > 200:
        raise ValueError("Padrão de grep vazio ou >200 chars")
    if not re.fullmatch(r"[A-Za-z0-9 ._:/+@%=,*?-]{1,200}", pattern):
        raise ValueError(
            f"Padrão de grep contém caractere fora do conjunto permitido: {pattern!r}"
        )
    return pattern
