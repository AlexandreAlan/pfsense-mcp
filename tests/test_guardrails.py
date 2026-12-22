"""Lock the security contract: every allowed command stays allowed,
every forbidden command stays rejected."""

from __future__ import annotations

import pytest

from pfsense_mcp import guardrails
from pfsense_mcp.guardrails import (
    SAFE_FILE_PATHS,
    CommandRejected,
    assert_readonly_env,
    escape_grep_pattern,
    validate_command,
    validate_file_path,
)

ALLOWED_COMMANDS = [
    "pfctl -sr",
    "pfctl -sr -vv",
    "pfctl -sn",
    "pfctl -sT",
    "pfctl -si",
    "pfctl -sa",
    "pfctl -t MyAlias -T show",
    "pfctl -t bogons -T show",
    "cat /cf/conf/config.xml",
    "ifconfig",
    "ifconfig -l",
    "uname -a",
    "cat /etc/version",
    "uptime",
    "pkg info",
    "pkg info -a",
    "tail -n 200 /var/log/system.log",
    "tail -n 5 /var/log/filter.log",
    "clog /var/log/filter.log",
    "/usr/local/sbin/clog /var/log/filter.log",
    "clog /var/log/filter.log | grep -E -- 'block.*198.51.100.10'",
    "/usr/local/sbin/clog /var/log/filter.log | grep -E -- 'block.*198.51.100.10'",
    # states (pfctl -ss) and its grep filter
    "pfctl -ss",
    "pfctl -ss -vv",
    "pfctl -ss | grep -E -- '1194'",
    "pfctl -ss | grep -E -- '192.168.10.20'",
    # plain-text log grep (pfSense >= 2.7, no clog)
    "grep -E -- 'block.*198.51.100.10' /var/log/filter.log",
    "grep -E -- 'openvpn' /var/log/system.log",
    # diagnostics — CPU/process activity
    "top -bSHd 2 -s 1 20",
    "top -bSHd 2 -s 1 5",
    "sysctl -n hw.model",
    "sysctl -n hw.ncpu",
    "sysctl -n hw.physmem",
    "vmstat -i",
    "vmstat",
    # services
    "ps -axo pid,stat,time,command",
    # dhcp leases
    "cat /var/dhcpd/var/db/dhcpd.leases",
    # routing
    "netstat -rn -f inet",
    "netstat -rn -f inet6",
    # arp
    "arp -an",
    # listening ports
    "sockstat -4 -l",
    # disk
    "df -h",
    # queues / anchors
    "pfctl -sq",
    "pfctl -sq -v",
    "pfctl -sA",
    # openvpn status
    "cat /var/etc/openvpn/server1.status",
    "cat /var/etc/openvpn/server12.status",
    "ls -1 /var/etc/openvpn/",
    # ipsec / wireguard / carp (strictly read-only)
    "/usr/local/sbin/swanctl --list-sas",
    "/usr/local/bin/wg show",
    "sysctl net.inet.carp",
    # openvpn log
    "tail -n 100 /var/log/openvpn.log",
    "grep -E -- 'openvpn' /var/log/openvpn.log",
    # squidGuard block log
    "tail -n 200 /var/squidGuard/log/block.log",
    "grep -E -- 'john.doe' /var/squidGuard/log/block.log",
    # safe package config files
    *[f"cat {path}" for path in SAFE_FILE_PATHS],
]


@pytest.mark.parametrize("cmd", ALLOWED_COMMANDS)
def test_allowed_commands_pass(cmd):
    assert validate_command(cmd) == cmd


FORBIDDEN_COMMANDS = [
    "pfctl -F all",
    "pfctl -d",
    "pfctl -e",
    "reboot",
    "shutdown -r now",
    "/etc/rc.reload_all",
    "pfctl -sr; rm /tmp/x",
    "pfctl -sr && reboot",
    "pfctl -sr | sh",
    "pfctl -sr > /tmp/leak",
    "cat /cf/conf/config.xml > /tmp/leak",
    "pfctl -sr `whoami`",
    "pfctl -sr $(id)",
    "pfctl -sr\nreboot",
    "echo hi",
    "rm /tmp/foo",
    "pfSsh.php playback enableallowwrite",
    "tail -n 999999 /var/log/system.log",
    "tail -n 100 /etc/passwd",
    "pfctl -t evil; rm -rf / -T show",
    "cat /cf/conf/config.xml /etc/passwd",
    "pfctl -t ../../etc/passwd -T show",
    "grep -E -- 'x' /etc/passwd",
    "grep -E -- 'x' /var/log/secret.log",
    "pfctl -ss | grep -E -- 'x' ; rm -rf /",
    "pfctl -ss | sh",
    "top",
    "top -bSHd 2 -s 1 20; rm -rf /",
    "sysctl -n kern.securelevel",
    "sysctl -a",
    "sysctl net.inet.carp.demotion=10",
    "/usr/local/bin/wg show all dump",
    "/usr/local/bin/wg showconf tun_wg0",
    "/usr/local/bin/wg show tun_wg0 private-key",
    "/usr/local/sbin/swanctl --load-all",
    "/usr/local/sbin/swanctl --terminate --ike con1000",
    "vmstat -i | sh",
    "cat /var/dhcpd/var/db/dhcpd.leases /etc/passwd",
    "cat /var/etc/openvpn/server1.status /etc/passwd",
    "cat /var/etc/openvpn/../passwd",
    "cat /var/etc/openvpn/server999.status",
    "netstat -rn -f inet; rm -rf /",
    "arp -an | sh",
    "df -h /etc/passwd",
    "sockstat -4 -l | sh",
    "ps -axo pid,stat,time,command | sh",
    "tail -n 200 /var/squidGuard/log/../../../etc/passwd",
    "grep -E -- 'x' /var/squidGuard/log/access.log",
    "tail -n 200 /var/squidGuard/log/block.log | sh",
    "cat /etc/master.passwd",
    "cat /usr/local/etc/squid/../../etc/passwd",
]


@pytest.mark.parametrize("cmd", FORBIDDEN_COMMANDS)
def test_forbidden_commands_rejected(cmd):
    with pytest.raises(CommandRejected):
        validate_command(cmd)


def test_empty_and_oversized_rejected():
    with pytest.raises(CommandRejected):
        validate_command("")
    with pytest.raises(CommandRejected):
        validate_command("pfctl -sr " + "A" * 600)


def test_assert_readonly_env_fails_without_flag(monkeypatch):
    monkeypatch.delenv("PFSENSE_MCP_READONLY", raising=False)
    with pytest.raises(RuntimeError, match="READONLY"):
        assert_readonly_env()


def test_assert_readonly_env_passes_with_flag(monkeypatch):
    monkeypatch.setenv("PFSENSE_MCP_READONLY", "1")
    assert_readonly_env()


@pytest.mark.parametrize("path", SAFE_FILE_PATHS)
def test_validate_file_path_allows_known_paths(path):
    assert validate_file_path(path) == path


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "/cf/conf/config.xml",
        "/usr/local/etc/squid/../passwd",
        "",
        "/usr/local/etc/squid/squid.conf; id",
    ],
)
def test_validate_file_path_rejects_unknown_paths(bad_path):
    with pytest.raises(ValueError):
        validate_file_path(bad_path)


def test_escape_grep_pattern_accepts_safe_chars():
    assert escape_grep_pattern("block 198.51.100.10") == "block 198.51.100.10"
    assert escape_grep_pattern("sshd.*Accepted") == "sshd.*Accepted"


@pytest.mark.parametrize(
    "bad",
    [
        "foo;bar",
        "foo|bar",
        "foo`bar`",
        "foo$(bar)",
        "foo'bar",
        'foo"bar',
        "foo\\bar",
        "foo<bar",
        "foo>bar",
        "foo\nbar",
        "",
        "A" * 300,
    ],
)
def test_escape_grep_pattern_rejects_unsafe(bad):
    with pytest.raises(ValueError):
        escape_grep_pattern(bad)


def test_escape_grep_pattern_accepts_regex_metachars():
    assert escape_grep_pattern("block.*from") == "block.*from"
    assert escape_grep_pattern("foo?bar") == "foo?bar"


def test_forbidden_substring_list_has_real_threats():
    expected = ["pfctl -F", "pfctl -d", "reboot", ";", "&&", "`", "$(", "\n"]
    for token in expected:
        assert token in guardrails.FORBIDDEN_SUBSTRINGS
