"""MCP server registration and tool behavior tests."""

from __future__ import annotations

import pytest

from pfsense_mcp import config, server, ssh


@pytest.fixture
def acme_env(monkeypatch):
    monkeypatch.setenv("PFSENSE_SSH_HOST", "pfsense-acme")
    monkeypatch.setenv("PFSENSE_MCP_READONLY", "1")
    config.reset_cache()
    server._pfsense_version.cache_clear()
    yield
    config.reset_cache()
    server._pfsense_version.cache_clear()


@pytest.mark.asyncio
async def test_all_25_tools_registered_as_readonly():
    tools = await server.mcp.list_tools()
    assert len(tools) == 25
    for tool in tools:
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False


def test_firewall_get_config_xml_redacts_secrets(acme_env, monkeypatch):
    fake_xml = (
        "<pfsense><system><hostname>fw-acme</hostname>"
        "<user><name>admin</name><bcrypt-hash>$2b$10$secret</bcrypt-hash></user>"
        "</system></pfsense>"
    )
    monkeypatch.setattr(
        ssh,
        "run",
        lambda alias, cmd, **kw: ssh.SSHResult(
            command_executed=cmd,
            stdout=fake_xml,
            exit_code=0,
            truncated=False,
            duration_ms=12,
        ),
    )

    resp = server.firewall_get_config_xml(xpath="/pfsense/system")
    payload = resp["result"]
    assert payload["secrets_redacted"] == 1
    assert "$2b$10$secret" not in payload["matches"][0]
    assert "[REDACTED]" in payload["matches"][0]
    assert "fw-acme" in payload["matches"][0]


def test_firewall_search_log_returns_empty_list_on_no_match(acme_env, monkeypatch):
    def _fake_run(alias, cmd, **kw):
        if cmd == "cat /etc/version":
            return ssh.SSHResult(cmd, "2.7.2-RELEASE\n", 0, False, 5)
        assert kw.get("ok_exit_codes") == (0, 1)
        return ssh.SSHResult(cmd, "", 1, False, 8)

    monkeypatch.setattr(ssh, "run", _fake_run)
    resp = server.firewall_search_log(log="filter", pattern="no-such-ip")
    assert resp["result"] == []
