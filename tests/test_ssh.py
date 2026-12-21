"""SSH transport tests (mocked subprocess — no live SSH needed)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from pfsense_mcp import guardrails, ssh


def _fake_completed(stdout: str = "", stderr: str = "", returncode: int = 0):
    return subprocess.CompletedProcess(
        args=["ssh"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_ssh_run_executes_allowed_command_and_writes_audit(tmp_path: Path, monkeypatch):
    audit_file = tmp_path / "audit.jsonl"
    monkeypatch.setenv("PFSENSE_MCP_AUDIT_LOG", str(audit_file))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _fake_completed("up 10 days\n"))

    res = ssh.run("pfsense-acme", "uptime", tool_name="firewall_system_info")
    assert res.stdout == "up 10 days\n"
    assert res.truncated is False

    lines = audit_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["ssh_alias"] == "pfsense-acme"
    assert entry["tool"] == "firewall_system_info"
    assert entry["command"] == "uptime"
    assert entry["exit_code"] == 0


def test_ssh_run_allows_grep_empty_match_exit_code_1(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PFSENSE_MCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _fake_completed("", "", returncode=1))

    res = ssh.run(
        "pfsense-acme",
        "grep -E -- 'nomatch' /var/log/filter.log",
        tool_name="firewall_search_log",
        ok_exit_codes=(0, 1),
    )
    assert res.stdout == ""
    assert res.exit_code == 1


def test_ssh_run_still_raises_on_exit_code_1_with_stderr(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PFSENSE_MCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: _fake_completed("", "Permission denied", returncode=1),
    )

    with pytest.raises(ssh.SSHError, match="Permission denied"):
        ssh.run(
            "pfsense-acme",
            "grep -E -- 'test' /var/log/filter.log",
            tool_name="firewall_search_log",
            ok_exit_codes=(0, 1),
        )


def test_ssh_run_truncates_output_at_max_bytes(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("PFSENSE_MCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("PFSENSE_MCP_MAX_BYTES", "10")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: _fake_completed("A" * 100))

    res = ssh.run("pfsense-acme", "uptime")
    assert res.truncated is True
    assert len(res.stdout) == 10


def test_ssh_run_rejects_forbidden_command_before_subprocess(monkeypatch):
    called = False

    def _boom(*a, **kw):
        nonlocal called
        called = True
        return _fake_completed()

    monkeypatch.setattr(subprocess, "run", _boom)
    with pytest.raises(guardrails.CommandRejected):
        ssh.run("pfsense-acme", "reboot")
    assert called is False


def test_ssh_run_rejects_flag_injection_alias():
    with pytest.raises(ssh.SSHError):
        ssh.run("-oProxyCommand=sh", "uptime")
