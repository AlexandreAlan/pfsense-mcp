"""SSH transport. Shells out to the system ``ssh`` binary — no Python SSH lib.

Why subprocess over Paramiko: smaller dependency tree, natively reuses
``~/.ssh/config`` (ProxyJump, IdentityFile, ControlMaster, custom ports), and
is audit-friendlier. Non-zero exit codes are mapped to ``SSHError`` unless
explicitly permitted (e.g. ``grep`` returning exit code 1 on zero matches).
"""

from __future__ import annotations

import datetime
import json
import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import guardrails

# Serialize SSH calls — pfSense isn't built for parallel pfctl reads and we
# don't want one slow tool call starving the others.
_ssh_lock = threading.Lock()


def _timeout_seconds() -> int:
    return int(os.environ.get("PFSENSE_MCP_TIMEOUT", "15"))


def _max_bytes() -> int:
    # 2 MiB default: avoids silently truncating `pfctl -sr -vv` (~80 KiB on a
    # busy firewall) or non-trivial config.xml files.
    return int(os.environ.get("PFSENSE_MCP_MAX_BYTES", str(2 * 1024 * 1024)))


def _audit_log_path() -> Path:
    default_path = Path.home() / ".local" / "state" / "pfsense-mcp" / "audit.jsonl"
    return Path(os.environ.get("PFSENSE_MCP_AUDIT_LOG", str(default_path)))


def _strict_host_key_checking() -> str:
    val = os.environ.get("PFSENSE_MCP_STRICT_HOST_KEY", "accept-new").strip().lower()
    if val not in {"yes", "accept-new"}:
        return "accept-new"
    return val


class SSHError(RuntimeError):
    """Raised when an SSH command fails or times out."""


@dataclass(frozen=True)
class SSHResult:
    command_executed: str
    stdout: str
    exit_code: int
    truncated: bool
    duration_ms: int


def run(
    ssh_alias: str,
    command: str,
    *,
    tool_name: str = "unknown",
    ok_exit_codes: tuple[int, ...] = (0,),
) -> SSHResult:
    """Run a single read-only command on the given SSH host alias.

    ``ssh_alias`` must be a Host alias from ``~/.ssh/config``; credential
    handling stays strictly inside OpenSSH.
    """
    guardrails.validate_command(command)

    if not _is_safe_alias(ssh_alias):
        raise SSHError(f"SSH alias inválido: {ssh_alias!r}")

    timeout = _timeout_seconds()
    max_bytes = _max_bytes()

    argv = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        f"StrictHostKeyChecking={_strict_host_key_checking()}",
        "--",
        ssh_alias,
        command,
    ]

    start = time.monotonic()
    with _ssh_lock:
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as e:
            duration_ms = int((time.monotonic() - start) * 1000)
            _audit(
                ssh_alias=ssh_alias,
                tool=tool_name,
                command=command,
                exit_code=-1,
                bytes_out=0,
                truncated=False,
                duration_ms=duration_ms,
                error="timeout",
            )
            raise SSHError(f"Timeout ({timeout}s) executando: {command!r}") from e

    duration_ms = int((time.monotonic() - start) * 1000)
    stdout = proc.stdout or ""
    stderr = (proc.stderr or "").strip()
    truncated = False

    encoded = stdout.encode("utf-8")
    if len(encoded) > max_bytes:
        stdout = encoded[:max_bytes].decode("utf-8", errors="ignore")
        truncated = True

    is_ok = proc.returncode in ok_exit_codes and not (proc.returncode != 0 and stderr)

    _audit(
        ssh_alias=ssh_alias,
        tool=tool_name,
        command=command,
        exit_code=proc.returncode,
        bytes_out=len(stdout),
        truncated=truncated,
        duration_ms=duration_ms,
        error=stderr[:500] if not is_ok else None,
    )

    if not is_ok:
        raise SSHError(
            f"SSH retornou {proc.returncode} em {ssh_alias!r}: {stderr[:300]}"
        )

    return SSHResult(
        command_executed=command,
        stdout=stdout,
        exit_code=proc.returncode,
        truncated=truncated,
        duration_ms=duration_ms,
    )


def _is_safe_alias(alias: str) -> bool:
    if not alias or len(alias) > 64 or alias.startswith("-"):
        return False
    return all(c.isalnum() or c in "-_." for c in alias)


def _audit(**fields: object) -> None:
    audit_path = _audit_log_path()
    try:
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime.now(datetime.UTC).isoformat()
        entry = {"ts": now, **fields}
        with audit_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        # Audit log failure must not break the tool call. Stderr is the fallback.
        print(f"[pfsense-mcp] audit log write failed: {fields!r}", file=sys.stderr)
