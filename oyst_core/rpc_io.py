"""Newline-framed JSON-RPC socket I/O helpers."""

from __future__ import annotations

import socket
import time

# Methods that may run for a long time (scans, installs, bootstrap).
LONG_RPC_METHODS = frozenset(
    {
        "job.start",
        "job.cancel",
        "rkhunter.scan",
        "rkhunter.update",
        "rkhunter.propupd",
        "rkhunter.resolve",
        "history.handle_open",
        "quarantine.restore_withdrawn",
        "quarantine.delete_all",
        "finding.do",
        "setup.run",
        "pack.install",
        "runtime.install",
        "runtime.remove",
        "runtime.bootstrap",
        "runtime.update",
        "maintenance.bootstrap",
        "maintenance.post-update",
        "updates.apply",
        "schedule.run",
        "clamav.clamd.ensure",
        "services.set",
        "helper.install",
        "auth.grant_service_lifecycle",
        "auth.revoke_service_lifecycle",
        "fail2ban.unban",
        "fail2ban.banned",
        "fail2ban.jail_enable",
        "fail2ban.jail_disable",
        "fail2ban.reload",
        "firewall.ensure_enable",
        "firewall.set_enabled",
        "firewall.select",
        "firewall.ufw_rule",
        "firewall.ufw_batch",
        "firewall.ufw_default",
        "firewall.firewalld_port",
        "firewall.firewalld_service",
        "firewall.firewalld_reload",
        "firewall.firewalld_rich_rule",
        "clamonacc.enable",
        "clamonacc.disable",
        "clamonacc.start",
        "clamonacc.stop",
        "clamonacc.add_path",
        "clamonacc.remove_path",
        "clamonacc.ensure_fdpass",
        "clamonacc.ensure_prevention",
        "virusevent.ensure",
        "clamav.ensure_disable_cache",
        "schedule.apply",
        "schedule.enable_linger",
        "schedule.install",
        "news.refresh",
        "updates.check",
        "history.export",
        "history.export_all",
    }
)

DEFAULT_TIMEOUT_SEC = 30.0
LONG_TIMEOUT_SEC = 7200.0
_RECV_CHUNK = 65536


def timeout_for_method(method: str) -> float:
    if method in LONG_RPC_METHODS:
        return LONG_TIMEOUT_SEC
    return DEFAULT_TIMEOUT_SEC


def recv_framed(
    conn: socket.socket,
    *,
    max_bytes: int = 16 * 1024 * 1024,
    deadline_sec: float | None = None,
) -> bytes:
    """Read until newline (JSON-RPC frame delimiter) or connection close.

    ``deadline_sec`` bounds the *whole* frame read (not each recv), so a peer
    trickling one byte per timeout window cannot hold the connection forever.
    Raises ``TimeoutError`` (an ``OSError``) when the deadline passes.
    """
    chunks: list[bytes] = []
    total = 0
    deadline = None if deadline_sec is None else time.monotonic() + deadline_sec
    while True:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("RPC frame read deadline exceeded")
            conn.settimeout(remaining)
        chunk = conn.recv(_RECV_CHUNK)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if total > max_bytes:
            raise OSError("RPC frame exceeds maximum size")
        if b"\n" in chunk:
            break
    return b"".join(chunks)
