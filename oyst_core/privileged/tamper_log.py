"""Append-only record of what the guard put right and who changed protection."""

from __future__ import annotations

import contextlib
import json
import os
from typing import Any

from oyst_core import system_paths, uq_diag
from oyst_core.policy import now_iso

MAX_LINES = 500
# What is also a problem for uQ's Settings › Problems (uq/diag/oysterav.toml). The guard runs as
# a systemd service, so its stderr is the journal; a person's terminal has the message already.
PROBLEMS = {
    "guard.fixed": "[OYSTERAV-009]",
    "guard.altered": "[OYSTERAV-011]",
    "vault.full": "[OYSTERAV-012]",
}


def caller_uid() -> int:
    """Who asked: the user behind pkexec, else whoever is running this."""
    raw = os.environ.get("PKEXEC_UID", "")
    return int(raw) if raw.isdigit() else os.getuid()


def caller_name() -> str:
    import pwd

    uid = caller_uid()
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def record(kind: str, message: str, **data: Any) -> dict[str, Any]:
    """Add one line; the file is world-readable so the desktop can show it."""
    event: dict[str, Any] = {"at": now_iso(), "kind": kind, "message": message[:300]}
    if kind in PROBLEMS and uq_diag.is_journal():
        uq_diag.problem("oyst-helper", f"{PROBLEMS[kind]} {message}")
    if data:
        event["data"] = data
    path = system_paths.TAMPER_LOG
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    with contextlib.suppress(OSError):
        if not path.is_symlink():
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    lines.append(json.dumps(event, ensure_ascii=True, sort_keys=True))
    from oyst_core.privileged.safe_write import write_text_nofollow

    write_text_nofollow(path, "\n".join(lines[-MAX_LINES:]) + "\n", mode=0o644)
    return event
