"""Protection policy: the settings an administrator has locked.

``/etc/oysterav/policy.toml`` is root-owned. Everyone may read it; only the
polkit helper writes it. Locked values win over the user's own config, so
switching real-time protection off, adding an exclusion or stopping scheduled
scans takes an administrator's password instead of an edit to a dotfile.
"""

from __future__ import annotations

import json
import os
import stat
import tomllib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from oyst_core import system_paths

# Settings that weaken protection when changed. Nothing else can be locked.
PROTECTED_KEYS: tuple[str, ...] = (
    "clamonacc.enabled",
    "clamonacc.prevention",
    "clamonacc.paths",
    "clamonacc.exclude_paths",
    "scan.exclude_dirs",
    "clamav.ignore_sigs",
    "quarantine.auto",
    "quarantine.keep_days",
    "quarantine.max_mb",
    "schedule.enabled",
    "schedule.profile",
    "schedule.frequency",
    "schedule.time",
    "schedule.weekday",
    "schedule.on_calendar",
    "schedule.quarantine",
)
_MAX_POLICY_BYTES = 256 * 1024


@dataclass(frozen=True)
class Policy:
    exists: bool = False
    protection: str = "off"
    locked: dict[str, Any] = field(default_factory=dict)
    changed_at: str = ""
    changed_by: str = ""
    off_reason: str = ""
    scan_user: str = ""

    @property
    def on(self) -> bool:
        return self.exists and self.protection == "on"


def _read_trusted(path: Any) -> bytes | None:
    """The file's bytes when it is a root-owned regular file others can't write."""
    try:
        fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_POLICY_BYTES:
            return None
        if st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o022:
            return None
        return os.read(fd, _MAX_POLICY_BYTES)
    except OSError:
        return None
    finally:
        os.close(fd)


def load_policy() -> Policy:
    raw = _read_trusted(system_paths.POLICY_FILE)
    if raw is None:
        return Policy()
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        # Unreadable policy: keep protection on with nothing locked, never "off".
        return Policy(exists=True, protection="on")
    locked_raw = data.get("locked")
    locked = {
        key: value
        for key, value in (locked_raw.items() if isinstance(locked_raw, dict) else ())
        if key in PROTECTED_KEYS
    }
    return Policy(
        exists=True,
        protection="off" if data.get("protection") == "off" else "on",
        locked=locked,
        changed_at=str(data.get("changed_at") or ""),
        changed_by=str(data.get("changed_by") or ""),
        off_reason=str(data.get("off_reason") or ""),
        scan_user=str(data.get("scan_user") or ""),
    )


def is_locked(key: str, policy: Policy | None = None) -> bool:
    return key in (policy or load_policy()).locked


def overlay(raw: dict[str, Any], policy: Policy | None = None) -> dict[str, Any]:
    """``raw`` (a config dict) with every locked value written over it."""
    locked = (policy or load_policy()).locked
    for key, value in locked.items():
        section, _, name = key.partition(".")
        table = raw.get(section)
        if not isinstance(table, dict):
            table = {}
            raw[section] = table
        table[name] = value
    return raw


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(str(v)) for v in value) + "]"
    # JSON string escaping is valid TOML basic-string escaping.
    return json.dumps(str(value), ensure_ascii=True)


def policy_text(policy: Policy) -> str:
    lines = [
        "# Written by oysterAV (oyst-helper). Change it with: oyst-cli protection ...",
        f"protection = {_toml_value(policy.protection)}",
        f"changed_at = {_toml_value(policy.changed_at)}",
        f"changed_by = {_toml_value(policy.changed_by)}",
        f"off_reason = {_toml_value(policy.off_reason)}",
        f"scan_user = {_toml_value(policy.scan_user)}",
        "",
        "[locked]",
    ]
    for key in PROTECTED_KEYS:
        if key in policy.locked:
            lines.append(f"{_toml_value(key)} = {_toml_value(policy.locked[key])}")
    return "\n".join(lines) + "\n"


def read_events(limit: int = 20) -> list[dict[str, Any]]:
    """The newest tamper-log lines, newest first."""
    raw = _read_trusted(system_paths.TAMPER_LOG)
    if not raw:
        return []
    events: list[dict[str, Any]] = []
    for line in raw.decode("utf-8", "replace").splitlines()[-max(limit, 1) :]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events[::-1]


def read_guard_state() -> dict[str, Any]:
    raw = _read_trusted(system_paths.GUARD_STATE)
    if not raw:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")
