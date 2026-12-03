"""oyst-helper policy-set / protection: the only writers of the protection policy."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from dataclasses import replace
from typing import Any

from oyst_core import system_paths
from oyst_core.config_models import OysterConfig
from oyst_core.policy import PROTECTED_KEYS, Policy, load_policy, now_iso, policy_text
from oyst_core.privileged.guard import _sc, enforce
from oyst_core.privileged.helper_validate import USERNAME_RE
from oyst_core.privileged.safe_write import write_text_nofollow
from oyst_core.privileged.tamper_log import caller_name, caller_uid, record

_PATH_KEYS = ("clamonacc.paths", "clamonacc.exclude_paths", "scan.exclude_dirs")
_REGEX_CHARS = set("*+?[](){}|^$\\")


def _dig(flat: dict[str, Any], key: str) -> Any:
    section, _, name = key.partition(".")
    return flat[section][name]


def validate_locked(values: dict[str, Any]) -> dict[str, Any]:
    """Values as the config models accept them, or ValueError."""
    unknown = [key for key in values if key not in PROTECTED_KEYS]
    if unknown:
        raise ValueError(f"not a protected setting: {', '.join(sorted(unknown))}")
    raw = OysterConfig().model_dump()
    for key, value in values.items():
        section, _, name = key.partition(".")
        raw[section][name] = value
    flat = OysterConfig.model_validate(raw).model_dump()
    clean = {key: _dig(flat, key) for key in values}
    for key in _PATH_KEYS:
        for item in clean.get(key, []):
            bad_start = not (item.startswith("/") or item.startswith("~/"))
            if bad_start or any(ord(ch) < 0x20 for ch in item):
                raise ValueError(f"{key}: entries must be absolute paths")
            if key == "scan.exclude_dirs" and any(ch in _REGEX_CHARS for ch in item):
                raise ValueError(f"{key}: entries must be plain paths")
    if any(key.startswith("schedule.") for key in clean):
        from oyst_core.schedule_time import build_on_calendar

        build_on_calendar(OysterConfig.model_validate(raw).schedule)
    return clean


def _write(policy: Policy) -> None:
    write_text_nofollow(system_paths.POLICY_FILE, policy_text(policy), mode=0o644)


def _scan_user(policy: Policy) -> str:
    name = caller_name()
    if policy.scan_user or caller_uid() < 1000 or not USERNAME_RE.match(name):
        return policy.scan_user
    return name


def _json_arg(text: str) -> dict[str, Any]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    return data


def _finish(policy: Policy, payload: dict[str, Any]) -> int:
    _write(policy)
    _sc("enable", "--now", system_paths.GUARD_TIMER)
    _, problems = enforce(policy, apply=True)
    _sc("start", "--no-block", system_paths.GUARD_SERVICE)
    print(json.dumps({"ok": True, "problems": problems, **payload}))
    return 0


def run_policy_set(argv: Sequence[str]) -> int:
    """policy-set '{"quarantine.auto": true}': change locked settings."""
    try:
        values = validate_locked(_json_arg(argv[0] if argv else ""))
    except (ValueError, IndexError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2
    old = load_policy()
    policy = replace(
        old,
        exists=True,
        protection=old.protection if old.exists else "on",
        locked={**old.locked, **values},
        scan_user=_scan_user(old),
    )
    changed = sorted(key for key, value in values.items() if old.locked.get(key) != value)
    if changed:
        record("policy.change", f"{caller_name()} changed {', '.join(changed)}", values=values)
    return _finish(policy, {"changed": changed})


def run_protection(argv: Sequence[str]) -> int:
    """protection on [--seed JSON] | protection off --reason TEXT"""
    args = list(argv)
    action = args.pop(0) if args else ""
    old = load_policy()
    who = caller_name()
    if action == "on":
        seed: dict[str, Any] = {}
        if "--seed" in args:
            try:
                seed = validate_locked(_json_arg(args[args.index("--seed") + 1]))
            except (ValueError, IndexError) as exc:
                print(json.dumps({"ok": False, "error": str(exc)}))
                return 2
        # Turning protection on never loosens what is already locked.
        locked = {**seed, **old.locked}
        policy = replace(
            old,
            exists=True,
            protection="on",
            locked=locked,
            changed_at=now_iso(),
            changed_by=who,
            off_reason="",
            scan_user=_scan_user(old),
        )
        if not old.on:
            record("protection.on", f"{who} turned protection on")
        return _finish(policy, {"protection": "on"})
    if action == "off":
        reason = ""
        if "--reason" in args and args.index("--reason") + 1 < len(args):
            reason = args[args.index("--reason") + 1]
        reason = "".join(ch for ch in reason if ch.isprintable())[:200] or "no reason given"
        policy = replace(
            old,
            exists=True,
            protection="off",
            changed_at=now_iso(),
            changed_by=who,
            off_reason=reason,
        )
        record("protection.off", f"{who} turned protection off: {reason}")
        return _finish(policy, {"protection": "off"})
    print("usage: oyst-helper protection on [--seed JSON] | off --reason TEXT", file=sys.stderr)
    return 2
