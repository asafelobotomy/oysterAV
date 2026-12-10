"""The Harden button: one sysctl drop-in with the safe values from ``oyst_core.hardening``.

The file's text is computed here, in the root-owned install, by the helper itself
(``oyst-helper sysctl-harden apply``); the caller only says ``apply`` or ``revert``, so it can
never choose a key or a value. A setting that is already stricter than oysterAV's value keeps
its current value, so applying never loosens anything.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core.hardening import SYSCTL_RULES, _read, _sysctl_path
from oyst_core.plan import change, plan_doc, refused

DROPIN = Path("/etc/sysctl.d/90-oysterav-hardening.conf")
HEADER = (
    "# Written by oysterAV (Security page > System > Harden). Remove it to undo after a reboot."
)
ACTIONS = ("apply", "revert")
# Settings the kernel won't let go of until a reboot once they're on.
ONE_WAY = frozenset({"kernel.kexec_load_disabled"})


def dropin_values(root: Path = Path("/")) -> dict[str, int]:
    """Key -> value for every rule this kernel has, never looser than the current value."""
    out: dict[str, int] = {}
    for rule in SYSCTL_RULES:
        raw = _read(_sysctl_path(root, rule.key))
        if raw is None or not raw.lstrip("-").isdigit():
            continue
        current = int(raw)
        other = _read(_sysctl_path(root, rule.also)) if rule.also else None
        if other is not None and other.isdigit():
            current = max(current, int(other))  # what the kernel actually uses
        value = rule.safe_value(current)
        out[rule.key] = value
        if rule.also and other is not None and other.lstrip("-").isdigit():
            out[rule.also] = value
    return out


def dropin_text(root: Path = Path("/")) -> str:
    lines = [HEADER]
    lines.extend(f"{key} = {value}" for key, value in dropin_values(root).items())
    return "\n".join(lines) + "\n"


def _effective(rule: Any, root: Path) -> int | None:
    """What the kernel uses: the larger of the key and its ``default`` twin."""
    raw = _read(_sysctl_path(root, rule.key))
    if raw is None or not raw.lstrip("-").isdigit():
        return None
    value = int(raw)
    other = _read(_sysctl_path(root, rule.also)) if rule.also else None
    if other is not None and other.lstrip("-").isdigit():
        value = max(value, int(other))
    return value


def changed_keys(root: Path = Path("/")) -> list[tuple[str, int, int]]:
    """(key, now, after) for the settings applying would change (only weak rules count)."""
    values = dropin_values(root)
    out: list[tuple[str, int, int]] = []
    for rule in SYSCTL_RULES:
        now = _effective(rule, root)
        if now is None or rule.good(now):
            continue
        for key in (rule.key, rule.also):
            raw = _read(_sysctl_path(root, key)) if key else None
            if key in values and raw is not None and raw.lstrip("-").isdigit():
                if int(raw) != values[key]:
                    out.append((key, int(raw), values[key]))
    return out


def _extras(root: Path) -> list[dict[str, Any]]:
    """Plan lines for the module blocklist and the core dump setting, when they'd change."""
    from oyst_core.hardening_extra import COREDUMP, MODPROBE, coredump_storage, open_modules

    out = []
    left = open_modules(root)
    if left:
        out.append(
            change(
                f"Block {len(left)} rarely used kernel modules ({MODPROBE})",
                group="Kernel modules",
                detail="FireWire devices stop working; Undo brings them back after a reboot.",
                reversible=True,
            )
        )
    if coredump_storage(root) != "none":
        out.append(
            change(
                f"Keep crash logs but not program memory ({COREDUMP})",
                group="Crash dumps",
                reversible=True,
            )
        )
    return out


def harden_plan(action: str, root: Path = Path("/")) -> dict[str, Any]:
    from oyst_core.hardening_extra import COREDUMP, MODPROBE

    if action == "revert":
        ours = [p for p in (DROPIN, MODPROBE, COREDUMP) if (root / p.relative_to("/")).is_file()]
        if not ours:
            return refused("oysterAV's hardening files aren't there: nothing to undo.")
        return plan_doc(
            "Remove oysterAV's hardening files. Kernel settings go back at the next reboot.",
            [change(f"Delete {p}", group="Hardening", reversible=True) for p in ours],
        )
    todo = changed_keys(root)
    extras = _extras(root)
    if not todo and not extras:
        return refused("Everything oysterAV's Harden button sets is already hardened.")
    changes = [
        change(
            f"{key}: {now} → {after}",
            group="Kernel settings",
            detail="Stays until the next reboot even if undone." if key in ONE_WAY else "",
            reversible=key not in ONE_WAY,
        )
        for key, now, after in todo
    ] + extras
    summary = (
        f"Apply {len(todo)} kernel setting(s) now"
        + (", block rare modules and keep crash memory off disk" if extras else "")
        + ". Asks for your password."
    )
    return plan_doc(summary, changes)


def run_harden(action: str) -> dict[str, Any]:
    """Run ``oyst-helper sysctl-harden <action>`` (one polkit prompt)."""
    from oyst_core.audit import SecurityAudit
    from oyst_core.privileged.helper import run_privileged_helper

    if action not in ACTIONS:
        return {"ok": False, "error": "action must be apply or revert"}
    res = run_privileged_helper("sysctl-harden", [action], timeout=120)
    ok = res.returncode == 0
    SecurityAudit().log("sysctl-harden", action, success=ok)
    if not ok:
        return {"ok": False, "error": (res.stderr or res.stdout or "helper failed").strip()[:500]}
    message = (
        "Kernel hardening is on."
        if action == "apply"
        else "Removed oysterAV's hardening file; the old settings return at the next reboot."
    )
    return {"ok": True, "message": message}


__all__ = ["ACTIONS", "DROPIN", "dropin_text", "harden_plan", "run_harden"]
