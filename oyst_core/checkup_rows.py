"""Check-up rows from 0.18.0's checks: AUR packages, system integrity, browser extensions.

Each returns rows in the shape ``checkup`` uses (group, id, title, state, detail, action).
Only what needs a look is listed; the rest is counted.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import aur_check, browser_ext

INTEGRITY_STALE = timedelta(days=21)
MAX_PER_GROUP = 40


def _row(group: str, rid: str, title: str, state: str, detail: str) -> dict[str, Any]:
    row = {"group": group, "id": rid, "title": title, "state": state, "detail": detail}
    return {**row, "action": ""}


def package_rows(home: Path, *, deep: bool = False, online: bool = False) -> tuple[list, int]:
    """(rows, how many AUR/foreign packages were looked at)."""
    result = aur_check.run(home, deep=deep)
    hits = list(result["hits"])
    if online and result["foreign"]:
        from oyst_core import aur_online

        more, problem = aur_online.run(result["foreign"])
        hits += more
        if problem:
            hits.append(aur_check.Hit("aur-offline", "AUR status", "info", problem))
    rows = [_row("packages", h.id, h.title, h.state, h.detail) for h in hits]
    return rows[:MAX_PER_GROUP], len(result["foreign"])


def integrity_rows(now: datetime | None = None) -> list[dict[str, Any]]:
    from oyst_core.privileged.integrity_sweep import read_result

    doc = read_result()
    if doc is None:
        detail = (
            "Hasn't run yet. It checks every package file once a week on mains power "
            "(oysterav-integrity.timer)."
        )
        return [_row("integrity", "integrity", "Weekly integrity check", "info", detail)]
    rows = []
    for name in doc.get("bpf_rootkit") or []:
        detail = f"/sys/fs/bpf/{name}: the June 2026 AUR wave's eBPF rootkit hides with this."
        rows.append(_row("integrity", f"bpf-{name}", "Hidden eBPF map", "warn", detail))
    for f in doc.get("changed") or []:
        detail = f"{f.get('why')}. From package {f.get('package')}; reinstall it (pacman -S)."
        path = str(f.get("path"))
        rows.append(_row("integrity", f"changed-{path}", path, "warn", detail))
    for path in doc.get("suid") or []:
        detail = "Runs with its owner's rights (SUID/SGID) and no package installed it."
        rows.append(_row("integrity", f"suid-{path}", str(path), "warn", detail))
    for path in doc.get("unowned") or []:
        detail = "A program in /usr/bin that no package owns (installed by hand or by a script)."
        rows.append(_row("integrity", f"unowned-{path}", str(path), "info", detail))
    acc = doc.get("accounts") or {}
    for name in acc.get("empty_passwords") or []:
        detail = "This account signs in with no password at all."
        rows.append(_row("integrity", f"nopw-{name}", f"Account {name}", "warn", detail))
    for rule in acc.get("nopasswd") or []:
        detail = f"sudo without a password: any program you run can become root. {rule}"
        rows.append(
            _row(
                "integrity",
                "sudo-" + hashlib.sha256(rule.encode()).hexdigest()[:12],
                "sudo NOPASSWD",
                "warn",
                detail,
            )
        )
    for svc in acc.get("exposed") or []:
        detail = (
            f"Listens on {', '.join(svc.get('ports') or [])} and systemd rates it "
            f"{svc.get('score')} of 10 for exposure (little sandboxing)."
        )
        rows.append(
            _row("integrity", f"exposed-{svc.get('unit')}", str(svc.get("unit")), "warn", detail)
        )
    for path in doc.get("other_systems") or []:
        detail = "Another system's files (a chroot or container): its own programs weren't listed."
        rows.append(_row("integrity", f"other-{path}", str(path), "info", detail))
    if not doc.get("complete", True):
        detail = "The last run ran out of time before it finished: not fully checked."
        rows.append(_row("integrity", "incomplete", "Weekly integrity check", "info", detail))
    try:
        at = datetime.fromisoformat(str(doc.get("at")))
    except ValueError:
        at = datetime.min
    if (now or datetime.now()) - at > INTEGRITY_STALE:
        detail = f"Last run {at:%Y-%m-%d}; it should run weekly (only on mains power)."
        rows.append(_row("integrity", "stale", "Weekly integrity check", "info", detail))
    return rows[:MAX_PER_GROUP]


def browser_rows(home: Path) -> tuple[list[dict[str, Any]], int]:
    exts = browser_ext.scan(home)
    rows = [
        _row(
            "browser",
            f"ext-{e.browser}-{e.id}",
            f"{e.name} ({e.browser})",
            e.state,
            "; ".join(e.reasons).capitalize() + f". Profile {e.profile}.",
        )
        for e in exts
        if e.state != "ok"
    ]
    rows.sort(key=lambda r: r["state"] != "warn")
    return rows[:MAX_PER_GROUP], len(exts)


__all__ = ["browser_rows", "integrity_rows", "package_rows"]


def setup_rows(home: Path, *, deep: bool = False) -> tuple[list[dict[str, Any]], list[dict]]:
    """0.19.0: loose permissions, Flatpak access, exposed user services; and what can be undone."""
    from oyst_core import flatpak_check, perm_check
    from oyst_core.listening import EXPOSED, listeners

    rows = []
    for x in perm_check.scan(home, deep=deep)[:MAX_PER_GROUP]:
        detail = f"{x.reason.capitalize()} (mode {x.mode:o}). Tighten sets {x.want:o}."
        row = _row("permissions", f"perm-{x.id}", x.path, "warn", detail)
        rows.append({**row, "action": f"perm-fix-{x.id}"})
    for app in flatpak_check.scan(home)[:MAX_PER_GROUP]:
        detail = "; ".join(app.reasons()).capitalize() + f" ({app.scope} install)."
        row = _row("apps", f"flatpak-{app.id}", app.app_id, app.state, detail)
        rows.append({**row, "action": f"flatpak-tight-{app.id}" if app.files else ""})
    for svc in listeners(user_only=True):
        if svc.score is not None and svc.score > EXPOSED:
            detail = (
                f"Your service listens on {', '.join(sorted(svc.ports))} with little sandboxing "
                f"(systemd rates it {svc.score} of 10)."
            )
            rows.append(_row("services", f"exposed-{svc.unit}", svc.unit, "warn", detail))
    undo = [
        {"title": Path(r["path"]).name, "detail": r["path"], "action": f"perm-undo-{r['id']}"}
        for r in perm_check.fixed_list()
    ] + [
        {
            "title": a["app"],
            "detail": "Flatpak access tightened",
            "action": f"flatpak-undo-{a['id']}",
        }
        for a in flatpak_check.tightened()
    ]
    return rows, undo


__all__ += ["setup_rows"]
