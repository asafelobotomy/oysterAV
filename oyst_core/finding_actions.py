"""What oysterAV can do about an open finding: approve it, repair the file, or quarantine it.

Findings are named by ``finding_ref``, so the command line, the uQ page and the window all act on
exactly the finding that was shown. ``plan_action`` says what would happen; ``run_action`` does it
and marks the finding handled in the scan it came from.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from oyst_core import alert_actions, alerts, approvals, quarantine_allow
from oyst_core.events import EventLog
from oyst_core.finding_status import FILE_PACKS, finding_is_open, finding_is_threat
from oyst_core.history_actions import patch_scan_finding, quarantine_and_patch
from oyst_core.plan import change, plan_doc, refused
from oyst_core.privilege.plan import PrivilegePlan, PrivilegeStep
from oyst_core.privilege.run import run_privilege_concert

ACTIONS = ("approve", "repair", "quarantine", "unapprove", "undo", "delete")
CHECKS = "checks"  # every open finding graded Check in the last scan
THREATS = "threats"  # every open threat: the last scan's and real-time protection's
_RECENT_SCANS = 20
_MAX_ITEMS = 50

Found = tuple[str, dict[str, Any], str]  # job id, finding, when the scan started


def open_findings(job_id: str) -> list[dict[str, Any]]:
    """The open findings of one scan, worst first, each with its ``ref``."""
    scan = EventLog().get_scan(job_id) or {}
    raw = scan.get("findings")
    rows = [f for f in raw if isinstance(f, dict) and finding_is_open(f)] if raw else []
    order = ["critical", "high", "medium", "low"]
    rows.sort(key=lambda f: order.index(s) if (s := str(f.get("severity"))) in order else 1)
    keys = ("pack", "path", "threat_name", "severity", "message", "note")
    items: dict[str, dict[str, Any]] = {}
    for f in rows:
        item = {k: f.get(k) or "" for k in keys}
        item["ref"] = approvals.finding_ref(f)
        item["can_quarantine"] = f.get("can_quarantine") is True
        item["repair_package"] = f.get("repair_package") or ""
        items.setdefault(item["ref"], item)
    return list(items.values())[:_MAX_ITEMS]


def _all_threats() -> list[Found]:
    rows: dict[str, Found] = {}
    for scan in EventLog().list_full_scans(limit=1):
        for f in scan.get("findings") or []:
            if isinstance(f, dict) and finding_is_threat(f) and f.get("can_quarantine"):
                job, at = str(scan.get("job_id") or ""), str(scan.get("started_at") or "")
                rows.setdefault(str(f.get("path")), (job, f, at))
    for f in alert_actions.as_findings():
        if f["severity"] == "high" and f["can_quarantine"]:
            rows.setdefault(f["path"], ("", f, str(f["at"])))
    return [row for path, row in rows.items() if os.path.isfile(path)]


def _targets(ref: str) -> list[Found]:
    """The open findings ``ref`` names (one, every Check of the last scan, or every threat)."""
    if ref == THREATS:
        return _all_threats()
    for scan in EventLog().list_full_scans(limit=1 if ref == CHECKS else _RECENT_SCANS):
        found = [
            (str(scan.get("job_id") or ""), f, str(scan.get("started_at") or ""))
            for f in scan.get("findings") or []
            if isinstance(f, dict)
            and (f.get("severity") == "low" if ref == CHECKS else approvals.finding_ref(f) == ref)
        ]
        if found:  # the newest scan that saw it decides; handled there means handled
            return [row for row in found if finding_is_open(row[1])]
    if ref == CHECKS:
        return []
    # Not from a scan: real-time protection found it, and its alert has the same buttons.
    return [("", f, str(f["at"])) for f in alert_actions.as_findings() if f["ref"] == ref]


def _changed_since(path: str, started_at: str) -> bool:
    """True when the file changed after the scan, so what was shown isn't what is there now."""
    try:
        return os.lstat(path).st_ctime > datetime.fromisoformat(started_at).timestamp()
    except (OSError, ValueError):
        return False


def _name(finding: Mapping[str, Any]) -> str:
    text = finding.get("threat_name") if finding.get("pack") in FILE_PACKS else ""
    words = str(text or finding.get("message") or finding.get("threat_name") or "finding")
    return words.removeprefix("Warning:").strip().rstrip(":")


def _refusal(action: str, targets: list[Found]) -> str:
    if not targets:
        return "That finding is already handled, or no longer in a recent scan."
    for _job, finding, started in targets:
        path = str(finding.get("path") or "")
        if action == "repair" and not finding.get("repair_package"):
            return "Reinstalling a package doesn't fix this."
        if action == "quarantine" and not finding.get("can_quarantine"):
            return "oysterAV won't move this file."
        if action != "repair" and path.startswith("/"):
            if finding.get("pack") in FILE_PACKS and not os.path.isfile(path):
                return "The file is no longer there."
            if _changed_since(path, started):
                return f"{path} changed after the scan. Scan it again first."
    return ""


def _approve_detail(finding: Mapping[str, Any]) -> str:
    path = str(finding.get("path") or "")
    if finding.get("pack") in FILE_PACKS or (path.startswith("/") and approvals.keeps(finding)):
        return f"{path}: not reported again unless the file changes"
    if approvals.keeps(finding):
        return "Not reported again while it stays the same"
    return "Settled for this scan; the same change later is reported again"


def _plan_removed(action: str, ref: str) -> dict[str, Any]:
    """For a threat oysterAV removed by itself: put it back, or delete it for good."""
    row = alerts.get(ref)
    if row is None or row["done"] or not row.get("entry"):
        return refused("That file is already dealt with.")
    if action == "undo":
        group, detail = "Put back", "not reported again unless the file changes"
        summary = "Put this file back and stop reporting it"
    else:
        group, detail, summary = "Deleted for good", row["threat"], "Delete this file for good"
    item = change(str(row["path"]), group=group, detail=detail, reversible=action == "undo")
    return plan_doc(summary, [item])


def plan_action(action: str, ref: str) -> dict[str, Any]:
    if action in ("undo", "delete"):
        return _plan_removed(action, ref)
    if action == "unapprove":
        rows = [r for r in approved_list() if r["ref"] == ref]
        if not rows:
            return refused("That approval is no longer there.")
        return plan_doc(
            "Report this again",
            [change(rows[0]["title"], group="No longer approved", detail=rows[0]["path"])],
        )
    targets = _targets(ref)
    if why := _refusal(action, targets):
        return refused(why)
    first = targets[0][1]
    path = str(first.get("path") or "")
    if action == "repair":
        pkg = str(first["repair_package"])
        return plan_doc(
            f"Reinstall {pkg} at its installed version",
            [change(path, group="Put back as the package ships it", detail=f"from {pkg}")],
        )
    if action == "quarantine":
        from oyst_core.rule_check import mass_warning

        warning = mass_warning(str(f.get("threat_name") or "") for _job, f, _at in targets)
        summary = (
            f"Move {len(targets)} files to quarantine"
            if len(targets) > 1
            else "Move this file to quarantine"
        )
        return plan_doc(
            f"{summary}. {warning}" if warning else summary,
            [
                change(
                    str(f.get("path") or ""),
                    group="Moved to quarantine",
                    detail=_name(f),
                    reversible=True,
                )
                for _job, f, _at in targets
            ],
        )
    return plan_doc(
        "Approve as not a threat" if len(targets) == 1 else f"Approve {len(targets)} checks",
        [
            change(_name(f), group="Approved", detail=_approve_detail(f), reversible=True)
            for _job, f, _at in targets
        ],
    )


def _mark(job_id: str, finding: Mapping[str, Any]) -> None:
    alert_actions.close_for(str(finding.get("path") or ""))
    if not job_id:
        return
    patch_scan_finding(
        job_id,
        pack=str(finding.get("pack") or ""),
        path=str(finding.get("path") or ""),
        threat_name=str(finding.get("threat_name") or ""),
        message=str(finding.get("message") or ""),
        resolved=True,
    )


def settle_path(path: str) -> None:
    """An alert's button dealt with this file: the last scan's list needs nobody for it either."""
    for scan in EventLog().list_full_scans(limit=1):
        for f in scan.get("findings") or []:
            if isinstance(f, dict) and f.get("path") == path and f.get("pack") in FILE_PACKS:
                if finding_is_open(f):
                    _mark(str(scan.get("job_id") or ""), f)


def _repair(package: str) -> None:
    step = PrivilegeStep(id="reinstall", label=f"Reinstall {package}")
    plan = PrivilegePlan(
        recipe="repair-package",
        title="Repair a system file",
        summary=f"Your password is needed to reinstall {package}.",
        argv1="update-concert",
        helper_argv=[f"--reinstall={package}"],
        privileged_steps=[step],
        local_steps=[],
    )
    for done in run_privilege_concert(plan, timeout=1900):
        if not done.get("ok"):
            raise ValueError(str(done.get("message") or f"couldn't reinstall {package}"))


def run_action(action: str, ref: str) -> dict[str, Any]:
    """Do it. ``{"ok", "handled", "message"}``, or ``{"ok": False, "error"}``."""
    if action not in ACTIONS:
        return {"ok": False, "error": f"unknown action: {action}"}
    if action in ("undo", "delete"):
        return alert_actions.act(action, ref)
    if action == "unapprove":
        kept = [r for r in approved_list() if r["ref"] == ref]
        gone = bool(kept) and (
            quarantine_allow.forget(kept[0]["sha256"])
            if kept[0]["sha256"]
            else approvals.forget(ref)
        )
        if gone:
            return {"ok": True, "handled": 1, "message": "It will be reported again."}
        return {"ok": False, "error": "That approval is no longer there."}
    targets = _targets(ref)
    if why := _refusal(action, targets):
        return {"ok": False, "error": why}
    handled = 0
    try:
        for job_id, finding, _started in targets:
            path = str(finding.get("path") or "")
            threat = str(finding.get("threat_name") or "")
            if action == "quarantine":
                pack, message = str(finding.get("pack") or ""), str(finding.get("message") or "")
                quarantine_and_patch(
                    path, threat, job_id=job_id or None, pack=pack, message=message
                )
                alert_actions.close_for(path)
                handled += 1
                continue
            if action == "repair":
                _repair(str(finding["repair_package"]))
            elif finding.get("pack") in FILE_PACKS:
                quarantine_allow.approve_file(path, threat)
            else:
                approvals.remember(finding)
            _mark(job_id, finding)
            handled += 1
    except (OSError, ValueError, RuntimeError) as exc:
        return {"ok": False, "handled": handled, "error": str(exc) or "that didn't work"}
    done = {"approve": "Approved.", "repair": "Repaired.", "quarantine": "Moved to quarantine."}
    message = done[action]
    if handled > 1:
        many = {"approve": f"Approved {handled} checks.", "repair": f"Repaired {handled} files."}
        message = many.get(action, f"Moved {handled} files to quarantine.")
    return {"ok": True, "handled": handled, "message": message}


def approved_list() -> list[dict[str, Any]]:
    """Everything approved, newest first: files by their SHA-256 and system findings."""
    files = [
        {
            "ref": str(r["sha256"])[:12],
            "sha256": str(r["sha256"]),
            "title": str(r.get("threat_name") or "Flagged file"),
            "path": str(r.get("name") or ""),
            "approved_at": str(r.get("added_at") or ""),
        }
        for r in quarantine_allow.list_allowed()
        if r.get("sha256")
    ]
    system = [
        {**{k: str(r.get(k) or "") for k in ("ref", "title", "path", "approved_at")}, "sha256": ""}
        for r in approvals.list_approved()
    ]
    return sorted([*files, *system], key=lambda r: r["approved_at"], reverse=True)


__all__ = [
    "ACTIONS",
    "CHECKS",
    "THREATS",
    "approved_list",
    "open_findings",
    "plan_action",
    "run_action",
]
