"""What oysterAV knows about one folder, for a file manager to show.

Read-only and quick: the scan history and the on-access settings, no scanner is started.
``flagged`` lists the files in the folder (at any depth) with a finding nobody has handled and
no later scan has cleared; ``last_scan`` is the newest finished scan that covered the folder;
``watched`` says whether on-access protection is running and covers it.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from oyst_core.finding_status import finding_is_open

MAX_FLAGGED = 200


def _inside(path: str, folder: str) -> bool:
    """Whether ``path`` is ``folder`` or under it (both absolute, no trailing slash but "/")."""
    if folder == "/":
        return path.startswith("/")
    return path == folder or path.startswith(folder + "/")


def _roots(scan: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for raw in scan.get("paths") or []:
        if isinstance(raw, str) and raw:
            out.append(str(Path(raw).expanduser()).rstrip("/") or "/")
    return out


def _finished_whole(scan: dict[str, Any]) -> bool:
    """A scan that ran to its end with every pack: only such a scan can clear a file."""
    return (
        scan.get("state") == "completed"
        and not scan.get("pack_errors")
        and bool(scan.get("finished_at"))
    )


def flagged_in(scans: list[dict[str, Any]], folder: str) -> list[dict[str, str]]:
    """Open findings under ``folder`` from ``scans`` (newest first), one per file.

    The newest scan that says anything about a file decides: a finding there flags it (unless
    handled), and a whole later scan over the file without one clears it.
    """
    decided: set[str] = set()
    cleared_roots: list[str] = []
    out: list[dict[str, str]] = []
    for scan in scans:
        for f in scan.get("findings") or []:
            path = f.get("path") if isinstance(f, dict) else None
            if not isinstance(path, str) or not _inside(path, folder) or path in decided:
                continue
            decided.add(path)
            if any(_inside(path, r) for r in cleared_roots) or not finding_is_open(f):
                continue
            if len(out) < MAX_FLAGGED and Path(path).exists():
                out.append(
                    {
                        "path": path,
                        "threat": str(f.get("threat_name") or ""),
                        "pack": str(f.get("pack") or ""),
                    }
                )
        if _finished_whole(scan):
            cleared_roots.extend(_roots(scan))
    return out


def last_scan_of(scans: list[dict[str, Any]], folder: str) -> dict[str, Any] | None:
    for scan in scans:
        if _finished_whole(scan) and any(_inside(folder, r) for r in _roots(scan)):
            return {
                "job_id": str(scan.get("job_id") or ""),
                "finished_at": str(scan.get("finished_at") or ""),
                "clean": bool(scan.get("clean")),
            }
    return None


def watched(folder: str, paths: list[str], excluded: list[str], running: bool) -> bool:
    """On-access protection runs and ``folder`` is in a watched place, not an excluded one."""

    def norm(p: str) -> str:
        return str(Path(p).expanduser()).rstrip("/") or "/"

    if not running or any(_inside(folder, norm(p)) for p in excluded):
        return False
    return any(_inside(folder, norm(p)) for p in paths)


def folder_state(folder: str) -> dict[str, Any]:
    from oyst_core.config import load_config
    from oyst_core.events import EventLog
    from oyst_core.packs.clamonacc import ClamonaccPack

    where = str(Path(folder).expanduser().absolute()).rstrip("/") or "/"
    scans = EventLog().list_full_scans(limit=200)
    cfg = load_config().clamonacc
    try:
        running = bool(ClamonaccPack().is_running())
    except Exception:
        running = False
    return {
        "ok": True,
        "folder": where,
        "watched": watched(where, list(cfg.paths), list(cfg.exclude_paths), running),
        "last_scan": last_scan_of(scans, where),
        "flagged": flagged_in(scans, where),
    }
