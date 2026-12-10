"""The threat check-up: what starts on its own, what is running, and the last rootkit check.

``oyst-cli check run`` reads all three without a password in well under a second (a few
hundred small files and one pass over /proc). With ``scan`` it also hands the programs that
matter to oysterAV's engine: every flagged item, and every start-up program that lives in a
place you can write to (packaged programs are covered by the integrity checks instead), so a
check-up never rescans the whole system.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from oyst_core import checkup_rows, checkup_scan, process_check, startup_fix, startup_items
from oyst_core.startup_rules import TEMP_DIRS

ROOTKIT_STALE = timedelta(days=45)


def _sentence(reasons: list[str]) -> str:
    text = "; ".join(reasons)
    return text[:1].upper() + text[1:]


def _row(group: str, rid: str, title: str, state: str, detail: str, action: str = "") -> dict:
    return {
        "group": group,
        "id": rid,
        "title": title,
        "state": state,
        "detail": detail,
        "action": action,
    }


def startup_rows(items: list[startup_items.Item]) -> list[dict[str, Any]]:
    rows = []
    for it in items:
        if it.state == "ok":
            continue
        detail = _sentence(it.reasons) + f". {it.kind}: {it.source}"
        action = f"startup-off-{it.id}" if it.can_disable and it.state == "warn" else ""
        rows.append(_row("startup", it.id, it.name, it.state, detail, action))
    return rows


def process_rows(procs: list[process_check.Proc]) -> list[dict[str, Any]]:
    return [
        _row(
            "processes",
            f"pid-{p.pid}",
            f"{p.name} (process {p.pid})",
            p.state,
            _sentence(p.reasons) + f". Program: {p.program}",
        )
        for p in process_check.flagged(procs)
    ]


def rootkit_rows(now: datetime | None = None) -> list[dict[str, Any]]:
    from oyst_core.privileged.rootkit_sweep import read_result

    doc = read_result()
    if doc is None:
        return [
            _row(
                "rootkit",
                "rootkit",
                "Monthly rootkit check",
                "info",
                "Hasn't run yet. It runs once a month on mains power "
                "(oysterav-rootkit.timer), or run one from Check for rootkits.",
            )
        ]
    try:
        at = datetime.fromisoformat(str(doc.get("at")))
    except ValueError:
        at = datetime.min
    rows: list[dict[str, Any]] = []
    for tool, res in (doc.get("tools") or {}).items():
        for f in res.get("findings") or []:
            rows.append(
                _row(
                    "rootkit",
                    f"rk-{tool}-{len(rows)}",
                    f"{tool}: {f.get('what')}",
                    "warn",
                    str(f.get("line") or f.get("where"))[:300],
                )
            )
    if not rows:
        age = (now or datetime.now()) - at
        state = "info" if age > ROOTKIT_STALE else "ok"
        rows.append(
            _row(
                "rootkit",
                "rootkit",
                "Monthly rootkit check",
                state,
                f"Nothing found on {at:%Y-%m-%d}."
                + (" That is over 45 days ago." if state == "info" else ""),
            )
        )
    return rows


def scan_targets(
    items: list[startup_items.Item], procs: list[process_check.Proc], home: Path
) -> list[str]:
    targets: list[str] = []
    for it in items:
        prog = it.program
        if not prog.startswith("/") or not Path(prog).is_file():
            continue
        if it.state != "ok" or prog.startswith((str(home), *TEMP_DIRS)):
            targets.append(prog)
    targets += process_check.files_to_scan(procs)
    return sorted(set(targets))


def run(*, scan: bool = False, online: bool = False, home: Path | None = None) -> dict[str, Any]:
    home = home or Path.home()
    items = startup_items.snapshot(home)
    procs = process_check.snapshot(home=home)
    hits: dict[str, str] = {}
    problems: list[str] = []
    scanned = 0
    if scan:
        targets = scan_targets(items, procs, home)
        scanned = len(targets)
        labels = {f"/proc/{p.pid}/exe": f"{p.program} (process {p.pid})" for p in procs}
        hits, problems = checkup_scan.scan(targets, labels)
    rows = startup_rows(items) + process_rows(procs) + rootkit_rows()
    pkg_rows, packages = checkup_rows.package_rows(home, deep=scan, online=online)
    ext_rows, extensions = checkup_rows.browser_rows(home)
    rows += pkg_rows + checkup_rows.integrity_rows() + ext_rows
    more, undo = checkup_rows.setup_rows(home, deep=scan)
    rows += more
    for n, problem in enumerate(problems):
        rows.append(_row("virus", f"unscanned-{n}", "Couldn't be scanned", "info", problem))
    for path, threat in hits.items():
        rows.insert(
            0,
            _row(
                "virus",
                "virus-" + hashlib.sha256(path.encode()).hexdigest()[:12],
                Path(path).name,
                "warn",
                f"The virus scan flagged it as {threat}: {path}",
            ),
        )
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in ("warn", "info")}
    return {
        "ok": True,
        "rows": rows,
        "counts": counts,
        "startup_total": len(items),
        "process_total": len(procs),
        "packages_total": packages,
        "extensions_total": extensions,
        "scanned": scanned,
        "switched_off": startup_fix.disabled(),
        "undo": undo,
    }
