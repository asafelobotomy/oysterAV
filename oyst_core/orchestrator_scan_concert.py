"""Orchestrator helpers for scan-concert (privileged packs, one polkit)."""

from __future__ import annotations

import re
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from oyst_core.models import Finding, FindingSeverity, PackError
from oyst_core.privilege import (
    PRIVILEGED_SCAN_PACKS,
    build_scan_privileged_plan,
    run_privilege_concert,
)
from oyst_core.registry import PackRegistry


def ingest_scan_concert_steps(
    steps: list[dict[str, Any]],
    registry: PackRegistry,
    requested: list[str] | None = None,
) -> tuple[list[Finding], list[PackError]]:
    """Parse concert step reports into findings / pack errors.

    Every pack in ``requested`` that did not produce a readable report ends up in
    the returned errors, so a denied polkit prompt or a crashed helper can never
    be reported as a clean scan.
    """
    findings: list[Finding] = []
    errors: list[PackError] = []
    ingested: set[str] = set()
    concert_failure = ""
    for step in steps:
        name = str(step.get("pack") or "")
        if not name and str(step.get("step", "")).startswith("scan-"):
            name = str(step.get("step", ""))[len("scan-") :]
        if name not in PRIVILEGED_SCAN_PACKS:
            if step.get("ok") is False and not concert_failure:
                concert_failure = str(step.get("message") or "privileged scan failed")
            continue
        if step.get("ok") is False:
            errors.append(
                PackError(pack=name, error=str(step.get("message") or "failed")),
            )
            continue
        report = step.get("report_path")
        if not report:
            errors.append(PackError(pack=name, error="privileged scan produced no report"))
            continue
        ingested.add(name)
        path = Path(str(report))
        try:
            output = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(PackError(pack=name, error=f"cannot read report: {exc}"))
            continue
        pack = registry.get(name)
        if pack is None:
            errors.append(PackError(pack=name, error="unknown pack"))
            continue
        try:
            if name == "lynis":
                findings.extend(_lynis_findings_from_output(output))
            else:
                parse = getattr(pack, "parse_findings", None)
                if not callable(parse):
                    errors.append(PackError(pack=name, error="no parse_findings"))
                    continue
                findings.extend(parse(output))
        except Exception as exc:  # noqa: BLE001
            errors.append(PackError(pack=name, error=str(exc)))
    errored = {e.pack for e in errors}
    for name in requested or []:
        if name in ingested or name in errored:
            continue
        reason = concert_failure or "privileged scan did not run"
        errors.append(PackError(pack=name, error=reason))
    return findings, errors


def mark_settled(findings: list[Finding], steps: list[dict[str, Any]]) -> None:
    """Note which findings the helper settled (rkhunter_settle.py), so they count as handled."""
    settled: set[str] = set()
    for step in steps:
        if step.get("step") == "rkhunter-settle" and isinstance(step.get("settled"), list):
            settled.update(str(p) for p in step["settled"])
    for finding in findings:
        if finding.pack == "rkhunter" and finding.path in settled:
            if finding.severity == FindingSeverity.INFO:
                finding.resolved = True
                finding.note += " oysterAV told rkhunter, so it won't come up again."


def _lynis_findings_from_output(output: str) -> list[Finding]:
    match = re.search(r"Hardening index\s*:\s*(\d+)", output)
    score = int(match.group(1)) if match else None
    message = "Hardening audit completed"
    if score is not None:
        message = f"Hardening index: {score}"
    severity = FindingSeverity.INFO
    if isinstance(score, int) and score < 65:
        severity = FindingSeverity.MEDIUM
    return [
        Finding(
            pack="lynis",
            path="system",
            threat_name=f"hardening-index:{score}" if score is not None else "hardening-audit",
            severity=severity,
            message=message,
            raw_line=output[:500],
        ),
    ]


# The helper writes <pack>.out here as each scanner ends (helper_scan_concert._REPORT_ROOT).
REPORT_ROOT = Path("/var/lib/oysterav/scan-reports")
_WATCH_EVERY_S = 1.0


def _watch_reports(
    folder: Path,
    packs: list[str],
    on_pack: Callable[[str, int], None],
    stop: threading.Event,
) -> None:
    """Tell ``on_pack(name, how many are done)`` each time the next scanner starts.

    The scanners run one after another inside one root helper call, which answers only at
    the end. Its report files appear one by one, so they say which scanner is running now.
    """
    done = 0
    while done < len(packs) and not stop.wait(_WATCH_EVERY_S):
        before = done
        while done < len(packs) and (folder / f"{packs[done]}.out").exists():
            done += 1
        if done != before and done < len(packs):
            on_pack(packs[done], done)


def run_privileged_scan_concert(
    *,
    job_id: str,
    privileged_packs: list[str],
    registry: PackRegistry,
    on_pack: Callable[[str, int], None] | None = None,
) -> tuple[list[Finding], list[PackError], list[dict[str, Any]]]:
    """One scan-concert pkexec for privileged packs; return findings/errors/steps."""
    if not privileged_packs:
        return [], [], []
    plan = build_scan_privileged_plan(privileged_packs, job_id=job_id)
    stop = threading.Event()
    watcher: threading.Thread | None = None
    if on_pack is not None and len(privileged_packs) > 1:
        watcher = threading.Thread(
            target=_watch_reports,
            args=(REPORT_ROOT / job_id, privileged_packs, on_pack, stop),
            name="scan-concert-watch",
            daemon=True,
        )
        watcher.start()
    try:
        steps = run_privilege_concert(plan, timeout=7200)
    finally:
        stop.set()
        if watcher is not None:
            watcher.join(timeout=5)
    findings, errors = ingest_scan_concert_steps(steps, registry, privileged_packs)
    return findings, errors, steps


__all__ = [
    "ingest_scan_concert_steps",
    "mark_settled",
    "run_privileged_scan_concert",
]
