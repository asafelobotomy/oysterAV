"""JobOrchestrator helpers: progress, audit, quarantine, cancel, status."""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from oyst_core import threat_response
from oyst_core.approvals import apply_approvals
from oyst_core.audit import SecurityAudit
from oyst_core.config import load_config
from oyst_core.finding_grade import grade_findings
from oyst_core.finding_status import MALWARE_PACKS
from oyst_core.mail_sigs import drop_mail_only
from oyst_core.models import Finding, FindingSeverity, ScanResult
from oyst_core.orchestrator_scan_concert import mark_settled
from oyst_core.packs.clamd_onaccess import probe_onaccess_prevention
from oyst_core.quarantine import QuarantineVault
from oyst_core.quarantine_allow import drop_allowed
from oyst_core.quarantine_guards import quarantine_refuse_reason
from oyst_core.quarantine_meta import found_context
from oyst_core.vaults import open_vault

if TYPE_CHECKING:
    from oyst_core.events import EventLog
    from oyst_core.registry import PackRegistry


# Must stay well under events_jobs.STALE_JOB_HEARTBEAT.
JOB_HEARTBEAT_INTERVAL_SEC = 60.0
# A scanner that was never installed isn't a fault: the scan ran without it, as before.
OPTIONAL_MISSING = "optional pack not installed"

_logger = logging.getLogger("oyst.scan")


def log_pack_errors(result: ScanResult) -> None:
    """The scanners that didn't do their part, a line each."""
    for err in result.pack_errors:
        if err.error != OPTIONAL_MISSING:
            _logger.warning("[OYSTERAV-007] %s: %s", err.pack, err.error)


class OrchestratorHelpersMixin:
    """Mixin methods mixed into JobOrchestrator."""

    events: EventLog
    registry: PackRegistry

    def _emit_progress(
        self,
        job_id: str,
        *,
        pack: str,
        message: str,
        percent: float,
        state: str,
        on_progress: Callable[[str, float], None] | None,
    ) -> None:
        self._ensure_job_heartbeat(job_id)
        try:
            self.events.set_job_progress(
                job_id,
                pack=pack,
                message=message,
                percent=percent,
                state=state,
            )
        except sqlite3.OperationalError:
            pass  # a missed progress line must not end the scan; the next one catches up
        try:
            from oyst_core.terminal_log import log_structured

            label = pack or message or "scan"
            log_structured(
                "core",
                "job.progress",
                f"{label}: {message} ({percent:.0f}%)",
                {
                    "job_id": job_id,
                    "pack": pack,
                    "percent": percent,
                    "state": state,
                },
            )
        except Exception:  # noqa: BLE001 — never break scans for transcript
            pass
        if on_progress is not None:
            on_progress(pack or message, percent)

    def _pack_progress(
        self,
        job_id: str,
        pack: str,
        start: float,
        end: float,
        on_progress: Callable[[str, float], None] | None,
        every_s: float = 3.0,
    ) -> Callable[[int, int | None], None]:
        """A pack's (files done, files total) as job progress between ``start`` and ``end``,
        at most every ``every_s`` seconds. Without a total the count still moves."""
        last = [0.0]

        def report(done: int, total: int | None) -> None:
            now = time.monotonic()
            if done and now - last[0] < every_s:
                return
            last[0] = now
            if total:
                share = min(done / total, 0.99)
                message = f"Scanning with {pack}: {done:,} of about {total:,} files"
            else:
                share = 0.0
                message = f"Scanning with {pack}: {done:,} files so far"
            self._emit_progress(
                job_id,
                pack=pack,
                message=message,
                percent=start + (end - start) * share,
                state="running",
                on_progress=on_progress,
            )

        return report

    def _ensure_job_heartbeat(self, job_id: str) -> None:
        """Keep the job lock's heartbeat fresh while a pack blocks for a long time."""
        started: set[str] = self.__dict__.setdefault("_heartbeat_jobs", set())
        if job_id in started:
            return
        started.add(job_id)
        events = self.events

        def _beat() -> None:
            stop = threading.Event()
            while not stop.wait(JOB_HEARTBEAT_INTERVAL_SEC):
                try:
                    if not events.touch_job_heartbeat(job_id):
                        break  # released or taken over: stop beating
                except sqlite3.OperationalError:
                    continue  # busy database: one missed beat, not a dead job
                except Exception:  # noqa: BLE001 — heartbeat must never crash
                    break
            started.discard(job_id)

        threading.Thread(target=_beat, name=f"job-heartbeat-{job_id}", daemon=True).start()

    def _run_audit_pack(self, pack: object) -> list[Finding]:
        """Run audit-only packs (e.g. lynis) and map results to findings."""
        audit = getattr(pack, "audit", None)
        if not callable(audit):
            return []
        quick = load_config().lynis.quick
        ok, output, score = audit(quick=quick)
        pack_name = str(getattr(pack, "name", "audit"))
        if not ok and "not installed" in str(output):
            return []
        message = "Hardening audit completed"
        if score is not None:
            message = f"Hardening index: {score}"
        severity = FindingSeverity.INFO
        if isinstance(score, int) and score < 65:
            severity = FindingSeverity.MEDIUM
        return [
            Finding(
                pack=pack_name,
                path="system",
                threat_name=f"hardening-index:{score}" if score is not None else "hardening-audit",
                severity=severity,
                message=message,
                raw_line=str(output)[:500],
            ),
        ]

    def _settle(
        self,
        result: ScanResult,
        concert_steps: list[dict[str, Any]],
        *,
        quarantine: bool,
        auto: bool | None,
        unattended: bool,
    ) -> None:
        """Grade what the scanners found, then act on it (a cancelled scan's finds too)."""
        # The yara pack too, so a rule that misfires can be told to stop (quarantine allow).
        result.findings = drop_allowed(result.findings, MALWARE_PACKS | {"yara"})
        result.findings = drop_mail_only(result.findings)
        result.findings = grade_findings(result.findings)
        mark_settled(result.findings, concert_steps)
        apply_approvals(result.findings)
        if quarantine:
            self._quarantine_findings(result)
        threat_response.respond(
            result.findings,
            job_id=result.job_id,
            act=load_config().quarantine.auto if auto is None else auto,
            unattended=unattended,
            source="scheduled scan" if unattended else "scan",
            vault_factory=lambda: open_vault(QuarantineVault),
        )

    def _quarantine_findings(self, result: ScanResult) -> None:
        vault = open_vault(QuarantineVault)
        audit = SecurityAudit()
        for finding in result.findings:
            if finding.pack not in MALWARE_PACKS:
                continue
            if finding.path and finding.path != "system" and Path(finding.path).exists():
                refuse = quarantine_refuse_reason(finding.path)
                if refuse:
                    audit.log(
                        "quarantine.skip",
                        finding.path,
                        success=False,
                        data={"reason": refuse, "threat": finding.threat_name},
                    )
                    continue
                if finding.note and not finding.can_quarantine:
                    continue  # graded as one to leave alone (a file the distribution ships)
                try:
                    vault.add(
                        finding.path,
                        finding.threat_name,
                        context=found_context(finding.pack, result.job_id, "scan"),
                    )
                    finding.quarantined = True
                except (OSError, ValueError, RuntimeError) as exc:
                    audit.log(
                        "quarantine.failed",
                        finding.path,
                        success=False,
                        data={"reason": str(exc), "threat": finding.threat_name},
                    )

    def cancel_job(
        self,
        job_id: str | None = None,
        *,
        force: bool = False,
    ) -> dict[str, object]:
        """Request cooperative cancel, or force-clear a zombie lock."""
        if force:
            prev = self.events.force_release_job_lock()
            if not prev:
                return {
                    "ok": False,
                    "cancelled": False,
                    "cleared": False,
                    "message": "no active job",
                    "job_id": None,
                }
            return {
                "ok": True,
                "cancelled": True,
                "cleared": True,
                "message": "job lock cleared",
                "job_id": prev,
            }
        active = self.events.active_job()
        if not active:
            return {"ok": False, "cancelled": False, "message": "no active job", "job_id": None}
        if job_id is not None and job_id != active:
            return {
                "ok": False,
                "cancelled": False,
                "message": f"active job is {active}, not {job_id}",
                "job_id": active,
            }
        if self.events.cancel_requested():
            # active_job() already dropped the lock if the worker stopped heartbeating;
            # a still-live job keeps its lock (use force=True / clear_job to override).
            return {
                "ok": True,
                "cancelled": True,
                "cleared": False,
                "message": "cancel already pending",
                "job_id": active,
            }
        requested = self.events.request_cancel(active)
        return {
            "ok": requested,
            "cancelled": requested,
            "message": "cancel requested" if requested else "failed to request cancel",
            "job_id": active,
        }

    def clear_job(self) -> dict[str, object]:
        """Force-clear the job lock (recovery for zombie 'scan in progress' banners)."""
        prev = self.events.force_release_job_lock()
        return {
            "ok": True,
            "cleared": prev is not None,
            "job_id": prev,
            "message": "job lock cleared" if prev else "no active job",
        }

    def job_status(self) -> dict[str, object]:
        """Return live progress for the active scan job (if any)."""
        return self.events.get_job_progress()

    def aggregate_status(self) -> dict[str, object]:
        from oyst_core.doctor_cache import doctor_all
        from oyst_core.packs.clamav import ClamAVPack
        from oyst_core.packs.clamonacc import ClamonaccPack
        from oyst_core.packs.freshclam import FreshclamPack

        packs = doctor_all()
        clam = ClamAVPack()
        fresh = FreshclamPack()
        cfg = load_config()
        clamonacc = ClamonaccPack()
        onaccess = probe_onaccess_prevention()
        prevention_enforced = bool(onaccess.get("prevention_enforced"))
        history = self.events.history(limit=1)
        last = history[0]["started_at"] if history else None
        return {
            "packs": packs,
            "clamd_running": clam.clamd_running(),
            "signature_age_hours": fresh.signature_age_hours(),
            "last_scan_at": last,
            "active_job": self.events.active_job(),
            "clamonacc_prevention_requested": cfg.clamonacc.prevention,
            "clamonacc_prevention_enforced": prevention_enforced,
            "clamonacc_onaccess": onaccess,
            "clamonacc_uses_distro_unit": clamonacc._systemd_unit() is not None,
            "fangfrisch_providers": list(cfg.fangfrisch.providers),
            "scan_backend": cfg.scan.backend,
        }
