"""Scan job orchestration."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core import side_check
from oyst_core.events import EventLog
from oyst_core.finding_status import scan_is_clean
from oyst_core.models import (
    AUDIT_ONLY_PACKS,
    PROFILE_AUDIT_PACKS,
    PROFILE_PACKS,
    PROFILE_PATHS,
    ExitCode,
    JobState,
    PackError,
    PackTier,
    PartialScanError,
    ScanProfile,
    ScanResult,
)
from oyst_core.orchestrator_helpers import (
    OPTIONAL_MISSING,
    OrchestratorHelpersMixin,
    log_pack_errors,
)
from oyst_core.orchestrator_scan_concert import run_privileged_scan_concert
from oyst_core.privilege.plan import LOCAL_SCAN_PACKS, PRIVILEGED_SCAN_PACKS
from oyst_core.privilege.recipes import split_scan_packs
from oyst_core.registry import get_registry


def _yara_on() -> bool:
    from oyst_core import yara_rules
    from oyst_core.config import load_config

    try:
        return load_config().yara.enabled and yara_rules.ready()
    except (OSError, ValueError):
        return False


class JobOrchestrator(OrchestratorHelpersMixin):
    def __init__(self, events: EventLog | None = None) -> None:
        self.events = events or EventLog()
        self.registry = get_registry()

    def _resolve_paths(self, profile: ScanProfile, paths: list[str] | None) -> list[str]:
        if paths:
            return [str(Path(p).expanduser()) for p in paths]
        defaults = [str(Path(p).expanduser()) for p in PROFILE_PATHS.get(profile, ["~"])]
        # A profile's own folders are suggestions: skip the ones this user doesn't have.
        present = [p for p in defaults if Path(p).exists()]
        return present or defaults[:1]

    def _resolve_packs(self, profile: ScanProfile, packs: list[str] | None) -> list[str]:
        if packs:
            return packs
        chosen = list(PROFILE_PACKS.get(profile, ["clamav"]))
        if profile in (ScanProfile.QUICK, ScanProfile.FULL) and _yara_on():
            chosen.append("yara")  # opt-in Linux YARA rules (oyst-cli yara on)
        return chosen

    def _split_path_and_audit_packs(
        self,
        profile: ScanProfile,
        packs: list[str] | None,
    ) -> tuple[list[str], list[str]]:
        """Separate path-scan packs from audit-only packs (e.g. lynis).

        Explicit ``--packs`` / custom selections may include lynis; it must run
        via audit(), never empty scan_paths().
        """
        resolved = self._resolve_packs(profile, packs)
        path_names: list[str] = []
        audit_names = list(PROFILE_AUDIT_PACKS.get(profile, []))
        for name in resolved:
            if name in AUDIT_ONLY_PACKS:
                if name not in audit_names:
                    audit_names.append(name)
            else:
                path_names.append(name)
        return path_names, audit_names

    def run_scan(
        self,
        *,
        profile: ScanProfile = ScanProfile.QUICK,
        paths: list[str] | None = None,
        packs: list[str] | None = None,
        backend: str = "auto",
        quarantine: bool = False,
        auto: bool | None = None,
        unattended: bool = False,
        on_progress: Callable[[str, float], None] | None = None,
        job_id: str | None = None,
    ) -> tuple[ScanResult, ExitCode]:
        """Scan, grade, and deal with confirmed threats.

        ``quarantine``: move every malware match that can be moved (the person asked for it).
        ``auto``: act on confirmed threats by itself; None follows ``quarantine.auto``.
        ``unattended``: nobody is watching, so anything doubtful is told as an alert too.
        """
        job_id = job_id or str(uuid.uuid4())
        side = False
        if not self.events.acquire_job_lock(job_id):
            # A long job is running. A plain virus look at named paths (an app checking what
            # it saved) runs beside it instead of waiting; anything else waits its turn.
            side_paths, side_audit = self._split_path_and_audit_packs(profile, packs)
            side = side_check.eligible(
                paths=paths, quarantine=quarantine, path_packs=side_paths, audit_packs=side_audit
            )
            if not side:
                result = ScanResult(
                    job_id=job_id,
                    profile=profile,
                    paths=[],
                    started_at=datetime.now(),
                )
                busy = PackError(pack="orchestrator", error="job already running")
                result.pack_errors.append(busy)
                return result, ExitCode.JOB_BUSY

        cancelled = side_check.never if side else self.events.cancel_requested
        token = side_check.mark(side)
        try:
            pack_names, audit_names = self._split_path_and_audit_packs(profile, packs)
            # Privileged integrity/audit first (one concert), then local malware packs.
            all_selected = [*pack_names, *audit_names]
            privileged, local = split_scan_packs(all_selected)
            # Path packs that are neither privileged nor local (shouldn't happen) stay local loop.
            other = [
                n
                for n in pack_names
                if n not in PRIVILEGED_SCAN_PACKS and n not in LOCAL_SCAN_PACKS
            ]
            local_path = [*local, *other]
            scan_paths = self._resolve_paths(profile, paths)
            result = ScanResult(
                job_id=job_id,
                profile=profile,
                paths=scan_paths,
                started_at=datetime.now(),
            )
            concert_steps: list[dict[str, Any]] = []

            def settle() -> None:
                self._settle(
                    result, concert_steps, quarantine=quarantine, auto=auto, unattended=unattended
                )

            self.events.log("scan", f"started {profile.value}", {"job_id": job_id})
            self._emit_progress(
                job_id,
                pack="",
                message="Starting",
                percent=0.0,
                state="running",
                on_progress=on_progress,
            )

            total = max(len(privileged) + len(local_path), 1)
            done = 0

            if privileged:
                if cancelled():
                    settle()
                    return self._cancel_result(result, job_id, on_progress)
                # Skip packs that are not installed.
                installed_priv: list[str] = []
                for name in privileged:
                    pack = self.registry.get(name)
                    if pack is None:
                        result.pack_errors.append(PackError(pack=name, error="unknown pack"))
                        continue
                    status = pack.doctor()
                    if not status.installed:
                        result.pack_errors.append(
                            PackError(pack=name, error=OPTIONAL_MISSING),
                        )
                        continue
                    installed_priv.append(name)
                if installed_priv:
                    self._emit_progress(
                        job_id,
                        pack=installed_priv[0],
                        message="Running privileged scanners (one authentication)",
                        percent=0.0,
                        state="running",
                        on_progress=on_progress,
                    )

                    def on_pack(name: str, finished: int) -> None:
                        self._emit_progress(
                            job_id,
                            pack=name,
                            message=f"Running {name}",
                            percent=(finished / total) * 100,
                            state="running",
                            on_progress=on_progress,
                        )

                    findings, errors, concert_steps = run_privileged_scan_concert(
                        job_id=job_id,
                        privileged_packs=installed_priv,
                        registry=self.registry,
                        on_pack=on_pack,
                    )
                    result.findings.extend(findings)
                    result.pack_errors.extend(errors)
                    done += len(installed_priv)
                    self._emit_progress(
                        job_id,
                        pack="",
                        message="Finished privileged scanners",
                        percent=(done / total) * 100,
                        state="running",
                        on_progress=on_progress,
                    )

            for idx, name in enumerate(local_path):
                if cancelled():
                    settle()
                    return self._cancel_result(result, job_id, on_progress)
                pack = self.registry.get(name)
                if pack is None:
                    result.pack_errors.append(PackError(pack=name, error="unknown pack"))
                    continue
                status = pack.doctor()
                if not status.installed:
                    if status.tier == PackTier.REQUIRED:
                        result.pack_errors.append(
                            PackError(
                                pack=name,
                                error=f"required pack missing: {status.install_hint}",
                            )
                        )
                        log_pack_errors(result)
                        result.finalize()
                        self._emit_progress(
                            job_id,
                            pack=name,
                            message=f"Missing required pack: {name}",
                            percent=((done + idx) / total) * 100,
                            state="failed",
                            on_progress=on_progress,
                        )
                        return result, ExitCode.PACK_MISSING
                    result.pack_errors.append(PackError(pack=name, error=OPTIONAL_MISSING))
                    continue
                pct = ((done + idx) / total) * 100
                self._emit_progress(
                    job_id,
                    pack=name,
                    message=f"Running {name}",
                    percent=pct,
                    state="running",
                    on_progress=on_progress,
                )
                scan_kwargs: dict[str, Any] = {"backend": backend, "profile": profile.value}
                if getattr(pack, "supports_cancel", False):
                    scan_kwargs["should_cancel"] = cancelled
                if getattr(pack, "supports_progress", False):
                    scan_kwargs["on_progress"] = self._pack_progress(
                        job_id, name, pct, ((done + idx + 1) / total) * 100, on_progress
                    )
                try:
                    findings = pack.scan_paths(scan_paths, **scan_kwargs)
                    result.findings.extend(findings)
                except PartialScanError as exc:
                    result.findings.extend(exc.findings)
                    if cancelled():
                        settle()
                        return self._cancel_result(result, job_id, on_progress)
                    result.pack_errors.append(PackError(pack=name, error=str(exc)))
                except Exception as exc:  # noqa: BLE001 — pack boundary
                    result.pack_errors.append(PackError(pack=name, error=str(exc)))
                self._emit_progress(
                    job_id,
                    pack=name,
                    message=f"Finished {name}",
                    percent=((done + idx + 1) / total) * 100,
                    state="running",
                    on_progress=on_progress,
                )

            settle()
            log_pack_errors(result)
            result.finalize()
            self.events.save_scan(result.model_dump(mode="json"))
            self.events.log(
                "scan",
                f"finished {profile.value}",
                {"job_id": job_id, "clean": result.clean},
            )
            self._emit_progress(
                job_id,
                pack="",
                message="Completed",
                percent=100.0,
                state="completed",
                on_progress=on_progress,
            )
            # Exit code reflects open findings; pack errors are handled below
            # (result.clean is False for either, so it can't distinguish them).
            has_open = not scan_is_clean(result.findings)
            # A threat this scan moved away was still a threat: whoever asked (an app checking
            # its download) must never read "clean". The saved report counts it as handled.
            handled = any(f.quarantined for f in result.findings)
            if handled:
                result.clean = False
            code = ExitCode.THREATS_FOUND if has_open or handled else ExitCode.SUCCESS
            if result.pack_errors and not result.findings:
                required_failed = any(
                    ((p := self.registry.get(e.pack)) is not None and p.tier == PackTier.REQUIRED)
                    for e in result.pack_errors
                )
                if required_failed:
                    code = ExitCode.PACK_MISSING
                elif code == ExitCode.SUCCESS:
                    code = ExitCode.ERROR
            return result, code
        finally:
            side_check.unmark(token)
            if not side:
                self.events.release_job_lock(job_id)

    def _cancel_result(
        self,
        result: ScanResult,
        job_id: str,
        on_progress: Callable[[str, float], None] | None,
    ) -> tuple[ScanResult, ExitCode]:
        result.finalize()
        result.state = JobState.CANCELLED
        self.events.log("scan", "cancelled", {"job_id": job_id})
        self.events.save_scan(result.model_dump(mode="json"))
        self._emit_progress(
            job_id,
            pack="",
            message="Cancelled",
            percent=0.0,
            state="cancelled",
            on_progress=on_progress,
        )
        return result, ExitCode.ERROR
