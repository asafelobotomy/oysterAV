"""How the ClamAV pack scans: oysterAV's engine, clamscan, or the host's clamd.

Every backend gets all of a job's paths in one go. clamscan used to run once per
path, and each run reloads the whole virus database (~10 s), so an app handing
over 200 files waited over half an hour.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

from oyst_core import side_check
from oyst_core.config import load_config
from oyst_core.models import Finding, FindingSeverity, PartialScanError, ScanProfile
from oyst_core.packs import clamd_engine
from oyst_core.packs.base import resolve_pack_binary
from oyst_core.packs.clamav_output import (
    count_files,
    file_counter,
    fold_not_checked,
    keep_line,
    only_limit_errors,
    parse_clamscan_stdout,
)
from oyst_core.packs.clamd_client import clamdscan_argv
from oyst_core.packs.clamd_session import SessionResult, count_walk, scan_session
from oyst_core.privileged.runner import CommandResult, run_command_cancellable
from oyst_core.privileged.runner_stream import run_command_streaming
from oyst_core.runtime.bundles.clamav import clamscan_database_args
from oyst_core.scan_excludes import (
    clamscan_exclude_regexes,
    merged_clamav_exclude_dirs,
    path_under_any,
)

# Kept for callers that import it; scans use ``scan_time_limit_s()`` (scan.time_limit_hours).
SCAN_TIMEOUT_SEC = 7200
# Paths per clamscan run: one database load each, argv stays far below ARG_MAX.
CLAMSCAN_BATCH = 500


def scan_time_limit_s() -> int:
    """How long one scanner may run on a scan's paths (scan.time_limit_hours)."""
    return load_config().scan.time_limit_hours * 3600


def time_limit_words() -> str:
    hours = load_config().scan.time_limit_hours
    return (
        f"stopped at the {hours} hour limit before every file was checked "
        "(Preferences: Longest time one scan may run)"
    )


class ClamavScanMixin:
    name = "clamav"

    def resolve_backend(self, backend: str = "auto") -> str:  # pragma: no cover - ClamAVPack
        raise NotImplementedError

    def ensure_ignore_sigs(self) -> Path | None:  # pragma: no cover - ClamAVPack
        raise NotImplementedError

    def scan_limit_flags(self, profile: ScanProfile | str) -> list[str]:
        """clamscan size/recursion limits from config (the engine's conf uses the same)."""
        cfg = load_config()
        profile_value = profile.value if isinstance(profile, ScanProfile) else str(profile)
        if cfg.scan.apply_limits_to == "quick" and profile_value != ScanProfile.QUICK.value:
            return []
        return [
            f"--max-filesize={cfg.scan.max_filesize}",
            f"--max-recursion={cfg.scan.max_recursion}",
            f"--max-files={cfg.scan.max_files}",
        ]

    def _append_profile_flags(self, argv: list[str], profile: ScanProfile | str) -> None:
        argv.extend(self.scan_limit_flags(profile))

    def _append_exclude_dirs(self, argv: list[str]) -> None:
        argv.extend(f"--exclude-dir={r}" for r in clamscan_exclude_regexes())

    def _append_profile_scan_mode(self, argv: list[str]) -> None:
        """linux-only skips Windows PE scanning for faster desktop clamscan runs."""
        if load_config().scan.clamav_profile == "linux-only":
            argv.append("--scan-pe=no")

    def scan(
        self,
        path: str | list[str],
        backend: str = "auto",
        profile: ScanProfile | str = ScanProfile.QUICK,
        should_cancel: Callable[[], bool] | None = None,
        on_line: Callable[[str], None] | None = None,
    ) -> CommandResult:
        """One clamscan / clamdscan run over every path given."""
        self.ensure_ignore_sigs()
        raw = [path] if isinstance(path, str) else path
        targets = [str(Path(p).expanduser().resolve()) for p in raw]
        cmd = "clamd" if backend == "clamd" else "clamscan"
        bin_path, _source = resolve_pack_binary("clamav", "clamdscan" if cmd == "clamd" else cmd)
        if not bin_path:
            raise FileNotFoundError(f"{'clamdscan' if cmd == 'clamd' else cmd} not found")
        if cmd == "clamd":
            # clamdscan ignores -r/--database/limits/--exclude-dir (clamd.conf owns them).
            profile_value = profile.value if isinstance(profile, ScanProfile) else str(profile)
            multiscan = profile_value in (ScanProfile.FULL.value, ScanProfile.SUITE.value)
            argv = clamdscan_argv(bin_path, targets[0], multiscan=multiscan)
            argv.extend(targets[1:])
        else:
            # Name what a limit skipped (fold_not_checked) instead of counting it clean.
            argv = [bin_path, "-r", "--stdout", "--no-summary", "--alert-exceeds-max=yes"]
            argv.extend(clamscan_database_args())
            self._append_profile_flags(argv, profile)
            self._append_exclude_dirs(argv)
            self._append_profile_scan_mode(argv)
            argv.extend(targets)
            if on_line is not None:  # streamed: per-file progress, clean lines not kept
                return run_command_streaming(
                    argv,
                    on_line=on_line,
                    keep=keep_line,
                    timeout=scan_time_limit_s(),
                    should_cancel=should_cancel,
                )
        return run_command_cancellable(
            argv, timeout=scan_time_limit_s(), should_cancel=should_cancel
        )

    def parse_findings(self, result: CommandResult) -> list[Finding]:
        """``<path>: <threat> FOUND`` lines (see clamav_output.parse_clamscan_stdout)."""
        return parse_clamscan_stdout(self.name, result.stdout)

    def scan_paths(
        self,
        paths: list[str],
        backend: str = "auto",
        profile: ScanProfile | str = ScanProfile.QUICK,
        should_cancel: Callable[[], bool] | None = None,
        on_progress: Callable[[int, int | None], None] | None = None,
    ) -> list[Finding]:
        try:
            found = self._scan_paths(paths, backend, profile, should_cancel, on_progress)
        except PartialScanError as exc:
            exc.findings[:] = fold_not_checked(self.name, exc.findings)
            raise
        return fold_not_checked(self.name, found)

    def _scan_paths(
        self,
        paths: list[str],
        backend: str,
        profile: ScanProfile | str,
        should_cancel: Callable[[], bool] | None,
        on_progress: Callable[[int, int | None], None] | None,
    ) -> list[Finding]:
        resolved = self.resolve_backend(backend)
        if resolved == "engine":
            found = self._scan_engine(paths, profile, should_cancel, on_progress)
            if found is not None:
                return found
            resolved = "clamscan"  # engine could not start: same scan, the slow way
        # clamd ignores --exclude-dir: drop hits under excluded dirs (e.g. the vault).
        excluded = (
            [str(Path(d).expanduser()) for d in merged_clamav_exclude_dirs()]
            if resolved == "clamd"
            else []
        )
        on_line: Callable[[str], None] | None = None
        if on_progress is not None and resolved == "clamscan":
            on_line = file_counter(on_progress, count_files(paths, clamscan_exclude_regexes()))
        all_findings: list[Finding] = []
        failures: list[str] = []
        step = CLAMSCAN_BATCH if resolved == "clamscan" else len(paths) or 1
        for start in range(0, len(paths), step):
            batch = paths[start : start + step]
            try:
                res = self.scan(
                    batch,
                    backend=resolved,
                    profile=profile,
                    should_cancel=should_cancel,
                    on_line=on_line,
                )
            except (FileNotFoundError, OSError) as exc:
                raise RuntimeError(str(exc)) from exc
            found = self.parse_findings(res)
            all_findings.extend(f for f in found if not path_under_any(f.path, excluded))
            where = batch[0] if len(batch) == 1 else f"{len(batch)} paths"
            if res.stopped == "cancel":
                raise PartialScanError("scan stopped; results may be incomplete", all_findings)
            if res.stopped == "timeout":
                failures.append(f"{where}: {time_limit_words()}")
                continue
            # clamscan/clamdscan: 0 clean, 1 virus found, >=2 error (DB load failure,
            # unreadable files, bad option). An error is never a clean result.
            if res.returncode not in (0, 1) and not only_limit_errors(res.stdout, res.stderr):
                detail = (res.stderr or "").strip().splitlines() or [
                    ln for ln in res.stdout.splitlines() if ln.startswith("ERROR:")
                ]
                failures.append(
                    f"{where}: exit {res.returncode}" + (f" ({detail[-1][:200]})" if detail else "")
                )
        if failures:
            raise PartialScanError("clamav reported errors: " + "; ".join(failures), all_findings)
        return all_findings

    def _scan_engine(
        self,
        paths: list[str],
        profile: ScanProfile | str,
        should_cancel: Callable[[], bool] | None,
        on_progress: Callable[[int, int | None], None] | None,
    ) -> list[Finding] | None:
        """Scan through oysterAV's warm multi-threaded clamd; None when it can't start."""
        self.ensure_ignore_sigs()
        regexes = clamscan_exclude_regexes()
        limits = self.scan_limit_flags(profile)
        targets = [str(Path(p).expanduser().resolve()) for p in paths]
        background = os.environ.get("OYST_SCAN_BACKGROUND") == "1"
        total = count_walk(paths, regexes) if on_progress is not None else None
        # A side check beside a scheduled scan can lose the engine when that scan's unit ends
        # (a plain clamd dies with it): it asks once more, which starts a fresh engine.
        tries = 2 if side_check.active() else 1
        res: SessionResult | None = None
        for _ in range(tries):
            on_file = _file_counter(on_progress, total)
            try:
                with clamd_engine.session(limits, regexes, background=background) as sock:
                    if sock is None:
                        return None
                    res = scan_session(
                        sock,
                        targets,
                        regexes,
                        timeout=scan_time_limit_s(),
                        should_cancel=should_cancel,
                        on_file=on_file,
                    )
            except OSError:
                return None
            finally:
                clamd_engine.after_scan()
            if not (res.stopped == "lost" and not res.found):
                break
        if res is None:
            return None
        return self._engine_findings(res)

    def _engine_findings(self, res: SessionResult) -> list[Finding]:
        findings = [
            Finding(
                pack=self.name,
                path=path,
                threat_name=threat or "unknown",
                severity=FindingSeverity.HIGH,
                message=f"{path}: {threat} FOUND",
                raw_line=f"{path}: {threat} FOUND",
            )
            for path, threat in res.found
        ]
        if res.stopped == "cancel":
            raise PartialScanError("scan stopped; results may be incomplete", findings)
        problems: list[str] = []
        if res.stopped == "timeout":
            problems.append(f"{time_limit_words()}, after {res.files:,} files")
        elif res.stopped == "lost":
            problems.append("the scan engine stopped answering mid-scan")
        if res.errors:
            more = f" (and {len(res.errors) - 1} more)" if len(res.errors) > 1 else ""
            problems.append(f"{len(res.errors)} couldn't be scanned: {res.errors[0][:200]}{more}")
        if problems:
            raise PartialScanError("clamav reported errors: " + "; ".join(problems), findings)
        return findings


def _file_counter(
    on_progress: Callable[[int, int | None], None] | None, total: int | None
) -> Callable[[], None] | None:
    """Per-file progress for the engine session (counts from 0 on every try)."""
    if on_progress is None:
        return None
    seen = [0]
    on_progress(0, total)

    def on_file() -> None:
        seen[0] += 1
        on_progress(seen[0], total)

    return on_file
