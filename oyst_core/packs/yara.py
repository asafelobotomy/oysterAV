"""Optional YARA pack: the compiled Linux rules from ``yara_rules`` over a scan's paths.

Only added to the quick and full scans when ``yara.enabled`` is on and the rules are compiled
(see ``orchestrator``), so nobody pays for it by default. Kept light: precompiled rules (no
parsing per scan), two threads, files over 64 MB skipped (and said so), symlinks not followed.
A rule match is a medium finding: YARA rules describe what malware looks like, so a match is
worth a look, not proof.
"""

from __future__ import annotations

import os
import re
import tempfile

from oyst_core.models import Finding, FindingSeverity, PackStatus, PackTier, PartialScanError
from oyst_core.packs.base import Pack
from oyst_core.privileged.runner import run_command

THREADS = "2"
SKIP_LARGER = str(64 * 1024 * 1024)
TIMEOUT_S = 3600
_MATCH = re.compile(r"^(?P<rule>[A-Za-z_]\w*) (?P<path>/.+)$")


class YaraPack(Pack):
    name = "yara"
    tier = PackTier.OPTIONAL
    system_bins = ["yara"]

    def doctor(self) -> PackStatus:
        from oyst_core import yara_rules

        info = yara_rules.status()
        status = self._base_status(bool(info["installed"]))
        if info["installed"] and not info["ready"]:
            status.message = "No rules yet: oyst-cli yara on"
        elif info["ready"]:
            status.message = f"{info['rules']} Linux rules (updated {info['updated_at']})"
        status.details = info
        return status

    def parse(self, output: str) -> list[Finding]:
        found: list[Finding] = []
        for line in output.splitlines():
            m = _MATCH.match(line.strip())
            if m:
                found.append(
                    Finding(
                        pack=self.name,
                        path=m["path"],
                        threat_name=f"YARA.{m['rule']}",
                        severity=FindingSeverity.MEDIUM,
                        message=f"matches the YARA rule {m['rule']}",
                        raw_line=line.strip()[:500],
                    )
                )
        return found

    def scan_paths(
        self,
        paths: list[str],
        backend: str = "auto",
        profile: str = "quick",
    ) -> list[Finding]:
        from oyst_core import yara_rules

        _ = (backend, profile)
        tool = yara_rules.yara_binary()
        if not tool or not yara_rules.ready():
            return []
        findings: list[Finding] = []
        problems: list[str] = []
        for path in paths:
            argv = [tool, "-C", "-r", "-w", "-N", "-p", THREADS, "-z", SKIP_LARGER]
            argv += [str(yara_rules.compiled_path()), path]
            res = run_command(argv, timeout=TIMEOUT_S)
            findings += self.parse(res.stdout)
            # A file yara can't open is ClamAV's to judge too; only a failed run is an error
            # (uQexec and the other callers treat a pack error as "couldn't check").
            if res.returncode not in (0, 1):
                errors = [ln for ln in res.stderr.splitlines() if ln.strip()] or ["yara failed"]
                problems.append(f"{path}: {errors[0][:200]}")
        if problems:
            raise PartialScanError("yara: " + "; ".join(problems[:5]), findings)
        return findings

    def scan_list(self, files: list[str]) -> list[Finding]:
        """For the check-up: just these files, through one yara run."""
        from oyst_core import yara_rules

        tool = yara_rules.yara_binary()
        if not tool or not yara_rules.ready() or not files:
            return []
        fd, listing = tempfile.mkstemp(prefix="oyst-yara-", suffix=".txt")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(files) + "\n")
            argv = [tool, "-C", "-w", "-N", "-p", THREADS, "-z", SKIP_LARGER, "--scan-list"]
            res = run_command(argv + [str(yara_rules.compiled_path()), listing], timeout=600)
        finally:
            os.unlink(listing)
        return self.parse(res.stdout)


__all__ = ["YaraPack"]
