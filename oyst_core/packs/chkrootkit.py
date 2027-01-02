"""chkrootkit pack."""

from __future__ import annotations

import re

from oyst_core.models import Finding, FindingSeverity, PackStatus, PackTier
from oyst_core.packs.base import Pack, resolve_pack_binary
from oyst_core.privileged.helper_validate import resolve_trusted_binary
from oyst_core.privileged.runner import run_command
from oyst_core.privileged.scanner_exec import (
    privileged_scanner_unavailable_message,
    run_privileged_scanner,
)


class ChkrootkitPack(Pack):
    name = "chkrootkit"
    tier = PackTier.RECOMMENDED
    system_bins = ["chkrootkit"]
    min_version = "0.58"

    def doctor(self) -> PackStatus:
        path, source = resolve_pack_binary("chkrootkit", "chkrootkit")
        installed = path is not None
        version = None
        if path:
            try:
                res = run_command([path, "-V"], timeout=30)
                match = re.search(r"([\d.]+)", res.stdout + res.stderr)
                version = match.group(1) if match else None
            except (ValueError, OSError):
                version = None
        status = self._base_status(installed, version)
        if installed:
            status.details = {"tool_source": source, "binary": path}
            if source == "runtime":
                try:
                    resolve_trusted_binary("chkrootkit")
                except ValueError:
                    status.message = privileged_scanner_unavailable_message("chkrootkit")
        return status

    def scan(self) -> tuple[bool, str]:
        path, _ = resolve_pack_binary("chkrootkit", "chkrootkit")
        if not path:
            return False, "chkrootkit not installed"
        res = run_privileged_scanner(path, timeout=7200)
        out = res.stdout + res.stderr
        if res.returncode not in (0, 1) and "trusted binary" in (res.stderr or "").lower():
            return False, privileged_scanner_unavailable_message("chkrootkit")
        return res.returncode in (0, 1), out or privileged_scanner_unavailable_message("chkrootkit")

    def parse_findings(self, output: str) -> list[Finding]:
        """One finding per alarm. chkrootkit lists the files behind an alarm on the lines
        that follow it; they are kept, because the alarm means little without them."""
        findings: list[Finding] = []
        lines = output.splitlines()
        for index, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or not _is_hit(stripped):
                continue
            files: list[str] = []
            for later in lines[index + 1 :]:
                if not later.startswith("/"):
                    break
                files.append(later.strip())
            shown = ", ".join(files[:_FILES_SHOWN])
            if len(files) > _FILES_SHOWN:
                shown += f" and {len(files) - _FILES_SHOWN} more"
            findings.append(
                Finding(
                    pack=self.name,
                    path="system",
                    threat_name="chkrootkit-hit",
                    severity=FindingSeverity.HIGH,
                    message=f"{stripped.rstrip(':')}: {shown}" if shown else stripped,
                    raw_line="\n".join([line, *files]),
                )
            )
        return findings

    def scan_paths(
        self,
        paths: list[str],
        backend: str = "auto",
        profile: str = "quick",
    ) -> list[Finding]:
        _ = (paths, backend, profile)
        ok, output = self.scan()
        if not ok and "not found" in output.lower():
            raise RuntimeError(output[:300])
        return self.parse_findings(output)


_FILES_SHOWN = 5


def _is_hit(stripped: str) -> bool:
    lower = stripped.lower()
    # Clean / negative results contain these substrings — not hits.
    if "not infected" in lower or "no suspect" in lower or "nothing found" in lower:
        return False
    if lower.endswith("not found"):
        return False
    return (
        "infected" in lower
        or "possible rootkit" in lower
        or lower.startswith("warning: possible ")  # Debian's wording of INFECTED
        or re.search(r"\bINFECTED\b", stripped) is not None
        or "suspect" in lower
    )
