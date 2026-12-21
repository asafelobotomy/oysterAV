"""rkhunter pack."""

from __future__ import annotations

import re

from oyst_core.models import Finding, FindingSeverity, PackStatus, PackTier
from oyst_core.packs.base import Pack, resolve_pack_binary
from oyst_core.packs.rkhunter_result import rkhunter_detail, update_ok, update_summary
from oyst_core.privileged.helper import run_privileged
from oyst_core.privileged.helper_validate import resolve_trusted_binary
from oyst_core.privileged.runner import run_command
from oyst_core.privileged.scanner_exec import (
    privileged_scanner_unavailable_message,
    run_privileged_scanner,
)


class RKHunterPack(Pack):
    name = "rkhunter"
    tier = PackTier.RECOMMENDED
    system_bins = ["rkhunter"]
    min_version = "1.4.6"

    def doctor(self) -> PackStatus:
        path, source = resolve_pack_binary("rkhunter", "rkhunter")
        installed = path is not None
        version = None
        if path:
            try:
                res = run_command([path, "--version"], timeout=30)
                match = re.search(r"([\d.]+)", res.stdout)
                version = match.group(1) if match else "1.4.6"
            except PermissionError:
                # Root-only on Arch (mode 0700): installed, but only oyst-helper can run it.
                version = None
            except (ValueError, OSError):
                version = "unknown"
        status = self._base_status(installed, version)
        if installed:
            status.details = {"tool_source": source, "binary": path}
            runtime_note = None
            if source == "runtime":
                try:
                    resolve_trusted_binary("rkhunter")
                except ValueError:
                    runtime_note = privileged_scanner_unavailable_message("rkhunter")
            propupd_note = (
                "Upstream releases are infrequent; run propupd after OS updates. "
                "Never propupd on a suspect system."
            )
            status.message = runtime_note or propupd_note
        return status

    def update(self) -> tuple[bool, str]:
        res = run_privileged(["rkhunter", "--update"], timeout=600)
        detail = rkhunter_detail(res.stdout or "", res.stderr or "")
        return update_ok(res.returncode), update_summary(res.returncode, detail)

    def propupd(self) -> tuple[bool, str]:
        res = run_privileged(["rkhunter", "--propupd"], timeout=600)
        return res.returncode == 0, rkhunter_detail(res.stdout or "", res.stderr or "")

    def versioncheck(self) -> tuple[bool, str]:
        path, _ = resolve_pack_binary("rkhunter", "rkhunter")
        if not path:
            return False, "rkhunter not installed"
        res = run_privileged([path, "--versioncheck"], timeout=600)
        return res.returncode == 0, (res.stdout or res.stderr).strip()

    def scan(self, skip_keypress: bool = True) -> tuple[bool, str]:
        path, _ = resolve_pack_binary("rkhunter", "rkhunter")
        if not path:
            return False, "rkhunter not installed"
        # DISABLE_TESTS overlay is applied by scan-concert / setup-harden /
        # explicit resolve — not here (avoids a second polkit prompt).
        tail = ["--check", "--sk", "--rwo"] if skip_keypress else ["--check"]
        res = run_privileged_scanner(path, tail, timeout=7200)
        # --rwo warnings go to stdout via display(). Child-tool noise (egrep
        # obsolescent, grep stray \) lands on stderr — do not feed that to parse.
        output = res.stdout or ""
        if res.returncode != 0 and not output.strip() and (res.stderr or "").strip():
            output = res.stderr
        return res.returncode == 0, output

    def parse_findings(self, output: str) -> list[Finding]:
        """One finding per ``Warning:`` line; the indented lines under it (``File: /usr/bin/x``,
        hashes, the files found in /dev) are its details, kept in ``raw_line``."""
        findings: list[Finding] = []
        current: Finding | None = None
        for line in output.splitlines():
            stripped = line.strip()
            if not stripped.startswith("Warning:"):
                if current is not None and stripped and line[:1].isspace():
                    current.raw_line += "\n" + stripped
                    if current.path == "system":
                        current.path = self._detail_path(stripped) or "system"
                elif not line[:1].isspace():
                    current = None
                continue
            lower = stripped.lower()
            # Progress / responsibility boilerplate still prefixed Warning: under --rwo.
            if "checking for prerequisites" in lower:
                current = None
                continue
            threat_name, severity = self._classify_warning(stripped)
            path = self._extract_path(stripped)
            current = Finding(
                pack=self.name,
                path=path or "system",
                threat_name=threat_name,
                severity=severity,
                message=stripped,
                raw_line=line,
            )
            findings.append(current)
        return findings

    @staticmethod
    def _detail_path(detail: str) -> str | None:
        """``File: /usr/bin/ls`` under a property change names the file."""
        match = re.match(r"File:\s+(/\S+)", detail)
        return match.group(1) if match else None

    @staticmethod
    def _classify_warning(line: str) -> tuple[str, FindingSeverity]:
        """Map a real rkhunter Warning: line to threat category + severity."""
        lower = line.lower()
        if "propupd" in lower or "property file updates" in lower:
            return "rkhunter-advisory", FindingSeverity.INFO
        if "ssh configuration option" in lower:
            return "rkhunter-ssh", FindingSeverity.LOW
        if "hidden file found" in lower or "hidden directory found" in lower:
            return "rkhunter-hidden", FindingSeverity.LOW
        if "replaced by a script" in lower or "has been replaced" in lower:
            return "rkhunter-script-replacement", FindingSeverity.LOW
        if "rootkit" in lower or "trojan" in lower:
            return "rkhunter-rootkit", FindingSeverity.HIGH
        return "rkhunter-warning", FindingSeverity.MEDIUM

    @staticmethod
    def _extract_path(line: str) -> str | None:
        """Pull a filesystem path from common rkhunter warning formats."""
        # Hidden file/directory found: /path: …
        match = re.search(
            r"Hidden (?:file|directory) found:\s+(\S+?)(?::|\s|$)",
            line,
            re.IGNORECASE,
        )
        if match:
            candidate = match.group(1).rstrip(":")
            if candidate.startswith("/"):
                return candidate
        # The command '/usr/bin/egrep' has been replaced…
        # The file '/usr/bin/wget' exists on the system, but is not present in the rkhunter.dat…
        match = re.search(r"The (?:command|file) '([^']+)'", line)
        if match and match.group(1).startswith("/"):
            return match.group(1)
        return None

    def scan_paths(
        self,
        paths: list[str],
        backend: str = "auto",
        profile: str = "quick",
    ) -> list[Finding]:
        _ = (paths, backend, profile)
        ok, output = self.scan()
        if not ok and "Warning" not in output:
            raise RuntimeError(output[:500])
        return self.parse_findings(output)
