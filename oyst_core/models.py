"""Data models and exit codes."""

from __future__ import annotations

from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Any

from pydantic import BaseModel, Field

from oyst_core.finding_status import scan_is_clean


class ExitCode(IntEnum):
    SUCCESS = 0
    THREATS_FOUND = 1
    ERROR = 2
    JOB_BUSY = 3
    PRIVILEGE_DENIED = 4
    PACK_MISSING = 5


class PackTier(StrEnum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    OPTIONAL = "optional"


class FindingSeverity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class JobState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanProfile(StrEnum):
    QUICK = "quick"
    FULL = "full"
    INTEGRITY = "integrity"
    SUITE = "suite"
    CUSTOM = "custom"


PROFILE_PACKS: dict[ScanProfile, list[str]] = {
    ScanProfile.QUICK: ["clamav"],
    ScanProfile.FULL: ["clamav", "maldet"],
    ScanProfile.INTEGRITY: ["rkhunter", "chkrootkit", "unhide"],
    ScanProfile.SUITE: ["clamav", "rkhunter", "chkrootkit"],
    ScanProfile.CUSTOM: [],
}

# Audit-only packs run after path scans for the given profile (not via scan_paths).
PROFILE_AUDIT_PACKS: dict[ScanProfile, list[str]] = {
    ScanProfile.SUITE: ["lynis"],
}

# Packs that must use audit() even when listed in --packs / custom selection.
AUDIT_ONLY_PACKS: frozenset[str] = frozenset({"lynis"})

PROFILE_PATHS: dict[ScanProfile, list[str]] = {
    # Where new files land and where programs start from: downloads, the desktop, personal
    # programs (~/.local/bin, ~/Applications for AppImages) and login items.
    ScanProfile.QUICK: [
        "~/Downloads",
        "~/Desktop",
        "~/.local/bin",
        "~/Applications",
        "~/.config/autostart",
    ],
    ScanProfile.FULL: ["~"],
    ScanProfile.INTEGRITY: ["/"],
    ScanProfile.SUITE: ["~"],
    ScanProfile.CUSTOM: [],
}


class PackStatus(BaseModel):
    name: str
    tier: PackTier
    installed: bool
    version: str | None = None
    min_version: str | None = None
    version_ok: bool = True
    message: str = ""
    install_hint: str = ""
    details: dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    pack: str
    path: str
    threat_name: str
    severity: FindingSeverity = FindingSeverity.MEDIUM
    message: str = ""
    raw_line: str = ""
    quarantined: bool = False
    resolved: bool = False
    # Plain words on what the finding means and what to do (finding_grade.py).
    note: str = ""
    # Whether oysterAV would move this file to quarantine (exists, malware pack, not refused).
    can_quarantine: bool = False
    # Names the finding for `oyst-cli finding do`; the same from one scan to the next.
    ref: str = ""
    # The package whose reinstall puts this altered file back ("" when that isn't the fix).
    repair_package: str = ""


class PackError(BaseModel):
    pack: str
    error: str


class PartialScanError(RuntimeError):
    """A pack ran but reported an error; ``findings`` holds what it did detect.

    Lets the orchestrator keep partial detections *and* record a pack error so
    the scan is never reported clean (e.g. clamscan exit code 2).
    """

    def __init__(self, message: str, findings: list[Finding]) -> None:
        super().__init__(message)
        self.findings = findings


class ScanResult(BaseModel):
    job_id: str
    profile: ScanProfile
    paths: list[str]
    started_at: datetime
    finished_at: datetime | None = None
    findings: list[Finding] = Field(default_factory=list)
    pack_errors: list[PackError] = Field(default_factory=list)
    clean: bool = True
    state: JobState = JobState.COMPLETED

    def finalize(self) -> None:
        self.finished_at = datetime.now()
        self.clean = scan_is_clean(self.findings, self.pack_errors)
        if self.state not in (JobState.CANCELLED, JobState.FAILED):
            self.state = JobState.COMPLETED


class QuarantineEntry(BaseModel):
    id: int
    original_path: str
    vault_path: str
    sha256: str
    threat_name: str = ""
    quarantined_at: datetime
    # Since 0.9.0. size: bytes of the original file; sealed: stored encrypted,
    # so it cannot run; expires_at: when it is deleted for good (None: kept).
    size: int | None = None
    sealed: bool = True
    expires_at: datetime | None = None
    found_by: str = ""
    engine: str = ""
    # The community rule that flagged it is gone from every signature file (rule_check.py).
    rule_withdrawn: bool = False
