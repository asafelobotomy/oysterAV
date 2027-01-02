"""Pydantic config models and shared literals/constants."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from oyst_core.security_news_sources import DEFAULT_SOURCE_IDS, default_source_ids
from oyst_core.ui_theme import DEFAULT_UI_THEME, UiThemeId

RuntimeMode = Literal["full", "lite"]
ClamavProfile = Literal["full", "linux-only"]
ApplyLimitsTo = Literal["quick", "all"]

KNOWN_FANGFRISCH_PROVIDERS: frozenset[str] = frozenset(
    {
        "sanesecurity",
        "interserver",
        "malwarepatrol",
        "securiteinfo",
    },
)
# Older configs spelled it like this; fangfrisch's section is lowercase.
_FANGFRISCH_ALIASES: dict[str, str] = {"securiteInfo": "securiteinfo"}
# Providers that no longer serve fangfrisch's URLs. URLhaus file exports need an
# abuse.ch Auth-Key since 2026-10-21 (the old URL answers 410 Gone), so configs that
# still name it load fine and simply drop it.
RETIRED_FANGFRISCH_PROVIDERS: frozenset[str] = frozenset({"urlhaus"})
# Both free and keyless; the others need an account (receipt / customer id).
DEFAULT_FANGFRISCH_PROVIDERS: tuple[str, ...] = ("sanesecurity", "interserver")

_RKHUNTER_TEST_RE = re.compile(r"^[a-z][a-z0-9_]*$")
_SIG_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_MAX_FILESIZE_RE = re.compile(r"^\d+[KMGkmg]?$")
_FILESIZE_UNITS = {"K": 1024, "M": 1024**2, "G": 1024**3}
MAX_FILESIZE_LIMIT = 4 * 1024**3  # ClamAV's own ceiling for one file
MAX_FILESIZE_HELP = "max_filesize must look like 25M or 100K, and be at most 4G"


def max_filesize_ok(value: str) -> bool:
    """A size ClamAV accepts: digits with K, M or G (none = bytes), no more than 4G."""
    cleaned = value.strip()
    if not _MAX_FILESIZE_RE.match(cleaned) or len(cleaned) > 12:
        return False
    unit = _FILESIZE_UNITS.get(cleaned[-1].upper(), 0)
    number = int(cleaned[:-1] if unit else cleaned)
    return number * (unit or 1) <= MAX_FILESIZE_LIMIT


ScheduleFrequency = Literal["hourly", "daily", "weekly", "custom"]
ScheduleQuarantine = Literal["auto", "on", "off"]
# inherit → use scan.backend (same pattern as schedule.quarantine=auto → quarantine.auto)
ScheduleBackend = Literal["inherit", "auto", "clamd", "clamscan"]


class QuarantineConfig(BaseModel):
    # Move confirmed threats (known malware by name) away without asking; threat_response.py.
    auto: bool = True
    vault_dir: str = ""
    # Best-effort overwrite before unlink; SSDs may retain blocks until reclaim.
    secure_wipe: bool = False
    # Entries older than this are deleted for good (0: keep until deleted by hand).
    keep_days: int = Field(default=90, ge=0, le=3650)
    # Oldest entries go once the vault is larger than this (0: no limit).
    max_mb: int = Field(default=2048, ge=0, le=1048576)


class ClamonaccConfig(BaseModel):
    enabled: bool = False
    paths: list[str] = Field(
        default_factory=lambda: ["~/Downloads", "~/Desktop", "~/.local/bin", "~/Applications"]
    )
    prevention: bool = False
    exclude_paths: list[str] = Field(
        default_factory=lambda: ["~/.cache", "~/.local/share/Trash"],
    )


class MaldetMonitorConfig(BaseModel):
    enabled: bool = False
    mode: str = "users"
    paths: list[str] = Field(default_factory=list)


class ScanDefaults(BaseModel):
    """Interactive scan defaults (manual CLI/GUI). Schedule has its own overrides."""

    profile: str = "quick"
    backend: str = "auto"
    # PE scan mode for clamscan only — not runtime.mode (full/lite install delivery).
    clamav_profile: ClamavProfile = "full"
    max_filesize: str = "25M"
    max_recursion: int = 8
    max_files: int = 10000
    # clamscan --exclude-dir (not clamonacc.exclude_paths / on-access).
    exclude_dirs: list[str] = Field(default_factory=list)
    apply_limits_to: ApplyLimitsTo = "quick"
    # Skip folders tools rebuild on their own (node_modules, Rust target, pip/npm caches...).
    skip_rebuildable: bool = True
    # oysterAV's own scan engine (private clamd) stays loaded this long after a scan; 0 = stop.
    engine_idle_minutes: int = Field(default=10, ge=0, le=1440)
    # A scan still running after this long is stopped and reported as unfinished.
    time_limit_hours: int = Field(default=8, ge=1, le=72)

    @field_validator("max_filesize")
    @classmethod
    def _validate_max_filesize(cls, value: str) -> str:
        cleaned = value.strip()
        if _MAX_FILESIZE_RE.match(cleaned) and not max_filesize_ok(cleaned):
            return "4G"  # a saved setting past the ceiling still loads; `config set` refuses it
        if not max_filesize_ok(cleaned):
            raise ValueError(MAX_FILESIZE_HELP)
        return cleaned

    @field_validator("max_recursion", "max_files")
    @classmethod
    def _validate_positive_int(cls, value: int) -> int:
        if value < 1:
            raise ValueError("must be >= 1")
        return value


class ClamavConfig(BaseModel):
    ignore_sigs: list[str] = Field(default_factory=list)

    @field_validator("ignore_sigs")
    @classmethod
    def _validate_ignore_sigs(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            name = raw.strip()
            if not name:
                continue
            if not _SIG_NAME_RE.match(name):
                raise ValueError(f"invalid signature name: {raw}")
            out.append(name)
        return out


class FangfrischConfig(BaseModel):
    providers: list[str] = Field(
        default_factory=lambda: list(DEFAULT_FANGFRISCH_PROVIDERS),
    )

    @field_validator("providers")
    @classmethod
    def _validate_providers(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        dropped_retired = False
        for raw in value:
            name = raw.strip()
            name = _FANGFRISCH_ALIASES.get(name, name)
            if not name:
                continue
            if name in RETIRED_FANGFRISCH_PROVIDERS:
                dropped_retired = True
                continue
            if name not in KNOWN_FANGFRISCH_PROVIDERS:
                raise ValueError(
                    "fangfrisch provider must be one of: "
                    + ", ".join(sorted(KNOWN_FANGFRISCH_PROVIDERS)),
                )
            if name not in out:
                out.append(name)
        if not out and dropped_retired:
            out = list(DEFAULT_FANGFRISCH_PROVIDERS)
        return out


class ScheduleConfig(BaseModel):
    enabled: bool = False
    profile: str = "quick"
    packs: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list)
    frequency: ScheduleFrequency = "daily"
    time: str = "02:00"
    weekday: str = "mon"
    on_calendar: str = ""
    persistent: bool = True
    quarantine: ScheduleQuarantine = "auto"
    backend: ScheduleBackend = "inherit"
    # A quick daily run widens to the whole home folder this often (mains power only); 0 = never.
    full_every_days: int = Field(default=7, ge=0, le=90)


class YaraConfig(BaseModel):
    # Opt-in Linux YARA rules (YARA Forge core, compiled once) added to quick and full scans.
    enabled: bool = False


class SetupConfig(BaseModel):
    completed: bool = False
    completed_at: str | None = None
    skipped_steps: list[str] = Field(default_factory=list)
    # Resolved oyst_core package path when setup was marked complete ("" = legacy).
    completed_install: str = ""


class RKHunterConfig(BaseModel):
    skip_keypress: bool = True
    disable_tests: list[str] = Field(default_factory=lambda: ["suspscan"])

    @field_validator("disable_tests")
    @classmethod
    def _validate_disable_tests(cls, value: list[str]) -> list[str]:
        out: list[str] = []
        for raw in value:
            name = raw.strip()
            if not name:
                continue
            if not _RKHUNTER_TEST_RE.match(name):
                raise ValueError(f"invalid rkhunter test name: {raw}")
            if name not in out:
                out.append(name)
        return out


class LynisConfig(BaseModel):
    quick: bool = True


class RuntimeConfig(BaseModel):
    """Install/delivery mode only — PE scan mode lives under scan.clamav_profile."""

    mode: RuntimeMode = "full"
    # Full mode only: oysterAV user timer refreshes the private signature DB.
    auto_update_signatures: bool = True


class FirewallConfig(BaseModel):
    """Preferred oysterAV-managed firewall backend (ufw|firewalld|none)."""

    managed_backend: str | None = None
    # Opt-in: the check-up asks one outside site which address and DNS the internet sees.
    self_test: bool = False


class UiConfig(BaseModel):
    run_at_startup: bool = False
    start_minimized: bool = False
    minimize_to_tray: bool = False
    security_news: bool = True
    security_news_sources: list[str] = Field(default_factory=default_source_ids)
    security_news_max_age_days: int = 14
    theme: UiThemeId = DEFAULT_UI_THEME
    # One-time marker: configs written before the uQ theme existed had the old
    # default (Gruvbox Dark Hard) auto-saved; it is moved to "uq" once.
    theme_migrated: bool = True
    terminal_show_raw: bool = False

    @field_validator("security_news_sources")
    @classmethod
    def _own_distro_news(cls, value: list[str]) -> list[str]:
        # Up to 0.6.3 every feed was on by default and that list was saved; it now means
        # "the default", which is this system's own feed.
        return default_source_ids() if value == list(DEFAULT_SOURCE_IDS) else value


class OysterConfig(BaseModel):
    quarantine: QuarantineConfig = Field(default_factory=QuarantineConfig)
    clamonacc: ClamonaccConfig = Field(default_factory=ClamonaccConfig)
    maldet_monitor: MaldetMonitorConfig = Field(default_factory=MaldetMonitorConfig)
    scan: ScanDefaults = Field(default_factory=ScanDefaults)
    clamav: ClamavConfig = Field(default_factory=ClamavConfig)
    fangfrisch: FangfrischConfig = Field(default_factory=FangfrischConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    setup: SetupConfig = Field(default_factory=SetupConfig)
    rkhunter: RKHunterConfig = Field(default_factory=RKHunterConfig)
    lynis: LynisConfig = Field(default_factory=LynisConfig)
    runtime: RuntimeConfig = Field(default_factory=RuntimeConfig)
    firewall: FirewallConfig = Field(default_factory=FirewallConfig)
    ui: UiConfig = Field(default_factory=UiConfig)
    yara: YaraConfig = Field(default_factory=YaraConfig)

    def vault_path(self) -> Path:
        # Lazy import via façade so monkeypatches on oyst_core.config.data_dir apply.
        from oyst_core import config as cfg_facade

        base = (cfg_facade.data_dir() / "quarantine").resolve()
        if not self.quarantine.vault_dir:
            return base
        candidate = Path(self.quarantine.vault_dir).expanduser().resolve()
        try:
            candidate.relative_to(cfg_facade.data_dir().resolve())
        except ValueError:
            return base
        return candidate
