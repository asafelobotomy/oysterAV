"""Cheap security summary for `oyst-cli status summary` (desktop widgets, uQ).

Reads only local state: the last scan row in the event log, the signature
database mtimes and the quarantine vault's row count. It never runs a scanner,
probes packs, starts a subprocess or asks for privileges, so a status bar can
poll it every few seconds.
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from oyst_core.events import EventLog
from oyst_core.health import SIGNATURE_STALE_HOURS

SummaryState = Literal["ok", "warning", "threat"]

SUMMARY_SCHEMA = 1

UFW_CONF = Path("/etc/ufw/ufw.conf")
BOOT_GUARD = Path("/usr/local/libexec/bindle/boot-guard-check")


UFW_UNITS = (Path("/usr/lib/systemd/system/ufw.service"), Path("/lib/systemd/system/ufw.service"))
UFW_BOOT_LINK = Path("/etc/systemd/system/multi-user.target.wants/ufw.service")


def _ufw_starts_at_boot(units: tuple[Path, ...], link: Path) -> bool:
    """False only where ufw ships a systemd unit (Arch, Fedora) that isn't enabled."""
    if not any(unit.is_file() for unit in units):
        return True
    return link.is_symlink() or link.is_file()


def firewall_check(
    conf: Path = UFW_CONF,
    units: tuple[Path, ...] = UFW_UNITS,
    boot_link: Path = UFW_BOOT_LINK,
) -> dict[str, Any]:
    """ufw's on/off state from its config file; never runs ufw (that needs root)."""
    try:
        text = conf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {
            "id": "firewall",
            "state": "unknown",
            "detail": "ufw is not installed or not readable",
        }
    on = any(line.strip().upper() == "ENABLED=YES" for line in text.splitlines())
    if on and not _ufw_starts_at_boot(units, boot_link):
        return {
            "id": "firewall",
            "state": "warning",
            "detail": "ufw is on now but will not start after a restart. "
            "Turn the firewall off and on again in Security to fix it.",
        }
    return {
        "id": "firewall",
        "state": "ok" if on else "warning",
        "detail": "ufw is on" if on else "ufw is installed but turned off",
    }


BOOT_GUARD_CACHE_HOURS = 6.0


def _boot_guard_cache() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "oysterav" / "boot-guard.txt"


def _boot_guard_result(out: str) -> dict[str, Any]:
    out = out.strip()
    if out:
        return {"id": "boot_guard", "state": "warning", "detail": out.splitlines()[0][:200]}
    return {"id": "boot_guard", "state": "ok", "detail": "boot images match the installed kernels"}


def boot_guard_check(
    script: Path = BOOT_GUARD, cache: Path | None = None, now: float | None = None
) -> dict[str, Any]:
    """Bindle's boot-guard: warnings from its check script mean a boot image is stale.

    The script can take several seconds (it reads every boot image), far too long for a status
    bar, so it runs detached and writes its answer to a cache file; the summary reports the cached
    answer (refreshed after six hours) and says so while there is none yet.
    """
    if not script.is_file() or shutil.which("objcopy") is None:
        return {
            "id": "boot_guard",
            "state": "unknown",
            "detail": "Bindle's boot-guard is not installed",
        }
    cache = cache or _boot_guard_cache()
    now = time.time() if now is None else now
    cached: dict[str, Any] | None = None
    fresh = False
    try:
        cached = _boot_guard_result(cache.read_text(encoding="utf-8", errors="replace"))
        fresh = now - cache.stat().st_mtime < BOOT_GUARD_CACHE_HOURS * 3600
    except OSError:
        pass
    if not fresh and not cache.with_suffix(".lock").exists():
        try:
            cache.parent.mkdir(parents=True, exist_ok=True)
            lock = cache.with_suffix(".lock")
            lock.write_text("", encoding="utf-8")
            subprocess.Popen(  # noqa: S603
                [
                    "/bin/sh",
                    "-c",
                    'out=$("$1" 2>&1 | head -n 1); printf %s "$out" >"$2.tmp"'
                    ' && mv "$2.tmp" "$2"; rm -f "$3"',
                    "boot-guard",
                    str(script),
                    str(cache),
                    str(lock),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError:
            pass
    if cached is not None:
        return cached
    return {
        "id": "boot_guard",
        "state": "unknown",
        "detail": "checking the boot images; ask again in a moment",
    }


def quarantine_count(vault_dir: Path) -> int:
    """Number of quarantined files, read-only; 0 when the vault has no database yet."""
    db = vault_dir / "vault.db"
    if not db.is_file():
        return 0
    try:
        conn = sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT COUNT(*) FROM entries").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return 0
    return int(row[0]) if row else 0


def _count(vault_dir: Path | None) -> int:
    if vault_dir is not None:
        return quarantine_count(vault_dir)
    from oyst_core.vaults import vault_count

    return vault_count(lambda: quarantine_count(_vault_dir()))


def _signature_age_hours() -> float | None:
    from oyst_core.packs.freshclam import FreshclamPack

    return FreshclamPack().signature_age_hours()


def _setup_completed() -> bool:
    """Whether first-time setup has been marked complete (config only; no pack probing)."""
    from oyst_core.config import load_config

    return bool(load_config().setup.completed)


def _vault_dir() -> Path:
    from oyst_core.config import load_config

    return load_config().vault_path()


def _age_hours(stamp: str | None, now: datetime) -> float | None:
    if not stamp:
        return None
    try:
        when = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    if when.tzinfo is not None:
        when = when.astimezone().replace(tzinfo=None)
    return max(0.0, (now - when).total_seconds() / 3600.0)


def classify(
    *,
    last_scan: dict[str, Any] | None,
    signature_age_hours: float | None,
) -> tuple[SummaryState, list[str]]:
    """`threat` while the last scan has an open threat (high or critical); `warning` for
    anything else to look at, including findings graded Suspicious or Check."""
    reasons: list[str] = []
    state: SummaryState = "ok"
    open_findings = int(last_scan.get("open_findings_count") or 0) if last_scan else 0
    threats = int(last_scan.get("open_threats_count", open_findings) or 0) if last_scan else 0
    if threats > 0:
        state = "threat"
        plural = "s" if threats != 1 else ""
        reasons.append(f"{threats} threat{plural} found in the last scan")
    to_check = open_findings - threats
    if to_check > 0:
        plural = "s" if to_check != 1 else ""
        reasons.append(f"{to_check} thing{plural} to check from the last scan")
    if last_scan is None:
        reasons.append("no scan has run yet")
    elif str(last_scan.get("state") or "") == "failed":
        reasons.append("the last scan failed")
    elif last_scan.get("has_errors"):
        reasons.append("the last scan had scanner errors")
    if signature_age_hours is None:
        reasons.append("no virus signatures found")
    elif signature_age_hours > SIGNATURE_STALE_HOURS:
        reasons.append(f"virus signatures are {int(signature_age_hours)} hours old")
    if state == "ok" and reasons:
        state = "warning"
    return state, reasons


def _to_handle(last: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The last scan's open findings, with what oysterAV can do about each."""
    if not last or not last.get("open_findings_count"):
        return []
    from oyst_core.finding_actions import open_findings

    return open_findings(str(last["job_id"]))


def scan_progress(job: dict[str, Any]) -> dict[str, Any]:
    """The running scan's progress for a status bar: percent 0-100, the pack and a short stage."""
    try:
        percent = max(0.0, min(100.0, float(job.get("percent") or 0)))
    except (TypeError, ValueError):
        percent = 0.0
    return {
        "percent": round(percent, 1),
        "pack": str(job.get("pack") or ""),
        "message": str(job.get("message") or "")[:120],
        "state": str(job.get("state") or "running"),
        "started_at": job.get("started_at"),
    }


def build_summary(
    events: EventLog | None = None,
    *,
    vault_dir: Path | None = None,
    signature_age_hours: float | None | Literal["probe"] = "probe",
    now: datetime | None = None,
    deep: bool = False,
    checks: list[dict[str, Any]] | None = None,
    setup_completed: bool | None = None,
) -> dict[str, Any]:
    """The summary dict; arguments exist for tests. `deep` adds the checks that run a command."""
    events = events or EventLog()
    now = now or datetime.now()
    rows = events.history(limit=1)
    last = rows[0] if rows else None
    sig = _signature_age_hours() if signature_age_hours == "probe" else signature_age_hours
    state, reasons = classify(last_scan=last, signature_age_hours=sig)
    if checks is None:
        checks = [firewall_check()]
        from oyst_core.protection import protection_check

        guarded = protection_check()
        if guarded is not None:
            checks.append(guarded)
        if deep:
            checks.append(boot_guard_check())
    for check in checks:
        if check["state"] == "warning":
            reasons.append(str(check["detail"]))
            if state == "ok":
                state = "warning"
    job = events.get_job_progress()
    scanning = bool(job["active"])
    last_at = str(last["finished_at"] or last["started_at"]) if last else None
    return {
        "schema": SUMMARY_SCHEMA,
        "state": state,
        "reasons": reasons,
        "scanning": scanning,
        "scan_progress": scan_progress(job) if scanning else None,
        "last_scan_at": last_at,
        "last_scan_age_hours": _age_hours(last_at, now),
        "last_scan_job_id": last["job_id"] if last else None,
        "last_scan_profile": last["profile"] if last else None,
        "last_scan_state": last["state"] if last else None,
        "open_findings": int(last.get("open_findings_count") or 0) if last else 0,
        "open_threats": int(last.get("open_threats_count") or 0) if last else 0,
        "to_handle": _to_handle(last),
        "signature_age_hours": None if sig is None else round(sig, 1),
        "signatures_stale": sig is None or sig > SIGNATURE_STALE_HOURS,
        "quarantine_count": _count(vault_dir),
        "checks": checks,
        "setup_completed": _setup_completed() if setup_completed is None else setup_completed,
    }
