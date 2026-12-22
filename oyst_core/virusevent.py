"""ClamAV VirusEvent → oysterAV quarantine / audit bridge (ADR-008 Phase 3).

Reads CLAM_VIRUSEVENT_FILENAME / CLAM_VIRUSEVENT_VIRUSNAME only (never %f).
Does not rewrite host clamd.conf; operators set VirusEvent to the wrapper CLI.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from oyst_core import alerts
from oyst_core.audit import SecurityAudit
from oyst_core.config import data_dir, load_config
from oyst_core.events import EventLog
from oyst_core.finding_grade import confirmed_name
from oyst_core.mail_sigs import is_mail_only
from oyst_core.packs.clamd_onaccess import discover_clamd_conf_paths
from oyst_core.quarantine import QuarantineVault
from oyst_core.quarantine_allow import is_allowed
from oyst_core.quarantine_meta import found_context
from oyst_core.threat_response import HELD_CONTAINER, HELD_OFF, holds_other_things
from oyst_core.vaults import open_vault

_logger = logging.getLogger(__name__)
SOURCE = "real-time protection"

OYSTERAV_MARK = "oyst-virusevent"
ENV_FILENAME = "CLAM_VIRUSEVENT_FILENAME"
ENV_VIRUSNAME = "CLAM_VIRUSEVENT_VIRUSNAME"
_SYSTEM_WRAPPER = Path("/usr/lib/oysterav") / OYSTERAV_MARK
_SYSTEM_WRAPPER_LOCAL = Path("/usr/local/lib/oysterav") / OYSTERAV_MARK


def _resolve_oyst_cli_for_wrapper() -> str:
    """Prefer root-owned package paths over PATH lookups (F-10)."""
    for path in ("/usr/bin/oyst-cli", "/usr/local/bin/oyst-cli"):
        if Path(path).is_file():
            return path
    found = shutil.which("oyst-cli")
    if found and Path(found).is_absolute():
        return found
    return "/usr/bin/oyst-cli"


def system_wrapper_path() -> Path:
    """Root-owned host VirusEvent wrapper (preferred for clamd conf)."""
    return _SYSTEM_WRAPPER


def wrapper_path() -> Path:
    """XDG user/dev fallback wrapper path."""
    return data_dir() / "bin" / OYSTERAV_MARK


def wrapper_script_body() -> str:
    oyst = _resolve_oyst_cli_for_wrapper()
    return (
        "#!/bin/sh\n"
        f"# {OYSTERAV_MARK} — oysterAV VirusEvent handler (ADR-008)\n"
        f'exec "{oyst}" virusevent handle "$@"\n'
    )


def recommended_virus_event_command(wrapper: Path | None = None) -> str:
    """clamd.conf VirusEvent value (absolute path; no env expansion in conf)."""
    if wrapper is not None:
        return str(wrapper)
    for candidate in (_SYSTEM_WRAPPER, _SYSTEM_WRAPPER_LOCAL):
        if candidate.is_file():
            return str(candidate)
    return str(wrapper_path())


def install_wrapper(*, force: bool = False) -> dict[str, object]:
    """Install XDG wrapper that invokes ``oyst-cli virusevent handle`` (user/dev)."""
    dest = wrapper_path()
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        dest.parent.chmod(0o700)
    except OSError:
        pass
    body = wrapper_script_body()
    if dest.is_file() and not force:
        existing = dest.read_text(encoding="utf-8")
        if OYSTERAV_MARK in existing:
            try:
                dest.chmod(0o755)
            except OSError:
                pass
            return {
                "ok": True,
                "path": str(dest),
                "created": False,
                "virus_event": recommended_virus_event_command(dest),
                "message": "wrapper already present",
            }
    dest.write_text(body, encoding="utf-8")
    dest.chmod(0o755)
    return {
        "ok": True,
        "path": str(dest),
        "created": True,
        "virus_event": recommended_virus_event_command(dest),
        "message": (
            f"Add to host clamd.conf when VirusEvent is unset: "
            f"VirusEvent {recommended_virus_event_command(system_wrapper_path())}"
        ),
    }


def _parse_virus_event(text: str) -> str | None:
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "virusevent":
            return parts[1].strip()
    return None


def virusevent_status(*, conf_paths: list[Path] | None = None) -> dict[str, object]:
    """Probe whether host VirusEvent points at the oysterAV wrapper."""
    paths = conf_paths if conf_paths is not None else discover_clamd_conf_paths()
    system = system_wrapper_path()
    xdg = wrapper_path()
    wrapper = system if system.is_file() else xdg
    recommended = recommended_virus_event_command()
    wrapper_installed = system.is_file() or xdg.is_file()
    if not paths:
        return {
            "ok": True,
            "configured": False,
            "owned_by_oysterav": False,
            "handoff": True,
            "conf_path": None,
            "virus_event": None,
            "wrapper_path": str(wrapper),
            "wrapper_installed": wrapper_installed,
            "recommended": recommended,
            "message": "no readable clamd conf",
        }
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        value = _parse_virus_event(text)
        if value is None:
            continue
        owned = (
            OYSTERAV_MARK in value
            or str(system) in value
            or str(xdg) in value
            or str(_SYSTEM_WRAPPER_LOCAL) in value
        )
        foreign = value and not owned
        return {
            "ok": True,
            "configured": True,
            "owned_by_oysterav": owned,
            "handoff": bool(foreign),
            "conf_path": str(path),
            "virus_event": value,
            "wrapper_path": str(wrapper),
            "wrapper_installed": wrapper_installed,
            "recommended": recommended,
            "message": (
                "oysterAV owns VirusEvent"
                if owned
                else "foreign VirusEvent — hand off (do not overwrite)"
            ),
        }
    return {
        "ok": True,
        "configured": False,
        "owned_by_oysterav": False,
        "handoff": False,
        "conf_path": str(paths[0]),
        "virus_event": None,
        "wrapper_path": str(wrapper),
        "wrapper_installed": wrapper_installed,
        "recommended": recommended,
        "message": "VirusEvent unset — add recommended line when ready",
    }


def _tell(kind: str, path: str, threat: str, **extra: Any) -> None:
    try:
        alerts.add([alerts.make(kind, path=path, threat=threat, source=SOURCE, **extra)])
    except OSError as exc:
        _logger.warning("[OYSTERAV-014] a real-time alert could not be recorded: %s", exc)


def _by_root(path: str, threat: str) -> dict[str, object]:
    """Hand it to root: clamd's account can't read a private home folder, and real-time
    protection stops everyone else from opening the file (privileged/helper_threat.py)."""
    from oyst_core.sysvault import call_helper

    try:
        done = call_helper("vault", ["realtime", "--path", path, "--threat", threat])
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        done = {"ok": False, "error": str(exc)}
    error = str(done.get("error") or done.get("why") or "") or None
    if not done.get("ok") or done.get("kind") == alerts.FAILED:
        _logger.error("[OYSTERAV-013] a real-time threat was not quarantined: %s", error)
    return {
        "ok": bool(done.get("ok")),
        "path": path,
        "threat": threat,
        "quarantined": bool(done.get("quarantined")),
        "quarantine_error": error,
    }


def _in_own_vault(path: str, threat: str, do_quarantine: bool) -> tuple[bool, str | None]:
    """No root helper here (a source checkout): this account's own vault and alerts."""
    if not Path(path).is_file():
        return False, "the file is no longer there"
    if not confirmed_name(threat):  # a rule of thumb: never moved without asking
        _tell(alerts.SUSPICIOUS, path, threat)
        return False, None
    if not do_quarantine or holds_other_things(path):
        _tell(alerts.HELD, path, threat, why=HELD_CONTAINER if do_quarantine else HELD_OFF)
        return False, None
    try:
        context = found_context("clamonacc", "", SOURCE)
        entry = open_vault(QuarantineVault).add(path, threat, context=context)
    except (OSError, RuntimeError, ValueError) as exc:
        _logger.error("[OYSTERAV-013] a real-time threat was not quarantined: %s", exc)
        _tell(alerts.FAILED, path, threat, why=str(exc))
        return False, str(exc)
    _tell(alerts.QUARANTINED, path, threat, entry=entry.id)
    return True, None


def handle_virusevent(
    *,
    env: dict[str, str] | None = None,
    quarantine: bool | None = None,
) -> dict[str, object]:
    """Handle one ClamAV VirusEvent using environment variables only."""
    environ = env if env is not None else dict(os.environ)
    # Exact value: filenames may legitimately start/end with whitespace.
    filename = environ.get(ENV_FILENAME) or ""
    virus = (environ.get(ENV_VIRUSNAME) or "").strip() or "unknown"
    if not filename:
        return {
            "ok": False,
            "error": f"{ENV_FILENAME} missing — refuse to run without env (no %f)",
        }

    if is_allowed(filename):  # restored by the owner with "stop flagging this file"
        SecurityAudit().log(
            "quarantine.allowed.skip", filename, success=True, data={"threat": virus}
        )
        return {"ok": True, "allowed": True, "path": filename, "threat": virus}
    if is_mail_only(virus):  # a mail-filter rule (host DB): not a threat to a file on disk
        SecurityAudit().log(
            "quarantine.mail_rule.skip", filename, success=True, data={"threat": virus}
        )
        return {"ok": True, "mail_rule": True, "path": filename, "threat": virus}
    events = EventLog()
    events.log(
        "virusevent",
        f"threat {virus}",
        {"path": filename, "threat": virus},
    )
    SecurityAudit().log(
        "clamav.virusevent",
        "handled",
        success=True,
        data={"path": filename, "threat": virus},
    )

    from oyst_core.sysvault import system_vault_active

    if quarantine is not False and system_vault_active():
        return _by_root(filename, virus)
    auto = load_config().quarantine.auto if quarantine is None else quarantine
    quarantined, quarantine_error = _in_own_vault(filename, virus, auto)
    return {
        "ok": True,
        "path": filename,
        "threat": virus,
        "quarantined": quarantined,
        "quarantine_error": quarantine_error,
    }


__all__ = [
    "ENV_FILENAME",
    "ENV_VIRUSNAME",
    "OYSTERAV_MARK",
    "handle_virusevent",
    "install_wrapper",
    "recommended_virus_event_command",
    "system_wrapper_path",
    "virusevent_status",
    "wrapper_path",
    "wrapper_script_body",
]
