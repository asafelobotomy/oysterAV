"""Monthly rootkit check, run as root by ``oysterav-rootkit.timer``.

Runs the cheap, high-value tests only (research: the slow ones find little on a desktop):
rkhunter with oysterAV's disabled-tests overlay, ``chkrootkit -q`` and ``unhide quick``
(``brute`` is left to a manual run). Results go to ``/var/lib/oysterav/rootkit.json`` (0644)
for the user-side check-up to read; no file is changed or removed, and rkhunter's own snapshot is
only brought up to date for files that match their package (rkhunter_settle.py). The unit runs
at idle CPU weight on mains power only, so the machine never pays for it while someone is using it.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core import system_paths
from oyst_core.privileged import root_alerts
from oyst_core.privileged.safe_write import write_text_nofollow

ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C", "HOME": "/root"}
TOOLS: dict[str, list[str]] = {
    "rkhunter": ["--check", "--sk", "--rwo", "--nocolors"],
    "chkrootkit": ["-q"],
    "unhide": ["quick"],
}
TIMEOUT_S = 1800


def result_path() -> Path:
    return system_paths.STATE_DIR / "rootkit.json"


def _binary(name: str) -> str | None:
    names = ("unhide-linux", "unhide") if name == "unhide" else (name,)
    for base in names:
        for folder in ("/usr/bin", "/usr/sbin"):
            path = f"{folder}/{base}"
            try:
                st = os.stat(path)
            except OSError:
                continue
            if st.st_uid == 0 and not st.st_mode & 0o022:
                return path
    return None


def _findings(name: str, output: str) -> list[dict[str, str]]:
    from oyst_core.packs.chkrootkit import ChkrootkitPack
    from oyst_core.packs.rkhunter import RKHunterPack
    from oyst_core.packs.unhide import UnhidePack

    pack: RKHunterPack | ChkrootkitPack | UnhidePack
    if name == "rkhunter":
        pack = RKHunterPack()
    elif name == "chkrootkit":
        pack = ChkrootkitPack()
    else:
        pack = UnhidePack()
    return [
        {"what": f.threat_name, "where": f.path, "line": f.message[:300]}
        for f in pack.parse_findings(output)
    ][:50]


def _settled(output: str) -> list[dict[str, str]]:
    """rkhunter's findings without what installed packages explain, which is settled here."""
    from oyst_core.models import FindingSeverity
    from oyst_core.privileged.rkhunter_settle import settle

    return [
        {"what": f.threat_name, "where": f.path, "line": f.message[:300]}
        for f in settle(output).findings
        if f.severity != FindingSeverity.INFO
    ][:50]


def sweep() -> dict[str, Any]:
    from oyst_core.packs.rkhunter_overlay import prune_overlay

    tools: dict[str, Any] = {}
    with contextlib.suppress(OSError):  # /etc is read-only under an older unit file
        prune_overlay()
    for name, args in TOOLS.items():
        binary = _binary(name)
        if binary is None:
            tools[name] = {"ran": False, "why": "not installed"}
            continue
        try:
            proc = subprocess.run(  # noqa: S603 - root-owned system binary, fixed args
                [binary, *args],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=TIMEOUT_S,
                env=ENV,
                check=False,
            )
            out = (proc.stdout or "") + (proc.stderr or "")
            rows = _settled(out) if name == "rkhunter" else _findings(name, out)
            tools[name] = {"ran": True, "exit": proc.returncode, "findings": rows}
        except subprocess.TimeoutExpired:
            tools[name] = {"ran": False, "why": f"took longer than {TIMEOUT_S // 60} minutes"}
        except OSError as exc:
            tools[name] = {"ran": False, "why": str(exc)[:200]}
    found = sum(len(t.get("findings", [])) for t in tools.values())
    return {"at": datetime.now().isoformat(timespec="seconds"), "found": found, "tools": tools}


def main() -> int:
    if os.geteuid() != 0 or os.environ.get("PKEXEC_UID"):
        print("rootkit-sweep runs from oysterav-rootkit.service", file=sys.stderr)
        return 2
    from oyst_core import quiet_wait

    system_paths.STATE_DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    # Not in the first minutes after start-up, never beside the scan, scrub or the other sweep.
    waited = quiet_wait.wait_for_quiet(quiet_wait.SWEEP_WAITS_FOR, max_wait_s=2700)
    with quiet_wait.turn_lock(system_paths.STATE_DIR / "sweep.lock"):
        doc = sweep()
    doc["waited_for"] = waited
    write_text_nofollow(result_path(), json.dumps(doc, indent=1) + "\n", mode=0o644)
    root_alerts.tell_check(
        "monthly rootkit check",
        [
            f"{f['what']} ({tool})"
            for tool, r in doc["tools"].items()
            for f in r.get("findings", [])
        ],
    )
    print(json.dumps({"found": doc["found"]}))
    return 0


def read_result() -> dict[str, Any] | None:
    """For the user side: the last sweep, or None when none has run."""
    try:
        doc = json.loads(result_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None
