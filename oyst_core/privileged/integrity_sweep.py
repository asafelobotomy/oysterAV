"""Weekly system integrity sweep, run as root by ``oysterav-integrity.timer``.

What it looks for, cheapest first:

* ``/sys/fs/bpf/hidden_*`` maps: the eBPF rootkit from the June 2026 AUR wave.
* Every package file against pacman's own records (``pacman -Qkk``: owner, mode, size and
  SHA-256 from each package's mtree). A changed program in ``/usr`` is a warning; changed
  config in ``/etc`` and permission-only differences are notes.
* Programs in ``/usr/bin`` and ``/usr/sbin`` that no package owns.
* SUID/SGID files that no package owns, anywhere a program could hide (home folders,
  ``/tmp``, ``/dev/shm``, ``/var``, ``/opt``, ``/srv``, ``/usr``, ``/etc``).

The unit runs at idle CPU and IO weight on mains power only. Nothing is changed. Results go to
``/var/lib/oysterav/integrity.json`` (0644) for the user-side check-up. A walk that runs out of
time says so ("not fully checked") instead of looking clean.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from oyst_core import system_paths
from oyst_core.privileged import root_alerts
from oyst_core.privileged.safe_write import write_text_nofollow

ENV = {"PATH": "/usr/bin:/usr/sbin:/bin:/sbin", "LC_ALL": "C", "HOME": "/root"}
PACMAN = "/usr/bin/pacman"
BPF_DIR = Path("/sys/fs/bpf")
BPF_MARKS = ("hidden_pids", "hidden_names", "hidden_inodes")
SUID_ROOTS = (
    "/home",
    "/root",
    "/tmp",  # nosec B108 - walked read-only for stray SUID programs
    "/var/tmp",  # nosec B108
    "/dev/shm",  # nosec B108
    "/var",
    "/opt",
    "/srv",
    "/usr",
    "/etc",
)
SKIP = ("/var/lib/docker", "/var/lib/containers", "/var/cache/pacman/pkg", "/var/lib/flatpak/repo")
WALK_BUDGET_S = 900
MAX_ROWS = 60
_QKK = re.compile(r"^warning: (?P<pkg>[^:]+): (?P<path>/.*) \((?P<why>[^)]+)\)$")
_CONTENT = ("SHA256 checksum mismatch", "Size mismatch", "MD5 checksum mismatch")


def result_path() -> Path:
    return system_paths.STATE_DIR / "integrity.json"


def _run(argv: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv, root-owned binary
            argv, capture_output=True, text=True, timeout=timeout, env=ENV, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, "", str(exc)
    return res.returncode, res.stdout, res.stderr


def bpf_rootkit(bpf_dir: Path = BPF_DIR) -> list[str]:
    try:
        names = [p.name for p in bpf_dir.iterdir()]
    except OSError:
        return []
    return sorted(n for n in names if n.startswith(BPF_MARKS))


def parse_qkk(text: str) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """(changed program files, notes): one entry per file, reasons joined."""
    files: dict[str, dict[str, Any]] = {}
    for line in text.splitlines():
        m = _QKK.match(line.strip())
        if not m:
            continue
        entry = files.setdefault(m["path"], {"package": m["pkg"], "path": m["path"], "why": []})
        entry["why"].append(m["why"])
    changed, notes = [], []
    for entry in files.values():
        row = {**entry, "why": ", ".join(entry["why"])}
        content = any(w in _CONTENT for w in entry["why"])
        if content and not entry["path"].startswith("/etc/") and "No such file" not in row["why"]:
            changed.append(row)
        else:
            notes.append(row)
    return changed, notes


def suid_gained(notes: list[dict[str, str]]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    """Packaged files whose only difference is the mode, but that now run as their owner."""
    gained, rest = [], []
    for row in notes:
        try:
            mode = os.lstat(row["path"]).st_mode
        except OSError:
            mode = 0
        if "Permissions mismatch" in row["why"] and mode & (stat.S_ISUID | stat.S_ISGID):
            gained.append({**row, "why": row["why"] + ", now runs with its owner's rights (SUID)"})
        else:
            rest.append(row)
    return gained, rest


def owned_files() -> set[str] | None:
    rc, out, _ = _run([PACMAN, "-Qlq"], timeout=300)
    if rc != 0:
        return None
    return {line.rstrip("/") for line in out.splitlines() if line.startswith("/")}


def unowned_programs(owned: set[str], folders: tuple[str, ...] = ("/usr/bin",)) -> list[str]:
    out = []
    # On Arch /usr/sbin is a link to /usr/bin, and pacman lists files under /usr/bin only.
    for folder in dict.fromkeys(os.path.realpath(f) for f in folders):
        try:
            entries = list(os.scandir(folder))
        except OSError:
            continue
        for entry in entries:
            if entry.path not in owned and entry.is_file(follow_symlinks=False):
                out.append(entry.path)
    return sorted(out)


def _skip(path: str) -> bool:
    return path.startswith(SKIP) or path in ("/proc", "/sys", "/run")


def _other_system(folder: str) -> bool:
    """A whole other system tree (chroot, container, VM image root): its programs belong to
    that system's own packages, so listing them here would bury real finds."""
    if folder.startswith(("/usr/", "/etc/")) or folder in SUID_ROOTS:
        return False
    return os.path.isfile(folder + "/etc/os-release") and os.path.isdir(folder + "/usr/bin")


def stray_suid(
    owned: set[str], roots: tuple[str, ...] = SUID_ROOTS, others: list[str] | None = None
) -> tuple[list[str], bool]:
    """(SUID/SGID files no package owns, finished in time). One lstat per file, no reads.
    Other system trees found on the way go to ``others`` (reported, not walked)."""
    found: list[str] = []
    deadline = time.monotonic() + WALK_BUDGET_S
    seen: set[str] = set()
    for root in roots:
        stack = [root]
        while stack:
            if time.monotonic() > deadline:
                return sorted(found), False
            folder = stack.pop()
            if folder in seen or _skip(folder):
                continue
            seen.add(folder)
            if others is not None and _other_system(folder):
                others.append(folder)
                continue
            try:
                entries = list(os.scandir(folder))
            except OSError:
                continue
            for entry in entries:
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                elif stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                    if entry.path not in owned:
                        found.append(entry.path)
    return sorted(found), True


def sweep() -> dict[str, Any]:
    doc: dict[str, Any] = {"at": datetime.now().isoformat(timespec="seconds"), "complete": True}
    doc["bpf_rootkit"] = bpf_rootkit()
    from oyst_core.privileged import account_sweep

    doc["accounts"] = account_sweep.sweep()
    if not os.path.exists(PACMAN):
        doc.update(supported=False, changed=[], notes=[], unowned=[], suid=[])
        return doc
    _, out, err = _run([PACMAN, "-Qkk"], timeout=3600)
    changed, notes = parse_qkk(out + "\n" + err)
    gained, notes = suid_gained(notes)
    changed += gained
    doc.update(supported=True, changed=changed[:MAX_ROWS], notes=notes[:MAX_ROWS])
    doc["changed_total"], doc["notes_total"] = len(changed), len(notes)
    owned = owned_files()
    if owned is None:
        doc.update(unowned=[], suid=[], complete=False)
        return doc
    doc["unowned"] = unowned_programs(owned, ("/usr/bin", "/usr/sbin"))[:MAX_ROWS]
    others: list[str] = []
    suid, finished = stray_suid(owned, others=others)
    doc["suid"] = suid[:MAX_ROWS]
    doc["other_systems"] = sorted(others)[:MAX_ROWS]
    doc["complete"] = finished
    return doc


def main() -> int:
    if os.geteuid() != 0 or os.environ.get("PKEXEC_UID"):
        print("integrity-sweep runs from oysterav-integrity.service", file=sys.stderr)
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
        "weekly integrity check",
        [f"hidden eBPF map {name}" for name in doc.get("bpf_rootkit") or []]
        + [f"{f.get('path')} was changed" for f in doc.get("changed") or []]
        + [f"{path} runs as its owner and no package installed it" for path in doc["suid"]],
    )
    print(json.dumps({"changed": len(doc["changed"]), "suid": len(doc.get("suid", []))}))
    return 0


def read_result() -> dict[str, Any] | None:
    """For the user side: the last sweep, or None when none has run."""
    try:
        doc = json.loads(result_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


__all__ = ["bpf_rootkit", "main", "parse_qkk", "read_result", "stray_suid", "suid_gained", "sweep"]
