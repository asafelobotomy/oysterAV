"""oyst-helper sysctl-harden apply|revert: oysterAV's one sysctl drop-in (runs as root).

The caller passes only the action. The file's keys and values come from this root-owned
install (``oyst_core.hardening_fix``), and only that file is ever written or removed.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from oyst_core import hardening_extra as extra
from oyst_core.hardening_fix import ACTIONS, DROPIN, HEADER, dropin_text
from oyst_core.privileged.helper_clamd_unit import _secure_exec_env
from oyst_core.privileged.helper_validate import resolve_trusted_binary
from oyst_core.privileged.limits import CONTROL_S
from oyst_core.privileged.safe_write import write_text_nofollow


def _sysctl(args: list[str]) -> int:
    proc = subprocess.run(
        [resolve_trusted_binary("sysctl"), *args],
        check=False,
        env=_secure_exec_env(),
        capture_output=True,
        text=True,
        timeout=CONTROL_S,
    )
    if proc.returncode != 0:
        print((proc.stderr or proc.stdout).strip()[:500], file=sys.stderr)
    return proc.returncode


def _remove_ours(path: Path, header: str) -> int:
    """Delete ``path`` only if oysterAV wrote it (its header line); 2 when it's someone else's."""
    if path.is_symlink() or not path.is_file():
        return 0
    if not path.read_text(encoding="utf-8", errors="replace").startswith(header):
        print(f"{path} wasn't written by oysterAV; leaving it", file=sys.stderr)
        return 2
    path.unlink()
    return 0


def run_sysctl_harden(argv: Sequence[str]) -> int:
    if len(argv) != 1 or argv[0] not in ACTIONS:
        print("usage: oyst-helper sysctl-harden apply|revert", file=sys.stderr)
        return 2
    try:
        if argv[0] == "apply":
            # Modules and crash dumps take effect on the next load or crash: no reload needed.
            extra.MODPROBE.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_text_nofollow(extra.MODPROBE, extra.modprobe_text(), mode=0o644)
            extra.COREDUMP.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            write_text_nofollow(extra.COREDUMP, extra.coredump_text(), mode=0o644)
            write_text_nofollow(DROPIN, dropin_text(), mode=0o644)
            return _sysctl(["-p", str(DROPIN)])
        rc = 0
        for path, header in ((extra.MODPROBE, extra.HEADER), (extra.COREDUMP, extra.HEADER)):
            rc = max(rc, _remove_ours(path, header))
        had_sysctl = DROPIN.is_file() and not DROPIN.is_symlink()
        rc = max(rc, _remove_ours(DROPIN, HEADER))
        if had_sysctl and not DROPIN.exists():
            # Re-apply the distro's own files; values only oysterAV set stay until a reboot.
            rc = max(rc, _sysctl(["--system"]))
        return rc
    except (OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
