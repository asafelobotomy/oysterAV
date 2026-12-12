"""oyst-helper net-fix fw-defaults|ssh-limit: the Firewall check-up's fixes (runs as root).

The caller passes only the fix's name. What to change is read here, as root, from the firewall
itself (``oyst_core.net_fix_steps``), so the caller can't choose a rule, a port or a file.
"""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from oyst_core.net_fix_steps import (
    FIXES,
    Step,
    firewalld_default_steps,
    readd_argvs,
    set_ipv6_yes,
    ufw_default_steps,
    ufw_ssh_steps,
)
from oyst_core.privileged.helper_clamd_unit import _secure_exec_env
from oyst_core.privileged.helper_validate import resolve_trusted_binary
from oyst_core.privileged.safe_write import write_text_nofollow

UFW_DEFAULTS = Path("/etc/default/ufw")
UFW_CONF = Path("/etc/ufw/ufw.conf")


def _run(argv: list[str]) -> tuple[int, str]:
    try:
        cmd = [resolve_trusted_binary(argv[0]), *argv[1:]]
    except ValueError as exc:
        return 127, str(exc)
    proc = subprocess.run(
        cmd, check=False, env=_secure_exec_env(), capture_output=True, text=True, timeout=120
    )
    return proc.returncode, (proc.stdout or proc.stderr or "").strip()


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _backend() -> str:
    rc, out = _run(["systemctl", "is-active", "firewalld"])
    if rc == 0 and out == "active":
        return "firewalld"
    return "ufw" if "ENABLED=yes" in _read(UFW_CONF) else ""


def steps_for(fix: str) -> list[Step]:
    backend = _backend()
    if backend == "ufw":
        if fix == "fw-defaults":
            return ufw_default_steps(_read(UFW_DEFAULTS), _read(UFW_CONF), active=True)
        return ufw_ssh_steps(_run(["ufw", "show", "added"])[1])
    if backend == "firewalld" and fix == "fw-defaults":
        zone = _run(["firewall-cmd", "--get-default-zone"])[1]
        target = _run(["firewall-cmd", "--permanent", f"--zone={zone}", "--get-target"])[1]
        ports = _run(["firewall-cmd", "--permanent", f"--zone={zone}", "--list-ports"])[1]
        log = _run(["firewall-cmd", "--get-log-denied"])[1]
        return firewalld_default_steps(zone, target, ports.split(), log)
    return []


def _report(fix: str, runner: Callable[..., list[tuple[str, int, str]]], note: int = -1) -> int:
    """Run one privacy or OpenSnitch fix and print one ok/FAILED line per step."""
    try:
        results = runner(fix, _run)
    except (OSError, ValueError) as exc:
        results = [(fix, 2, str(exc))]
    failed = 0
    for label, rc, out in results:
        if rc == note:
            print(f"note: {label}")
            continue
        print(f"{'ok' if rc == 0 else 'FAILED'}: {label}" + (f" ({out[:200]})" if rc else ""))
        failed += rc != 0
    return 2 if failed else 0


def run_net_fix(argv: Sequence[str]) -> int:
    from oyst_core.privileged.helper_privacy import FIXES as PRIVACY_FIXES
    from oyst_core.privileged.helper_privacy import NOTE, run_privacy_fix
    from oyst_core.privileged.helper_snitch import is_snitch, run_snitch

    if len(argv) == 1 and is_snitch(argv[0]):
        return _report(argv[0], run_snitch)
    if len(argv) != 1 or argv[0] not in (*FIXES, *PRIVACY_FIXES):
        print(
            "usage: oyst-helper net-fix " + "|".join((*FIXES, *PRIVACY_FIXES, "snitch-...")),
            file=sys.stderr,
        )
        return 2
    if argv[0] in PRIVACY_FIXES:
        return _report(argv[0], run_privacy_fix, note=NOTE)
    failed = 0
    for label, step in steps_for(argv[0]):
        if step == ["edit-ipv6"]:
            try:
                text = set_ipv6_yes(_read(UFW_DEFAULTS))
                write_text_nofollow(UFW_DEFAULTS, text, preserve_mode=True)
                rc, out = 0, ""
            except (OSError, ValueError) as exc:
                rc, out = 2, str(exc)
        elif step == ["readd-rules"]:
            results = [_run(argv) for argv in readd_argvs(_run(["ufw", "show", "added"])[1])]
            rc = max((r for r, _ in results), default=0)
            out = "; ".join(o for r, o in results if r)
        else:
            rc, out = _run(step)
        print(f"{'ok' if rc == 0 else 'FAILED'}: {label}" + (f" ({out[:200]})" if rc else ""))
        failed += rc != 0
    return 2 if failed else 0
