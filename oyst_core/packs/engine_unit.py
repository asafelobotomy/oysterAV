"""Start oysterAV's scan engine (private clamd) in a sandbox, at a priority that never gets in
the way.

clamd parses hostile files (archives, PDFs, programs), so a parser bug must not become a
foothold. Where the user's systemd manager is reachable, the engine runs as a transient user
service, ``oysterav-engine.service``, under ``background.slice`` with:

- no network, no new privileges, a read-only view of the system and of home (it only reads
  the files it is asked to scan), write access to its own folder only;
- the ``@system-service`` system-call set, native architecture only, no W+X memory
  (ClamAV's bytecode runs in its interpreter since the LLVM JIT was dropped);
- a soft memory budget (``MemoryHigh``) so a reload or a huge archive is throttled before the
  desktop feels it, and a hard ``MemoryMax`` backstop; first in line for systemd-oomd.

CPU: interactive scans run at a lowered weight; scheduled scans switch the engine to
``CPUWeight=idle`` (the cgroup form of SCHED_IDLE), so it only gets CPU nobody else wants.
Disk priority hints do little on NVMe, so the scan client also caps its own queue.

Without a user manager (Flatpak, containers, other inits) the engine starts as before,
niced, with a lower OOM preference.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

UNIT = "oysterav-engine.service"
SLICE = "background.slice"
# Weights: 100 is every other process's default.
CPU_WEIGHT_INTERACTIVE = "50"
CPU_WEIGHT_BACKGROUND = "idle"
MEMORY_HIGH = "1600M"  # the official signatures need about 1.0-1.4 GB once loaded
MEMORY_MAX = "2600M"


def sandbox_properties(engine_dir: Path) -> list[str]:
    """``-p`` values for systemd-run: sandbox + resource budget for the engine."""
    rw = str(engine_dir)
    return [
        "Type=simple",
        f"Slice={SLICE}",
        f"CPUWeight={CPU_WEIGHT_INTERACTIVE}",
        "Nice=10",
        "IOSchedulingClass=idle",
        f"MemoryHigh={MEMORY_HIGH}",
        f"MemoryMax={MEMORY_MAX}",
        "OOMScoreAdjust=500",
        "NoNewPrivileges=yes",
        "PrivateNetwork=yes",
        "RestrictAddressFamilies=AF_UNIX",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        f"ReadWritePaths={rw}",
        "PrivateDevices=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictNamespaces=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "SystemCallFilter=@system-service",
        "SystemCallFilter=~@privileged",
        "SystemCallErrorNumber=EPERM",
        "CapabilityBoundingSet=",
        "UMask=0077",
    ]


def _systemctl_user() -> str | None:
    if os.environ.get("OYST_ENGINE_NO_SYSTEMD") == "1" or os.path.exists("/.flatpak-info"):
        return None
    if not os.environ.get("XDG_RUNTIME_DIR") and not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        return None
    return shutil.which("systemctl")


def _run(argv: list[str], timeout: float = 15.0) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            argv, check=False, capture_output=True, text=True, timeout=timeout
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def managed() -> bool:
    """True when the user manager is reachable, so the engine runs as a sandboxed unit."""
    ctl = _systemctl_user()
    if ctl is None or shutil.which("systemd-run") is None:
        return False
    res = _run([ctl, "--user", "is-system-running"], timeout=5.0)
    return res is not None and res.stdout.strip() in {"running", "degraded", "starting"}


def unit_active() -> bool:
    ctl = _systemctl_user()
    if ctl is None:
        return False
    res = _run([ctl, "--user", "is-active", "--quiet", UNIT], timeout=5.0)
    return res is not None and res.returncode == 0


def stop_unit() -> None:
    ctl = _systemctl_user()
    if ctl is not None:
        _run([ctl, "--user", "stop", UNIT], timeout=30.0)
        _run([ctl, "--user", "reset-failed", UNIT], timeout=5.0)


def start(binary: str, conf_path: Path, engine_dir: Path) -> bool:
    """Start clamd in the foreground under a sandboxed transient unit. False = not managed
    here (the caller falls back to a plain daemonised start)."""
    if not managed():
        return False
    stop_unit()
    argv = ["systemd-run", "--user", f"--unit={UNIT}", "--collect", "--quiet"]
    for prop in sandbox_properties(engine_dir):
        argv += ["-p", prop]
    argv += [binary, f"--config-file={conf_path}", "--foreground"]
    res = _run(argv, timeout=30.0)
    return res is not None and res.returncode == 0


def set_background(background: bool) -> None:
    """Scheduled scans: CPU only when idle. Interactive: a lowered, still fair share."""
    ctl = _systemctl_user()
    if ctl is None or not unit_active():
        return
    weight = CPU_WEIGHT_BACKGROUND if background else CPU_WEIGHT_INTERACTIVE
    _run([ctl, "--user", "set-property", "--runtime", UNIT, f"CPUWeight={weight}"], timeout=10.0)


def lower_priority(pid_file: Path) -> None:
    """Unmanaged start: nice 10 and the first thing the OOM killer takes."""
    try:
        pid = int(pid_file.read_text(encoding="ascii").strip())
        os.setpriority(os.PRIO_PROCESS, pid, 10)
        Path(f"/proc/{pid}/oom_score_adj").write_text("500", encoding="ascii")
    except (OSError, ValueError):
        pass


def wait_ready(ping: object, timeout_s: float) -> bool:
    """Poll ``ping()`` until the engine answers (loading signatures takes ~5-15 s)."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if callable(ping) and ping():
            return True
        if not unit_active():
            return False
        time.sleep(0.25)
    return False
