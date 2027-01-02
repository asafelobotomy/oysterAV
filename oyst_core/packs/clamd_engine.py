"""oysterAV's own scan engine: a private, per-user clamd on oysterAV's signatures.

clamscan loads the whole virus database (~110 MB, about 10 s) on every run and
scans on one core. This clamd loads it once, scans with one thread per core, and
stays warm for ``scan.engine_idle_minutes`` so the next scan starts at once.

It never touches the host's clamd: its own conf, socket (mode 0600) and pid file
live under ``~/.local/share/oysterav/engine``. The conf names the same database
folder clamscan would use, so ``oysterav.ign2`` and the scan limits still apply.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

from oyst_core import side_check
from oyst_core.config import load_config
from oyst_core.config_io import data_dir
from oyst_core.packs import engine_unit
from oyst_core.privileged.runner import run_command
from oyst_core.runtime.bundles.clamav import clamav_db_dir
from oyst_core.runtime.manifest import is_full_mode
from oyst_core.runtime.resolver import resolve_tool

HOST_DB_DIR = Path("/var/lib/clamav")
START_TIMEOUT_S = 300
# A main scan that needs other settings waits this long for side checks to finish.
SHARE_WAIT_S = 600
# Unix socket paths are capped at 108 bytes; a deep $HOME falls back to clamscan.
_SUN_PATH_MAX = 107


def engine_dir() -> Path:
    path = data_dir() / "engine"
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def socket_path() -> Path:
    return engine_dir() / "clamd.sock"


def _db_dir() -> Path | None:
    """Folder with signatures the engine can load (full: oysterAV's own; lite: host)."""
    for db in (clamav_db_dir(),) if is_full_mode() else (HOST_DB_DIR, clamav_db_dir()):
        if db.is_dir() and (any(db.glob("*.cvd")) or any(db.glob("*.cld"))):
            return db
    return None


def clamd_binary() -> str | None:
    return resolve_tool("clamd").path


def available() -> bool:
    return (
        clamd_binary() is not None
        and _db_dir() is not None
        and len(str(socket_path())) <= _SUN_PATH_MAX
    )


def build_conf(limits: list[str], exclude_regexes: list[str]) -> str:
    """clamd.conf text; ``limits`` are clamscan-style ``--max-*=V`` flags."""
    db = _db_dir()
    if db is None:
        raise FileNotFoundError("no virus definitions for the scan engine")
    keys = {"--max-filesize": "MaxFileSize", "--max-recursion": "MaxRecursion"}
    keys["--max-files"] = "MaxFiles"
    lines = [
        f"DatabaseDirectory {db}",
        f"LocalSocket {socket_path()}",
        "LocalSocketMode 600",
        f"PidFile {engine_dir() / 'clamd.pid'}",
        f"TemporaryDirectory {engine_dir()}",
        # Under the sandboxed unit clamd runs with --foreground; plain starts daemonise.
        "Foreground no",
        f"MaxThreads {max(2, os.cpu_count() or 2)}",
        "MaxQueue 200",
        "MaxConnectionQueueLength 30",
        "ConcurrentDatabaseReload no",  # a reload must not double the ~1 GB it holds
        "AlertExceedsMax yes",  # name what a limit skipped; never count it clean
        "SelfCheck 0",  # oysterAV restarts it when signatures change (fingerprint)
    ]
    for flag in limits:
        name, _, value = flag.partition("=")
        if name in keys:
            lines.append(f"{keys[name]} {value}")
    if load_config().scan.clamav_profile == "linux-only":
        lines.append("ScanPE no")
    lines.extend(f"ExcludePath {r}" for r in exclude_regexes if "\n" not in r)
    return "\n".join(lines) + "\n"


def fingerprint(conf: str) -> str:
    """Changes when the conf or any signature file (incl. oysterav.ign2) changes."""
    digest = hashlib.sha256(conf.encode())
    db = _db_dir()
    if db is not None:
        for entry in sorted(db.iterdir()):
            with contextlib.suppress(OSError):
                st = entry.stat()
                digest.update(f"{entry.name}:{st.st_size}:{st.st_mtime_ns}".encode())
    return digest.hexdigest()


def command(cmd: str, timeout: float = 5.0) -> str | None:
    """One clamd command (``PING``, ``SHUTDOWN``...) over the private socket."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect(str(socket_path()))
            sock.sendall(f"z{cmd}\0".encode())
            data = b""
            while not data.endswith(b"\0"):
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            return data.rstrip(b"\0").decode(errors="replace")
    except OSError:
        return None


def running() -> bool:
    return command("PING") == "PONG"


@contextlib.contextmanager
def _flock(name: str, *, shared: bool = False, wait: bool = True) -> Iterator[bool]:
    fd = os.open(engine_dir() / name, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        mode = (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | (0 if wait else fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, mode)
        except BlockingIOError:
            yield False
            return
        yield True
    finally:
        os.close(fd)


def _start_plain(binary: str, conf_path: Path) -> bool:
    """No user manager: clamd forks into the background once the database is loaded."""
    try:
        res = run_command([binary, f"--config-file={conf_path}"], timeout=START_TIMEOUT_S)
    except (ValueError, OSError):
        return False
    if res.returncode != 0 or not running():
        return False
    engine_unit.lower_priority(engine_dir() / "clamd.pid")
    return True


def stop() -> bool:
    """Ask our clamd to exit (never signals a process we didn't start)."""
    if command("SHUTDOWN") is None:
        if engine_unit.unit_active():
            engine_unit.stop_unit()
            return True
        return False
    for _ in range(50):
        if not socket_path().exists() or not running():
            break
        time.sleep(0.1)
    with contextlib.suppress(OSError):
        (engine_dir() / "fingerprint").unlink()
    return True


def _restart(conf: str, want: str) -> bool:
    """Stop whatever runs and start an engine on ``conf`` (caller holds start + busy locks)."""
    stop()
    conf_path = engine_dir() / "clamd.conf"
    conf_path.write_text(conf, encoding="utf-8")
    conf_path.chmod(0o600)
    binary = clamd_binary()
    if binary is None:
        return False
    if engine_unit.start(binary, conf_path, engine_dir()):
        if not engine_unit.wait_ready(running, START_TIMEOUT_S):
            engine_unit.stop_unit()
            return False
    elif not _start_plain(binary, conf_path):
        return False
    (engine_dir() / "fingerprint").write_text(want + "\n", encoding="utf-8")
    return True


def _try_exclusive(fd: int) -> bool:
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _running_conf() -> str:
    try:
        return (engine_dir() / "clamd.conf").read_text(encoding="utf-8")
    except OSError:
        return ""


def _ready_for(conf: str, want: str, busy_fd: int) -> bool:
    """Make the engine fit ``conf`` without ever restarting it under another scan."""
    stamp = engine_dir() / "fingerprint"
    have = stamp.read_text(encoding="utf-8").strip() if stamp.is_file() else ""
    if have == want and running():
        return True
    if _try_exclusive(busy_fd):  # nobody is scanning: restart on exactly these settings
        return _restart(conf, want)
    # Another scan is using the engine. Newer signatures or a deeper look than asked are fine.
    if running() and side_check.covers(_running_conf(), conf):
        return True
    if side_check.active():
        return False  # this one check goes the slow way (clamscan); the long scan runs on
    # A main scan: whatever holds the engine now is a short side check. Wait, then restart.
    deadline = time.monotonic() + SHARE_WAIT_S
    while time.monotonic() < deadline:
        time.sleep(0.5)
        if _try_exclusive(busy_fd):
            return _restart(conf, want)
    return False


@contextlib.contextmanager
def session(
    limits: list[str], exclude_regexes: list[str], *, background: bool = False
) -> Iterator[str | None]:
    """Socket of a warm engine for one scan (None when it can't start), kept busy until the
    block ends so no other scan restarts it and the idle reaper leaves it alone.
    ``background`` (scheduled scans): the engine only gets CPU nobody else wants."""
    if not available():
        yield None
        return
    conf = build_conf(limits, exclude_regexes)
    want = fingerprint(conf)
    busy_fd = os.open(engine_dir() / "busy.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        with _flock("start.lock"):
            ready = _ready_for(conf, want, busy_fd)
            if ready:
                fcntl.flock(busy_fd, fcntl.LOCK_SH)  # also turns our exclusive hold into shared
        if not ready:
            yield None
            return
        touch()
        # A side check never changes the weight: the scan it runs beside owns it.
        toggle = background and not side_check.active()
        if toggle:
            engine_unit.set_background(True)
        try:
            yield str(socket_path())
        finally:
            if toggle:
                engine_unit.set_background(False)
            touch()
    finally:
        os.close(busy_fd)


@contextlib.contextmanager
def current_session() -> Iterator[str | None]:
    """Socket of an engine holding today's signatures, on the settings it last ran with.

    For checks outside a scan (a restore): an engine left warm by yesterday's scan still
    has yesterday's rules loaded, so it is restarted first unless a scan is using it.
    """
    if not available():
        yield None
        return
    conf = _running_conf() or build_conf([], [])
    want = fingerprint(conf)
    stamp = engine_dir() / "fingerprint"
    busy_fd = os.open(engine_dir() / "busy.lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        with _flock("start.lock"):
            have = stamp.read_text(encoding="utf-8").strip() if stamp.is_file() else ""
            ready = (have == want and running()) or (
                _try_exclusive(busy_fd) and _restart(conf, want)
            )
            if ready:
                fcntl.flock(busy_fd, fcntl.LOCK_SH)
        if ready:
            touch()
        try:
            yield str(socket_path()) if ready else None
        finally:
            touch()
    finally:
        os.close(busy_fd)


def ensure(limits: list[str], exclude_regexes: list[str]) -> str | None:
    """Socket path of a warm engine matching these settings, else None (not held busy)."""
    with session(limits, exclude_regexes) as sock:
        return sock


@contextlib.contextmanager
def in_use(*, background: bool = False) -> Iterator[None]:
    """Hold while scanning: the idle reaper never stops an engine that is busy.
    ``background`` (scheduled scans): the engine only gets CPU nobody else wants."""
    with _flock("busy.lock", shared=True):
        touch()
        if background:
            engine_unit.set_background(True)
        try:
            yield
        finally:
            if background:
                engine_unit.set_background(False)
            touch()


def touch() -> None:
    (engine_dir() / "last-used").touch()


def idle_seconds() -> float:
    try:
        return time.time() - (engine_dir() / "last-used").stat().st_mtime
    except OSError:
        return float("inf")


def after_scan() -> None:
    """Stop now (idle 0) or leave a detached reaper to stop it once idle."""
    if load_config().scan.engine_idle_minutes <= 0:
        with _flock("busy.lock", wait=False) as free:
            if free:
                stop()
        return
    with contextlib.suppress(OSError):
        subprocess.Popen(  # noqa: S603 — our own module, fixed argv
            [sys.executable, "-m", "oyst_core.packs.clamd_reaper"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )


def reap() -> None:
    """Sleep until the engine has been idle long enough, then stop it (one reaper)."""
    with _flock("reaper.lock", wait=False) as only:
        if not only:
            return
        while running():
            idle_for = load_config().scan.engine_idle_minutes * 60
            left = idle_for - idle_seconds()
            if left <= 0:
                with _flock("busy.lock", wait=False) as free:
                    if free:
                        stop()
                        return
                left = 30
            time.sleep(min(max(left, 1), 60))


def status() -> dict[str, object]:
    up = running()
    return {
        "available": available(),
        "running": up,
        "socket": str(socket_path()) if up else None,
        "idle_minutes": load_config().scan.engine_idle_minutes,
        "idle_for_s": round(idle_seconds()) if up else None,
    }
