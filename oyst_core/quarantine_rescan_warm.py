"""One loaded scanner for a batch of restore checks.

Checking one quarantined file starts clamscan, which loads every signature first: about ten
seconds and a gigabyte each time. Giving back 68 files that way takes a quarter of an hour.
For a batch, one clamd is asked instead, and it loads the signatures once.

- As the user: oysterAV's own scan engine (started if it is not running).
- As root: a clamd started for the batch under the scanner's unprivileged account, and
  stopped after it. Root never runs the scanner as root (see quarantine_rescan.py).

The file goes to clamd as a stream (INSTREAM) over its socket, so the scanner needs no way
into the vault at all. Whatever goes wrong here only means "no answer": the caller then
checks that file the slow way.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_CHUNK = 1 << 16
_START_TIMEOUT_S = 180
_ANSWER_TIMEOUT_S = 300
# A limit, not a detection: the slow way (no such alerts) decides about that file.
_LIMIT_PREFIX = "Heuristics.Limits.Exceeded"

_warm: str | None = None  # socket of the scanner to ask first, while a batch runs


def _ping(sock_path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(5)
            sock.connect(sock_path)
            sock.sendall(b"zPING\0")
            return sock.recv(16).startswith(b"PONG")
    except OSError:
        return False


def instream(sock_path: str, target: Path) -> str | None:
    """clamd's answer for the file (``OK``, ``<name> FOUND``, ``... ERROR``); None without one."""
    try:
        with (
            socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock,
            open(target, "rb") as copy,
        ):
            sock.settimeout(_ANSWER_TIMEOUT_S)
            sock.connect(sock_path)
            sock.sendall(b"zINSTREAM\0")
            while chunk := copy.read(_CHUNK):
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            data = b""
            while not data.endswith(b"\0"):
                part = sock.recv(4096)
                if not part:
                    break
                data += part
    except OSError:
        return None
    text = data.rstrip(b"\0").decode(errors="replace")
    return text.split(": ", 1)[1].strip() if ": " in text else None


def ask(target: Path) -> dict[str, Any] | None:
    """{checked, threat, note} from the batch's scanner; None when it gave no verdict."""
    if _warm is None:
        return None
    answer = instream(_warm, target)
    if answer == "OK":
        return {"checked": True, "threat": "", "note": "clean with today's signatures"}
    if answer and answer.endswith(" FOUND"):
        threat = answer.removesuffix(" FOUND").strip()
        if not threat.startswith(_LIMIT_PREFIX):
            return {"checked": True, "threat": threat, "note": "still detected"}
    return None


@contextlib.contextmanager
def _user_engine() -> Iterator[str | None]:
    from oyst_core.packs import clamd_engine

    try:
        with clamd_engine.current_session() as sock:
            yield sock
    finally:
        clamd_engine.after_scan()


def _root_conf(folder: Path) -> str:
    from oyst_core.quarantine_rescan import _as_root_argv, _clamscan_argv

    lines = [
        f"LocalSocket {folder / 'clamd.sock'}",
        "LocalSocketMode 600",
        f"TemporaryDirectory {folder}",
        "Foreground yes",
        "StreamMaxLength 2000M",
        "ConcurrentDatabaseReload no",
        "SelfCheck 0",
    ]
    probe = folder / "probe"
    argv = _clamscan_argv(probe) or []
    kept = _as_root_argv(argv, probe)
    for arg in kept[0] if kept else []:
        if arg.startswith("--database="):  # the same signatures the slow way would load
            lines.append(f"DatabaseDirectory {arg.split('=', 1)[1]}")
    return "\n".join(lines) + "\n"


@contextlib.contextmanager
def _root_daemon() -> Iterator[str | None]:
    from oyst_core.quarantine_rescan import _clamd_argv, _unprivileged
    from oyst_core.runtime.resolver import resolve_tool

    drop = _unprivileged()
    binary = resolve_tool("clamd").path
    # A running system clamd already answers in a moment: no second one beside it.
    if drop is None or not binary or _clamd_argv() is not None:
        yield None
        return
    folder = Path(tempfile.mkdtemp(prefix="oysterav-rescan-", dir="/run"))
    proc: subprocess.Popen[bytes] | None = None
    try:
        os.chown(folder, drop[0], drop[1])
        conf = folder / "clamd.conf"
        conf.write_text(_root_conf(folder))
        proc = subprocess.Popen(  # noqa: S603 - resolved binary, fixed argv, never uid 0
            [binary, f"--config-file={conf}"],
            user=drop[0],
            group=drop[1],
            extra_groups=[],
            cwd="/",
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        sock = str(folder / "clamd.sock")
        deadline = time.monotonic() + _START_TIMEOUT_S
        while proc.poll() is None and time.monotonic() < deadline and not _ping(sock):
            time.sleep(0.25)
        yield sock if proc.poll() is None and _ping(sock) else None
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        shutil.rmtree(folder, ignore_errors=True)


@contextlib.contextmanager
def warm_scanner() -> Iterator[None]:
    """While the block runs, restore checks ask one loaded scanner first."""
    global _warm  # noqa: PLW0603 - one batch at a time per process
    with contextlib.ExitStack() as stack:
        sock: str | None = None
        try:
            source = _root_daemon() if os.geteuid() == 0 else _user_engine()
            sock = stack.enter_context(source)
        except (OSError, RuntimeError, ValueError):
            sock = None
        _warm = sock
        try:
            yield
        finally:
            _warm = None


__all__ = ["ask", "instream", "warm_scanner"]
