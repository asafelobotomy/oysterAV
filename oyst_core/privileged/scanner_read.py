"""Read a file that real-time protection is blocking, as root's helper.

clamonacc refuses to let anybody open an infected file, root included; only the scanner's own
account is left out. So a child process becomes that account, keeping just the right to read
past folder permissions (CAP_DAC_READ_SEARCH), opens the file without following links and
streams it back. It never writes anything and ends with the last byte.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import stat
from collections.abc import Iterator
from pathlib import Path

_PR_SET_DUMPABLE, _PR_SET_KEEPCAPS = 4, 8
_CAP_DAC_READ_SEARCH = 1 << 2
_CAP_VERSION_3 = 0x20080522
_CHUNK = 1 << 16


def _become(uid: int, gid: int) -> None:
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(_PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "keeping the read permission failed")
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    header = (ctypes.c_uint32 * 2)(_CAP_VERSION_3, 0)
    # effective, permitted, inheritable for each 32-bit half: read past permissions, no more.
    caps = (ctypes.c_uint32 * 6)(_CAP_DAC_READ_SEARCH, _CAP_DAC_READ_SEARCH, 0, 0, 0, 0)
    if libc.capset(ctypes.byref(header), ctypes.byref(caps)) != 0:
        raise OSError(ctypes.get_errno(), "keeping the read permission failed")
    # clamonacc tells who asks by the owner of /proc/PID, which is root for a process that
    # changed its user, unless it is marked readable again.
    libc.prctl(_PR_SET_DUMPABLE, 1, 0, 0, 0)


def _open(path: str) -> int:
    from oyst_core.quarantine import _open_dir_nofollow

    parent = _open_dir_nofollow(Path(path).parent)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        return os.open(os.path.basename(path), flags, dir_fd=parent)
    finally:
        os.close(parent)


def _child(path: str, out: int, uid: int, gid: int) -> None:
    try:
        if uid:  # no scanner account: nothing blocks root either
            _become(uid, gid)
        fd = _open(path)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        head = [st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size]
        os.write(out, (json.dumps(head) + "\n").encode())
        while chunk := os.read(fd, _CHUNK):
            view = memoryview(chunk)
            while view:
                view = view[os.write(out, view) :]
    except (OSError, ValueError) as exc:
        with contextlib.suppress(OSError):
            os.write(out, (json.dumps({"error": str(exc)}) + "\n").encode())


@contextlib.contextmanager
def scanner_stream(path: str, uid: int, gid: int) -> Iterator[tuple[tuple[int, ...], int]]:
    """((device, inode, mtime_ns, size), pipe to read the file from), read as the scanner."""
    reader, writer = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        try:
            os.close(reader)
            _child(path, writer, uid, gid)
        finally:
            os._exit(0)
    os.close(writer)
    try:
        line = b""
        while not line.endswith(b"\n") and len(line) < 4096:
            byte = os.read(reader, 1)
            if not byte:
                break
            line += byte
        head = json.loads(line or b"{}")
        if not isinstance(head, list):
            raise OSError(str(head.get("error") or "the file could not be read"))
        yield tuple(int(v) for v in head), reader
    finally:
        os.close(reader)  # a child still writing gets SIGPIPE and ends
        os.waitpid(pid, 0)


def chunks(fd: int) -> Iterator[bytes]:
    while chunk := os.read(fd, _CHUNK):
        yield chunk


__all__ = ["chunks", "scanner_stream"]
