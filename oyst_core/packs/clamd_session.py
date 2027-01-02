"""Scan many files through oysterAV's engine in one clamd IDSESSION.

clamd's MULTISCAN reports one line per folder, so it can't show progress. Here
the files are walked like ``clamscan -r`` does (no symlinks, no special files,
excluded folders pruned) and each one is sent as ``SCAN <path>``; clamd works
through them on all its threads and answers ``<id>: <path>: <result>``.
"""

from __future__ import annotations

import os
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

# In flight at once: enough to keep every clamd thread busy, well under MaxQueue.
WINDOW = 96


@dataclass
class SessionResult:
    found: list[tuple[str, str]] = field(default_factory=list)  # (path, threat)
    errors: list[str] = field(default_factory=list)  # "<path>: <reason>"
    files: int = 0
    stopped: str | None = None  # "cancel" | "timeout" | "lost"
    same_file: int = 0  # paths not sent: another name of a file already sent (hard link)


class _HardLinks:
    """Send a file with several names once.

    Flatpak keeps every installed file twice, as a hard link between its store and the app
    folder, so a home folder scan used to check those files twice. Names of one file share
    its content, so one check answers for all of them: a hit is reported under every name.
    """

    def __init__(self) -> None:
        self._first: dict[tuple[int, int], str] = {}
        self._others: dict[str, list[str]] = {}

    def seen(self, path: str) -> bool:
        """True when ``path`` is another name of a file already sent."""
        try:
            st = os.lstat(path)
        except OSError:
            return False  # let clamd say what is wrong with it
        if st.st_nlink < 2:
            return False
        first = self._first.setdefault((st.st_dev, st.st_ino), path)
        if first == path:
            return False
        self._others.setdefault(first, []).append(path)
        return True

    def spread(self, found: list[tuple[str, str]]) -> None:
        """Add every other name of a file that was found."""
        for path, threat in list(found):
            found.extend((other, threat) for other in self._others.get(path, []))


def walk_files(paths: list[str], exclude_regexes: list[str], errors: list[str]) -> Iterator[str]:
    skip = [re.compile(r) for r in exclude_regexes]
    for raw in paths:
        root = Path(raw).expanduser()
        if root.is_file():
            yield str(root)
            continue
        if not root.is_dir():
            errors.append(f"{root}: No such file or directory")
            continue
        stack = [str(root)]
        while stack:
            folder = stack.pop()
            try:
                entries = list(os.scandir(folder))
            except OSError as exc:
                errors.append(f"{folder}: {exc.strerror or 'cannot open folder'}")
                continue
            for entry in sorted(entries, key=lambda e: e.name, reverse=True):
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if not any(r.search(entry.path) for r in skip):
                            stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        yield entry.path
                except OSError:
                    continue


def count_walk(paths: list[str], exclude_regexes: list[str], budget_s: float = 20.0) -> int | None:
    """Files ``walk_files`` will send, or None when counting takes over ``budget_s``."""
    stop = time.monotonic() + budget_s
    total = 0
    for total, _path in enumerate(walk_files(paths, exclude_regexes, []), start=1):
        if total % 1000 == 0 and time.monotonic() > stop:
            return None
    return total


def _split_reply(text: str) -> tuple[int, str]:
    head, _, rest = text.partition(": ")
    _, _, status = rest.rpartition(": ")
    return (int(head) if head.isdigit() else -1), (status or rest)


def scan_session(
    sock_path: str,
    paths: list[str],
    exclude_regexes: list[str],
    *,
    timeout: float,
    should_cancel: Callable[[], bool] | None = None,
    on_file: Callable[[], None] | None = None,
) -> SessionResult:
    result = SessionResult()
    sent: dict[int, str] = {}
    window = threading.BoundedSemaphore(WINDOW)
    lock = threading.Lock()
    done = threading.Event()
    links = _HardLinks()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(sock_path)

    def reader() -> None:
        buf = b""
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf += chunk
                *lines, buf = buf.split(b"\0")
                for raw in lines:
                    rid, status = _split_reply(raw.decode(errors="backslashreplace"))
                    with lock:
                        path = sent.pop(rid, None)
                    if path is None:
                        continue
                    window.release()
                    result.files += 1
                    if status.endswith(" FOUND"):
                        result.found.append((path, status[: -len(" FOUND")].strip()))
                    elif status.endswith(" ERROR"):
                        result.errors.append(f"{path}: {status[: -len(' ERROR')].strip()}")
                    if on_file is not None:
                        on_file()
        except OSError:
            pass
        finally:
            done.set()

    thread = threading.Thread(target=reader, daemon=True)
    deadline = time.monotonic() + timeout
    try:
        sock.sendall(b"zIDSESSION\0")
        thread.start()
        next_id = 1
        for path in walk_files(paths, exclude_regexes, result.errors):
            if links.seen(path):
                result.same_file += 1
                if on_file is not None:
                    on_file()
                continue
            while not window.acquire(timeout=1.0):
                if result.stopped or done.is_set():
                    break
                result.stopped = _stop_reason(should_cancel, deadline)
            if result.stopped or done.is_set():
                break
            result.stopped = _stop_reason(should_cancel, deadline)
            if result.stopped or "\0" in path:
                window.release()
                if result.stopped:
                    break
                continue
            with lock:
                sent[next_id] = path
            sock.sendall(b"zSCAN " + os.fsencode(path) + b"\0")
            next_id += 1
        while not result.stopped and sent and not done.wait(0.5):
            result.stopped = _stop_reason(should_cancel, deadline)
        if not result.stopped and sent:
            result.stopped = "lost"  # clamd went away mid-scan
        if not result.stopped:
            sock.sendall(b"zEND\0")
    finally:
        sock.close()
        thread.join(timeout=5)
    links.spread(result.found)
    return result


def _stop_reason(should_cancel: Callable[[], bool] | None, deadline: float) -> str | None:
    if should_cancel is not None and should_cancel():
        return "cancel"
    if time.monotonic() > deadline:
        return "timeout"
    return None
