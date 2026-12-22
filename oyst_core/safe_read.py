"""Read a small file that someone else may own, without trusting what it is.

A config or alert file in a person's own folder can be swapped for a named pipe (a plain
read then waits for ever), for a link to ``/dev/zero`` (the read never ends) or for something
huge. A program that runs as root, or on a timer, must not hang or balloon over that.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

SMALL = 256 * 1024


def read_small(path: Path | str, limit: int = SMALL, *, owner: int | None = None) -> str:
    """The text of a regular file of at most ``limit`` bytes.

    Never follows a link at ``path``, never waits on a pipe or device. ``owner`` also demands
    that the file belongs to that user id (or to root). Raises OSError or ValueError.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if st.st_size > limit:
            raise ValueError(f"too large to read: {path}")
        if owner is not None and st.st_uid not in (owner, 0):
            raise ValueError(f"not owned by its user: {path}")
        chunks: list[bytes] = []
        left = limit + 1
        while left > 0 and (chunk := os.read(fd, min(left, 65536))):
            chunks.append(chunk)
            left -= len(chunk)
        data = b"".join(chunks)
        if len(data) > limit:
            raise ValueError(f"too large to read: {path}")
        return data.decode("utf-8")
    finally:
        os.close(fd)


__all__ = ["SMALL", "read_small"]
