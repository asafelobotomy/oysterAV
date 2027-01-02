"""File handling shared by the user's vault and the root-owned one.

Taking a file in and putting one back are the two places a swapped symlink
could redirect the work, so both happen relative to directory descriptors
opened without following links.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from oyst_core.audit import SecurityAudit
from oyst_core.quarantine_meta import apply_restored_metadata


@dataclass
class OpenedSource:
    parent_fd: int
    fd: int
    name: str
    st: os.stat_result
    parent: Path

    @property
    def path(self) -> Path:
        """Where the file really is (the directory that was opened, not the one named)."""
        from oyst_core import quarantine as q

        return q._fd_dir_path(self.parent_fd, self.parent) / self.name

    def unlink_if_unchanged(self) -> None:
        """Remove the original, but only if it is still the file that was read."""
        current = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        if (current.st_dev, current.st_ino) != (self.st.st_dev, self.st.st_ino):
            raise ValueError("quarantine source changed during copy; refusing to unlink")
        os.unlink(self.name, dir_fd=self.parent_fd)


@contextlib.contextmanager
def opened_source(source: str, threat_name: str = "") -> Iterator[OpenedSource]:
    """Open a file to quarantine, refusing symlinks, system paths and non-files."""
    from oyst_core import quarantine as q
    from oyst_core.quarantine_guards import quarantine_refuse_reason

    refuse = quarantine_refuse_reason(source)
    if refuse:
        SecurityAudit().log(
            "quarantine.refuse",
            source,
            success=False,
            data={"reason": refuse, "threat": threat_name},
        )
        raise ValueError(refuse)
    src = Path(source).expanduser()
    if src.is_symlink():
        raise ValueError("refuse to quarantine through symlink")
    try:
        resolved = src.resolve(strict=True)
    except FileNotFoundError as exc:
        raise FileNotFoundError(source) from exc
    except OSError as exc:
        raise ValueError(f"cannot resolve quarantine source: {exc}") from exc
    try:
        parent_fd = q._open_dir_nofollow(resolved.parent)
    except PermissionError:
        raise
    except OSError as exc:
        raise ValueError(f"cannot open quarantine source directory: {exc}") from exc
    src_fd = -1
    try:
        try:
            # O_NONBLOCK: a named pipe must be refused below, not waited on for ever.
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
            src_fd = os.open(resolved.name, flags, dir_fd=parent_fd)
        except FileNotFoundError as exc:
            raise FileNotFoundError(source) from exc
        except PermissionError:
            raise
        except OSError as exc:
            raise ValueError(f"cannot open quarantine source: {exc}") from exc
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("quarantine add requires a regular file")
        yield OpenedSource(parent_fd, src_fd, resolved.name, st, resolved.parent)
    finally:
        for fd in (src_fd, parent_fd):
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)


def restore_destination(original_path: str, to_dir: str | None) -> Path:
    original = Path(original_path).expanduser()
    dest = Path(to_dir).expanduser() / original.name if to_dir else original
    if not dest.is_absolute() or dest.name in ("", ".", ".."):
        raise ValueError(f"invalid restore destination: {dest}")
    return dest


def write_restored(
    dest: Path,
    chunks: Iterable[bytes],
    sha256: str,
    meta: dict[str, Any] | None,
    *,
    keep_exec: bool = False,
) -> Path:
    """Write a restored file to ``dest`` as the current user; returns where it landed.

    Never overwrites, never follows a link, never creates directories, and
    removes what it wrote if the bytes do not hash to ``sha256``.
    """
    from oyst_core import quarantine as q

    try:
        parent_fd = q._open_dir_nofollow(dest.parent)
    except FileNotFoundError as exc:
        raise ValueError(f"restore parent directory missing: {dest.parent}") from exc
    except OSError as exc:
        raise ValueError(f"refuse restore through symlink or bad parent: {exc}") from exc
    name = dest.name
    try:
        if os.fstat(parent_fd).st_uid != os.getuid():
            raise ValueError("restore parent directory not owned by current user")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            dest_fd = os.open(name, flags, 0o600, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise ValueError(f"refuse overwrite of existing path: {dest}") from exc
        try:
            hasher = hashlib.sha256()
            for chunk in chunks:
                hasher.update(chunk)
                q._write_all(dest_fd, chunk)
            if hasher.hexdigest() != sha256:
                raise ValueError("vault file changed during restore")
            apply_restored_metadata(dest_fd, meta or {}, keep_exec=keep_exec)
            os.fsync(dest_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(name, dir_fd=parent_fd)
            raise
        finally:
            os.close(dest_fd)
        os.fsync(parent_fd)
        return q._fd_dir_path(parent_fd, dest.parent) / name
    finally:
        os.close(parent_fd)


def check_destination(dest: Path) -> None:
    """Fail early (before asking for a password) when ``dest`` can't be written."""
    if not dest.parent.is_dir():
        raise ValueError(f"restore parent directory missing: {dest.parent}")
    if dest.parent.stat().st_uid != os.getuid():
        raise ValueError(
            f"{dest.parent} is not your folder: restore the file into another folder instead"
        )
    if dest.exists() or dest.is_symlink():
        raise ValueError(f"refuse overwrite of existing path: {dest}")
