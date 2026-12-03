"""Sealed quarantine container: AES-256-GCM in authenticated chunks.

A quarantined file is never kept byte-for-byte. It is stored as a container
that cannot be executed, does not match the signatures that found it, and
fails to open if a single byte was changed or the file was cut short.

Layout: MAGIC (8) | nonce prefix (7) | records. Each record is
``final (1) | length (4, big-endian) | ciphertext+tag``. The nonce is
``prefix | counter (4) | final (1)``, so records cannot be reordered, dropped
or appended, and the last record is the only one marked final.

The key is random per entry and lives in the vault database: the aim is to
make the file inert (as Defender's fixed-key RC4 does), not to keep a secret
from the vault's owner. Deleting the key leaves only ciphertext behind.
"""

from __future__ import annotations

import hashlib
import os
import struct
from collections.abc import Callable, Iterator
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"OYSTQ\x01\n\x00"
SEALED_SUFFIX = ".oyq"
KEY_BYTES = 32
CHUNK = 65536
_PREFIX_BYTES = 7
_TAG_BYTES = 16
_HEAD = struct.Struct(">BI")
_MAX_RECORD = CHUNK + _TAG_BYTES


class SealError(ValueError):
    """The container is damaged, cut short, or was sealed with another key."""


def new_key() -> bytes:
    return os.urandom(KEY_BYTES)


def _nonce(prefix: bytes, counter: int, final: bool) -> bytes:
    return prefix + struct.pack(">IB", counter, 1 if final else 0)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def seal_fd(
    src_fd: int,
    out_fd: int,
    key: bytes,
    *,
    write: Callable[[int, bytes], None] | None = None,
) -> str:
    """Seal everything readable from ``src_fd`` into ``out_fd``.

    Returns the SHA-256 of the plaintext, computed in the same pass.
    """
    put = write or _write_all
    aead = AESGCM(key)
    prefix = os.urandom(_PREFIX_BYTES)
    hasher = hashlib.sha256()
    put(out_fd, MAGIC + prefix)
    counter = 0
    chunk = os.read(src_fd, CHUNK)
    while True:
        following = os.read(src_fd, CHUNK) if chunk else b""
        final = not following
        hasher.update(chunk)
        sealed = aead.encrypt(_nonce(prefix, counter, final), chunk, MAGIC)
        put(out_fd, _HEAD.pack(1 if final else 0, len(sealed)) + sealed)
        if final:
            break
        counter += 1
        if counter >= 2**32:
            raise SealError("file too large to seal")
        chunk = following
    return hasher.hexdigest()


def _read_exact(fd: int, size: int) -> bytes:
    parts: list[bytes] = []
    remaining = size
    while remaining:
        part = os.read(fd, remaining)
        if not part:
            break
        parts.append(part)
        remaining -= len(part)
    return b"".join(parts)


def unseal(path: Path, key: bytes) -> Iterator[bytes]:
    """Yield the plaintext of a sealed container, chunk by chunk.

    Raises SealError before yielding a chunk that fails authentication. A
    caller writing the chunks out must discard its output on SealError.
    """
    if len(key) != KEY_BYTES:
        raise SealError("bad quarantine key")
    aead = AESGCM(key)
    fd = os.open(str(path), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        head = _read_exact(fd, len(MAGIC) + _PREFIX_BYTES)
        if len(head) != len(MAGIC) + _PREFIX_BYTES or not head.startswith(MAGIC):
            raise SealError("not a sealed quarantine file")
        prefix = head[len(MAGIC) :]
        counter = 0
        while True:
            raw = _read_exact(fd, _HEAD.size)
            if len(raw) != _HEAD.size:
                raise SealError("sealed quarantine file is cut short")
            final_flag, length = _HEAD.unpack(raw)
            if final_flag not in (0, 1) or not _TAG_BYTES <= length <= _MAX_RECORD:
                raise SealError("sealed quarantine file is damaged")
            sealed = _read_exact(fd, length)
            if len(sealed) != length:
                raise SealError("sealed quarantine file is cut short")
            try:
                plain = aead.decrypt(_nonce(prefix, counter, bool(final_flag)), sealed, MAGIC)
            except InvalidTag as exc:
                raise SealError("sealed quarantine file was changed") from exc
            if final_flag:
                if os.read(fd, 1):
                    raise SealError("sealed quarantine file has trailing data")
                if plain:
                    yield plain
                return
            yield plain
            counter += 1
    finally:
        os.close(fd)


def is_sealed(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def plain_sha256(path: Path, key: bytes) -> str:
    """SHA-256 of the plaintext; raises SealError if the container is bad."""
    hasher = hashlib.sha256()
    for chunk in unseal(path, key):
        hasher.update(chunk)
    return hasher.hexdigest()
