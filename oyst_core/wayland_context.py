"""A restricted Wayland display for a sandboxed app (``wp_security_context_v1``).

A program handed the desktop's real Wayland socket is a full client: on wlroots compositors
(Hyprland, sway) it can read the clipboard and capture the screen without asking. The security
context protocol exists for sandboxes: oysterAV makes its own listening socket, hands it to the
compositor and names itself as the sandbox engine. Whatever connects through that socket is
marked as sandboxed, and the compositor keeps screen capture, clipboard managers, virtual
keyboards and the like away from it.

No Wayland library is needed: the handful of messages are written by hand below.
"""

from __future__ import annotations

import array
import contextlib
import os
import socket
import struct
from collections.abc import Iterator
from pathlib import Path

MANAGER = "wp_security_context_manager_v1"
ENGINE = "org.oysterav.sandbox"
_TIMEOUT_S = 3.0
_DISPLAY, _REGISTRY, _SYNC1, _MANAGER_ID, _CONTEXT, _SYNC2 = 1, 2, 3, 4, 5, 6


class Unavailable(RuntimeError):
    """This desktop can't give a restricted display (old compositor, no Wayland)."""


def _string(text: str) -> bytes:
    raw = text.encode() + b"\0"
    return struct.pack("<I", len(raw)) + raw + b"\0" * (-len(raw) % 4)


def _message(obj: int, opcode: int, body: bytes = b"") -> bytes:
    return struct.pack("<II", obj, ((8 + len(body)) << 16) | opcode) + body


def _events(conn: socket.socket, buf: bytearray) -> Iterator[tuple[int, int, bytes]]:
    """(object, opcode, body) for each whole event; reads more when it runs dry."""
    while True:
        while len(buf) >= 8:
            obj, word = struct.unpack_from("<II", buf)
            size = word >> 16
            if size < 8 or len(buf) < size:
                break
            body = bytes(buf[8:size])
            del buf[:size]
            yield obj, word & 0xFFFF, body
        more = conn.recv(65536)
        if not more:
            raise Unavailable("the compositor closed the connection")
        buf += more


def _wait(conn: socket.socket, buf: bytearray, callback: int) -> dict[str, tuple[int, int]]:
    """Read until ``callback`` is done. Returns the globals seen: interface -> (name, version)."""
    seen: dict[str, tuple[int, int]] = {}
    for obj, opcode, body in _events(conn, buf):
        if obj == _DISPLAY and opcode == 0:  # wl_display.error
            raise Unavailable("the compositor refused the sandbox display")
        if obj == _REGISTRY and opcode == 0:  # wl_registry.global
            name, length = struct.unpack_from("<II", body)
            interface = body[8 : 8 + length - 1].decode(errors="replace")
            (version,) = struct.unpack_from("<I", body, 8 + length + (-length % 4))
            seen[interface] = (name, version)
        if obj == callback and opcode == 0:  # wl_callback.done
            return seen
    return seen


def _connect(runtime: str, display: str) -> socket.socket:
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    conn.settimeout(_TIMEOUT_S)
    try:
        conn.connect(display if display.startswith("/") else f"{runtime}/{display}")
    except OSError as exc:
        conn.close()
        raise Unavailable(f"no Wayland display: {exc}") from exc
    return conn


@contextlib.contextmanager
def restricted_display(runtime: str, display: str, app_id: str, folder: Path) -> Iterator[Path]:
    """A socket in ``folder`` whose clients the compositor treats as sandboxed.

    It works for as long as the ``with`` block lasts. Raises Unavailable (before yielding)
    when the compositor has no security context support.
    """
    if not runtime or not display:
        raise Unavailable("no Wayland display")
    path = folder / f"wayland-sandbox-{os.getpid()}"
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM | socket.SOCK_CLOEXEC)
    keep, gone = os.pipe2(os.O_CLOEXEC)  # the compositor stops listening once ``keep`` closes
    try:
        try:
            listener.bind(str(path))
            os.chmod(path, 0o600)
            listener.listen(16)
        except OSError as exc:
            raise Unavailable(f"the sandbox display could not be made: {exc}") from exc
        conn = _connect(runtime, display)
        try:
            buf = bytearray()
            hello = _message(_DISPLAY, 1, struct.pack("<I", _REGISTRY))  # get_registry
            conn.sendall(hello + _message(_DISPLAY, 0, struct.pack("<I", _SYNC1)))
            found = _wait(conn, buf, _SYNC1).get(MANAGER)
            if found is None:
                raise Unavailable("this compositor has no sandbox display support")
            bind = (
                struct.pack("<I", found[0]) + _string(MANAGER) + struct.pack("<II", 1, _MANAGER_ID)
            )
            create = _message(_MANAGER_ID, 1, struct.pack("<I", _CONTEXT))
            rights = array.array("i", [listener.fileno(), gone])
            conn.sendmsg(
                [_message(_REGISTRY, 0, bind) + create],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)],
            )
            rest = _message(_CONTEXT, 1, _string(ENGINE)) + _message(_CONTEXT, 2, _string(app_id))
            rest += _message(_CONTEXT, 3, _string(str(os.getpid()))) + _message(_CONTEXT, 4)
            conn.sendall(rest + _message(_DISPLAY, 0, struct.pack("<I", _SYNC2)))
            _wait(conn, buf, _SYNC2)
        except (OSError, struct.error) as exc:
            raise Unavailable(f"the sandbox display could not be set up: {exc}") from exc
        finally:
            conn.close()
        os.close(gone)
        gone = -1
        yield path
    finally:
        listener.close()
        for fd in (keep, gone):
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
        with contextlib.suppress(OSError):
            path.unlink()


__all__ = ["ENGINE", "MANAGER", "Unavailable", "restricted_display"]
