"""Read OpenSnitch's rules and recent connections by briefly standing in for its window.

OpenSnitch's daemon runs as root, keeps its rules in root-only files, and hands its settings, its
rules and the last few hundred connections only to its window, which listens on a socket the
daemon dials every second (``unix:///tmp/osui.sock`` by default). With no window open (the usual
case on uQ) that socket is free, so for a few seconds oysterAV listens there itself: the daemon
connects, sends its ClientConfig (Subscribe) and its Statistics (Ping), oysterAV answers and closes.
No root, no resident process. It never answers a connection question (AskRule): the daemon then
applies its own default, as it does with no window at all.

If OpenSnitch's own window is open, oysterAV leaves its socket alone and says so.
"""

from __future__ import annotations

import os
import socket
import stat
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from oyst_core import snitch_wire as wire

SERVICE = "protocol.UI"
DEFAULT_SOCKET = "/tmp/osui.sock"  # nosec B108 - OpenSnitch's own default window socket
WAIT_FOR_DAEMON = 4.0  # the daemon dials once a second
WAIT_FOR_PING = 2.0  # after Subscribe; a ping comes only when there are new connections


class PeekError(RuntimeError):
    """Why oysterAV couldn't read OpenSnitch: ``code`` is a short key the page words."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def socket_path(address: str) -> str:
    """``unix:///tmp/osui.sock`` -> ``/tmp/osui.sock``; refuses network addresses."""
    text = (address or "").strip() or f"unix://{DEFAULT_SOCKET}"
    if not text.startswith("unix:"):
        raise PeekError("network-ui", "OpenSnitch is set to talk to a window over the network.")
    path = text[len("unix:") :].lstrip("/")
    return "/" + path


def _someone_listening(path: str) -> bool:
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    probe.settimeout(0.5)
    try:
        probe.connect(path)
    except OSError:
        return False
    finally:
        probe.close()
    return True


def _clear_stale(path: str) -> None:
    """Remove a dead socket left by OpenSnitch's window or by us; never anyone else's file."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(st.st_mode):
        raise PeekError("socket-taken", f"{path} exists and isn't a socket.")
    if _someone_listening(path):
        raise PeekError("ui-open", "OpenSnitch's own window is open, so it shows these.")
    if st.st_uid != os.getuid():
        raise PeekError("socket-taken", f"{path} belongs to another user.")
    os.unlink(path)


class _Catch:
    """What the daemon sent while we listened."""

    def __init__(self) -> None:
        self.config: dict[str, Any] | None = None
        self.stats: dict[str, Any] | None = None
        self.subscribed = threading.Event()
        self.pinged = threading.Event()
        self.done = threading.Event()

    def subscribe(self, request: bytes, _context: Any) -> bytes:
        try:
            self.config = wire.client_config(request)
        except wire.WireError:
            self.config = None
        self.subscribed.set()
        return request  # echo the daemon's own config: nothing changes

    def ping(self, request: bytes, _context: Any) -> bytes:
        try:
            req_id, stats = wire.ping_request(request)
        except wire.WireError:
            req_id, stats = 0, None
        if stats is not None and self.stats is None:
            self.stats = stats
            self.pinged.set()
        return wire.ping_reply(req_id)

    def ask(self, _request: bytes, context: Any) -> bytes:
        import grpc  # type: ignore[import-untyped,import-not-found,unused-ignore]

        context.abort(grpc.StatusCode.UNAVAILABLE, "oysterAV only reads OpenSnitch")
        return b""  # pragma: no cover - abort raises

    def notifications(self, _requests: Iterator[bytes], _context: Any) -> Iterator[bytes]:
        self.done.wait(WAIT_FOR_DAEMON + WAIT_FOR_PING)
        return iter(())

    def alert(self, _request: bytes, _context: Any) -> bytes:
        return b""


def peek(address: str = "", *, wait: float = WAIT_FOR_DAEMON) -> dict[str, Any]:
    """{config, stats} from the running daemon, or PeekError. Takes one to three seconds."""
    try:
        import grpc  # type: ignore[import-untyped,import-not-found,unused-ignore]
    except ImportError as exc:
        raise PeekError("no-grpc", "Install python-grpcio to see OpenSnitch's rules.") from exc
    path = socket_path(address)
    _clear_stale(path)
    catch = _Catch()
    handler = grpc.method_handlers_generic_handler(
        SERVICE,
        {
            "Subscribe": grpc.unary_unary_rpc_method_handler(catch.subscribe),
            "Ping": grpc.unary_unary_rpc_method_handler(catch.ping),
            "AskRule": grpc.unary_unary_rpc_method_handler(catch.ask),
            "PostAlert": grpc.unary_unary_rpc_method_handler(catch.alert),
            "Notifications": grpc.stream_stream_rpc_method_handler(catch.notifications),
        },
    )
    server = grpc.server(ThreadPoolExecutor(max_workers=4), handlers=(handler,))
    old_umask = os.umask(0o077)
    try:
        if not server.add_insecure_port(f"unix:{path}"):
            raise PeekError("socket-taken", f"Couldn't listen on {path}.")
    finally:
        os.umask(old_umask)
    server.start()
    try:
        if catch.subscribed.wait(wait):
            catch.pinged.wait(WAIT_FOR_PING)
    finally:
        catch.done.set()
        server.stop(0).wait(1)
        _remove_own(path)
    if catch.config is None:
        raise PeekError("no-answer", "OpenSnitch didn't connect. Is opensnitchd running?")
    return {"config": catch.config, "stats": catch.stats, "read_at": int(time.time())}


def _remove_own(path: str) -> None:
    p = Path(path)
    try:
        if p.is_socket() and p.lstat().st_uid == os.getuid():
            p.unlink()
    except OSError:
        pass
