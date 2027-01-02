"""A batch of restore checks asks one loaded scanner instead of starting clamscan per file."""

from __future__ import annotations

import contextlib
import socket
import struct
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

from oyst_core import quarantine_rescan
from oyst_core import quarantine_rescan_warm as warm


class FakeClamd:
    """Answers zPING and zINSTREAM the way clamd does; FOUND when the stream holds EVIL."""

    def __init__(self, path: Path, answer: str | None = None) -> None:
        self.path, self.answer, self.streams = path, answer, 0
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(path))
        self._server.listen(8)
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._server.accept()
            except OSError:
                return
            with conn:
                head = b""
                while not head.endswith(b"\0"):
                    head += conn.recv(1)
                if head == b"zPING\0":
                    conn.sendall(b"PONG\0")
                    continue
                body = b""
                while True:
                    (size,) = struct.unpack("!I", self._exactly(conn, 4))
                    if size == 0:
                        break
                    body += self._exactly(conn, size)
                self.streams += 1
                verdict = self.answer or ("Test.Rule FOUND" if b"EVIL" in body else "OK")
                conn.sendall(f"stream: {verdict}\0".encode())

    @staticmethod
    def _exactly(conn: socket.socket, size: int) -> bytes:
        data = b""
        while len(data) < size:
            data += conn.recv(size - len(data))
        return data

    def close(self) -> None:
        self._server.close()


@pytest.fixture
def clamd(tmp_path: Path) -> Iterator[FakeClamd]:
    server = FakeClamd(tmp_path / "c.sock")
    yield server
    server.close()


def _no_clamscan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quarantine_rescan, "_clamscan_argv", lambda target: None)


def test_the_loaded_scanner_answers_for_each_file(
    clamd: FakeClamd, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_clamscan(monkeypatch)
    monkeypatch.setattr(warm, "_warm", str(clamd.path))
    vault = tmp_path / "vault"
    vault.mkdir()
    big = [b"x" * 70000, b"y" * 70000]
    assert quarantine_rescan.rescan_chunks(vault, big)["checked"] is True
    hit = quarantine_rescan.rescan_chunks(vault, [b"some EVIL bytes"])
    assert hit == {"checked": True, "threat": "Test.Rule", "note": "still detected"}
    assert clamd.streams == 2 and not (vault / quarantine_rescan.RESCAN_DIR).exists()


@pytest.mark.parametrize(
    "answer",
    ["Heuristics.Limits.Exceeded.MaxFileSize FOUND", "size limit exceeded. ERROR"],
)
def test_no_verdict_falls_back_to_the_slow_way(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    server = FakeClamd(tmp_path / "c.sock", answer)
    _no_clamscan(monkeypatch)
    monkeypatch.setattr(warm, "_warm", str(server.path))
    try:
        verdict = quarantine_rescan.rescan_chunks(tmp_path, [b"data"])
    finally:
        server.close()
    assert verdict == {"checked": False, "threat": "", "note": "ClamAV is not installed"}


def test_outside_a_batch_nothing_is_asked(tmp_path: Path) -> None:
    assert warm._warm is None and warm.ask(tmp_path / "x") is None
    assert warm.instream(str(tmp_path / "no.sock"), tmp_path / "x") is None


def test_warm_scanner_sets_the_socket_only_inside_the_block(
    clamd: FakeClamd, monkeypatch: pytest.MonkeyPatch
) -> None:
    @contextlib.contextmanager
    def engine() -> Iterator[str | None]:
        yield str(clamd.path)

    monkeypatch.setattr(warm.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(warm, "_user_engine", engine)
    with warm.warm_scanner():
        assert warm._warm == str(clamd.path) and warm._ping(warm._warm)
    assert warm._warm is None

    def broken() -> contextlib.AbstractContextManager[str | None]:
        raise OSError("no engine")

    monkeypatch.setattr(warm, "_user_engine", broken)
    with warm.warm_scanner():
        assert warm._warm is None, "no scanner: each file is checked the slow way"


def test_root_conf_never_opens_a_private_signature_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    public = tmp_path / "public"
    public.mkdir(mode=0o755)
    monkeypatch.setattr(quarantine_rescan, "_unprivileged", lambda: (1234, 1234))
    for folder, shown in ((private, False), (public, True)):
        monkeypatch.setattr(
            quarantine_rescan,
            "_clamscan_argv",
            lambda target, f=folder: ["/usr/bin/clamscan", f"--database={f}", str(target)],
        )
        conf = warm._root_conf(tmp_path)
        assert (f"DatabaseDirectory {folder}" in conf) is shown
        assert f"LocalSocket {tmp_path / 'clamd.sock'}" in conf and "Foreground yes" in conf


def test_root_starts_no_second_clamd_beside_a_running_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quarantine_rescan, "_unprivileged", lambda: (1234, 1234))
    monkeypatch.setattr(quarantine_rescan, "_clamd_argv", lambda: ["/usr/bin/clamdscan", "-"])
    monkeypatch.setattr(
        "oyst_core.runtime.resolver.resolve_tool", lambda tool: type("T", (), {"path": "/x"})()
    )
    started: list[object] = []
    monkeypatch.setattr(warm.subprocess, "Popen", lambda *a, **k: started.append(a))
    with warm._root_daemon() as sock:
        assert sock is None
    assert started == []
