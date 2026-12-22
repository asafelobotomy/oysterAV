"""2026-12-22 audit, the low items: script detection, the sandbox display, helper time limits."""

from __future__ import annotations

import array
import os
import socket
import struct
import subprocess
import threading
from pathlib import Path

import pytest

from oyst_core import threat_procs
from oyst_core import wayland_context as wl
from oyst_core.privileged import limits, oyst_helper


def _proc(tmp_path: Path, *argv: str) -> Path:
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    for name, target in (("exe", "/usr/bin/python3.13"), ("cwd", "/work")):
        (proc / name).unlink(missing_ok=True)
        (proc / name).symlink_to(target)
    (proc / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    return proc


@pytest.mark.parametrize(
    ("argv", "script"),
    [
        (["python", "bad.py"], "/work/bad.py"),
        (["python", "-W", "ignore", "bad.py"], "/work/bad.py"),
        (["python", "-X", "dev", "-u", "/abs/bad.py", "other.py"], "/abs/bad.py"),
        (["bash", "-o", "pipefail", "+o", "posix", "bad.sh"], "/work/bad.sh"),
        (["node", "--require", "mod", "bad.js"], "/work/bad.js"),
        (["python", "-W", "ignore", "-c", "print(1)", "bad.py"], ""),
        (["python", "-m", "http.server"], ""),
        (["python"], ""),
    ],
)
def test_the_script_an_interpreter_runs(tmp_path: Path, argv: list[str], script: str) -> None:
    assert threat_procs._script_of(_proc(tmp_path, *argv)) == script


def test_a_tool_handed_the_file_is_not_running_it(tmp_path: Path) -> None:
    proc = _proc(tmp_path, "python", "/usr/bin/oyst-cli", "quarantine", "add", "/work/bad.py")
    assert threat_procs._script_of(proc) == "/usr/bin/oyst-cli"


def _read(conn: socket.socket, want: int) -> tuple[bytes, list[int]]:
    data, fds = b"", array.array("i")
    while len(data) < want:
        chunk, ancillary, _flags, _addr = conn.recvmsg(4096, socket.CMSG_LEN(8 * fds.itemsize))
        if not chunk:
            break
        data += chunk
        for _level, kind, raw in ancillary:
            if kind == socket.SCM_RIGHTS:
                fds.frombytes(raw[: len(raw) - len(raw) % fds.itemsize])
    return data, list(fds)


def _compositor(server: socket.socket, *, offers: bool, seen: dict[str, object]) -> None:
    """Just enough of a compositor: one global, two sync answers, and note what was sent."""
    conn, _ = server.accept()
    with conn:
        _read(conn, 24)  # get_registry + sync
        name = wl.MANAGER if offers else "wl_shm"
        body = struct.pack("<I", 7) + wl._string(name) + struct.pack("<I", 1)
        conn.sendall(wl._message(2, 0, body) + wl._message(3, 0, struct.pack("<I", 0)))
        if not offers:
            return
        data, fds = _read(conn, 60)
        seen["fds"] = len(fds)
        seen["engine"] = wl.ENGINE.encode() in data or wl.ENGINE.encode() in _read(conn, 1)[0]
        for fd in fds:
            os.close(fd)
        conn.sendall(wl._message(6, 0, struct.pack("<I", 0)))


def _serve(tmp_path: Path, **kwargs: object) -> tuple[threading.Thread, dict[str, object]]:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(tmp_path / "wayland-9"))
    server.listen(1)
    seen: dict[str, object] = {}
    thread = threading.Thread(
        target=_compositor, args=(server,), kwargs={**kwargs, "seen": seen}, daemon=True
    )
    thread.start()
    return thread, seen


def test_sandbox_display_hands_its_socket_to_the_compositor(tmp_path: Path) -> None:
    thread, seen = _serve(tmp_path, offers=True)
    with wl.restricted_display(str(tmp_path), "wayland-9", "app", tmp_path) as path:
        assert path.is_socket() and path.parent == tmp_path
        thread.join(5)
    assert seen == {"fds": 2, "engine": True}  # the listening socket and the close signal
    assert not path.exists()


def test_no_support_means_unavailable_and_nothing_left_behind(tmp_path: Path) -> None:
    _serve(tmp_path, offers=False)
    with (
        pytest.raises(wl.Unavailable, match="no sandbox display support"),
        wl.restricted_display(str(tmp_path), "wayland-9", "app", tmp_path),
    ):
        pass
    assert [p.name for p in tmp_path.iterdir()] == ["wayland-9"]
    for runtime, display in (("", "wayland-0"), (str(tmp_path), ""), (str(tmp_path), "nope")):
        with (
            pytest.raises(wl.Unavailable),
            wl.restricted_display(runtime, display, "app", tmp_path),
        ):
            pass


def test_a_helper_command_that_hangs_ends_with_a_plain_message(monkeypatch, capsys) -> None:
    def hang(_argv: object) -> int:
        raise subprocess.TimeoutExpired(["/usr/bin/systemctl", "start", "x"], limits.CONTROL_S)

    monkeypatch.setattr(oyst_helper, "run_helper_argv", hang)
    with pytest.raises(SystemExit) as stop:
        oyst_helper.main()
    assert stop.value.code == limits.TIMED_OUT
    assert "systemctl did not finish in 180 s" in capsys.readouterr().err


def test_every_helper_subprocess_has_a_time_limit() -> None:
    import ast

    missing = []
    for path in sorted(Path(oyst_helper.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("run", "check_output", "check_call", "call")
                and getattr(node.func.value, "id", "") == "subprocess"
                and not any(k.arg in ("timeout", None) for k in node.keywords)
            ):
                missing.append(f"{path.name}:{node.lineno}")
    assert missing == []
