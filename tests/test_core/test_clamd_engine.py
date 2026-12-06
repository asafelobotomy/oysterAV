"""oysterAV's scan engine: private clamd conf/lifecycle, IDSESSION client, batching."""

from __future__ import annotations

import os
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from oyst_core.models import PartialScanError
from oyst_core.packs import clamd_engine
from oyst_core.packs.clamav import ClamAVPack
from oyst_core.packs.clamd_session import scan_session, walk_files
from oyst_core.privileged.runner import CommandResult

EICAR_NAME = "Eicar-Test-Signature"


@pytest.fixture
def engine_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    data = tmp_path / "d"
    db = tmp_path / "db"
    data.mkdir()
    db.mkdir()
    (db / "main.cvd").write_bytes(b"x")
    monkeypatch.setattr(clamd_engine, "data_dir", lambda: data)
    monkeypatch.setattr(clamd_engine, "clamav_db_dir", lambda: db)
    monkeypatch.setattr(clamd_engine, "is_full_mode", lambda: True)
    return db


class FakeClamd:
    """Speaks enough of clamd's IDSESSION protocol: SCAN answers by file content."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(str(path))
        self.server.listen(4)
        self.scanned: list[str] = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self._client, args=(conn,), daemon=True).start()

    def _client(self, conn: socket.socket) -> None:
        buf, rid = b"", 0
        with conn:
            while True:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
                *cmds, buf = buf.split(b"\0")
                for cmd in cmds:
                    if cmd == b"zPING":
                        conn.sendall(b"PONG\0")
                        return
                    if cmd == b"zEND":
                        return
                    if cmd.startswith(b"zSCAN "):
                        rid += 1
                        path = os.fsdecode(cmd[6:])
                        self.scanned.append(path)
                        try:
                            body = Path(path).read_bytes()
                            status = f"{EICAR_NAME} FOUND" if b"EICAR" in body else "OK"
                        except OSError:
                            status = "Access denied. ERROR"
                        conn.sendall(f"{rid}: {path}: {status}\0".encode())

    def close(self) -> None:
        self.server.close()


@pytest.fixture
def fake_clamd(tmp_path: Path) -> Iterator[FakeClamd]:
    server = FakeClamd(tmp_path / "c.sock")
    yield server
    server.close()


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "home"
    (root / "Downloads").mkdir(parents=True)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "Downloads" / "ok.txt").write_text("hello")
    (root / "Downloads" / "bad.com").write_text("EICAR test")
    (root / "node_modules" / "pkg" / "bad.js").write_text("EICAR")
    os.symlink("/etc/passwd", root / "Downloads" / "link")
    os.mkfifo(root / "Downloads" / "fifo")
    return root


# --- walk + session ---------------------------------------------------------------


def test_walk_skips_symlinks_special_files_and_excluded_dirs(tree: Path) -> None:
    errors: list[str] = []
    files = list(walk_files([str(tree), str(tree / "missing")], ["/node_modules(/|$)"], errors))
    assert sorted(Path(f).name for f in files) == ["bad.com", "ok.txt"]
    assert errors == [f"{tree / 'missing'}: No such file or directory"]


def test_session_reports_found_errors_and_progress(fake_clamd: FakeClamd, tree: Path) -> None:
    secret = tree / "Downloads" / "secret"
    secret.write_text("x")
    secret.chmod(0)
    ticks: list[int] = []
    res = scan_session(
        str(fake_clamd.path),
        [str(tree)],
        ["/node_modules(/|$)"],
        timeout=30,
        on_file=lambda: ticks.append(1),
    )
    assert res.found == [(str(tree / "Downloads" / "bad.com"), EICAR_NAME)]
    assert res.files == len(ticks) == 3
    assert res.stopped is None
    if os.geteuid() != 0:  # root reads mode-000 files
        assert res.errors == [f"{secret}: Access denied."]


def test_session_cancel_stops_early(fake_clamd: FakeClamd, tree: Path) -> None:
    res = scan_session(
        str(fake_clamd.path), [str(tree)], [], timeout=30, should_cancel=lambda: True
    )
    assert res.stopped == "cancel"
    assert fake_clamd.scanned == []


# --- conf / lifecycle -------------------------------------------------------------


def test_conf_carries_limits_excludes_and_own_signatures(engine_home: Path) -> None:
    conf = clamd_engine.build_conf(
        ["--max-filesize=25M", "--max-recursion=8", "--max-files=10000"],
        ["^/home/u/.local/share/oysterav/quarantine(/|$)", "bad\nUser root"],
    )
    assert f"DatabaseDirectory {engine_home}" in conf
    assert "LocalSocketMode 600" in conf
    assert "MaxFileSize 25M" in conf and "MaxFiles 10000" in conf
    assert "ExcludePath ^/home/u/.local/share/oysterav/quarantine(/|$)" in conf
    assert "User root" not in conf


def test_fingerprint_changes_with_ignore_list(engine_home: Path) -> None:
    before = clamd_engine.fingerprint("conf")
    (engine_home / "oysterav.ign2").write_text("Some.Sig\n")
    assert clamd_engine.fingerprint("conf") != before


def test_not_available_without_clamd_or_signatures(engine_home: Path) -> None:
    with patch.object(clamd_engine, "clamd_binary", return_value=None):
        assert clamd_engine.available() is False
    with patch.object(clamd_engine, "clamd_binary", return_value="/usr/bin/clamd"):
        assert clamd_engine.available() is True
        (engine_home / "main.cvd").unlink()
        assert clamd_engine.available() is False


def test_ensure_reuses_warm_engine_and_restarts_on_change(engine_home: Path) -> None:
    with (
        patch.object(clamd_engine, "clamd_binary", return_value="/usr/bin/clamd"),
        patch.object(clamd_engine, "running", return_value=True),
        patch.object(clamd_engine, "stop") as stop,
        patch.object(clamd_engine, "run_command", return_value=CommandResult(0, "", "")) as run,
    ):
        sock = clamd_engine.ensure([], [])
        assert sock == str(clamd_engine.socket_path())
        assert run.call_count == 1
        clamd_engine.ensure([], [])  # same settings: warm engine reused
        assert run.call_count == 1
        clamd_engine.ensure(["--max-filesize=10M"], [])  # new limits: restart
        assert run.call_count == 2
        assert stop.call_count == 2
    assert (clamd_engine.engine_dir() / "clamd.conf").stat().st_mode & 0o777 == 0o600


def test_ensure_returns_none_when_clamd_fails(engine_home: Path) -> None:
    with (
        patch.object(clamd_engine, "clamd_binary", return_value="/usr/bin/clamd"),
        patch.object(clamd_engine, "running", return_value=False),
        patch.object(clamd_engine, "run_command", return_value=CommandResult(1, "", "boom")),
    ):
        assert clamd_engine.ensure([], []) is None


def test_after_scan_stops_at_once_when_idle_is_zero(engine_home: Path) -> None:
    cfg = MagicMock()
    cfg.scan.engine_idle_minutes = 0
    with (
        patch.object(clamd_engine, "load_config", return_value=cfg),
        patch.object(clamd_engine, "stop") as stop,
        patch.object(clamd_engine.subprocess, "Popen") as popen,
    ):
        clamd_engine.after_scan()
    stop.assert_called_once()
    popen.assert_not_called()


def test_after_scan_leaves_a_detached_reaper(engine_home: Path) -> None:
    cfg = MagicMock()
    cfg.scan.engine_idle_minutes = 10
    with (
        patch.object(clamd_engine, "load_config", return_value=cfg),
        patch.object(clamd_engine.subprocess, "Popen") as popen,
    ):
        clamd_engine.after_scan()
    argv = popen.call_args.args[0]
    assert argv[1:] == ["-m", "oyst_core.packs.clamd_reaper"]
    assert popen.call_args.kwargs["start_new_session"] is True


def test_reaper_stops_idle_engine(engine_home: Path) -> None:
    cfg = MagicMock()
    cfg.scan.engine_idle_minutes = 1
    with (
        patch.object(clamd_engine, "load_config", return_value=cfg),
        patch.object(clamd_engine, "running", return_value=True),
        patch.object(clamd_engine, "idle_seconds", return_value=120.0),
        patch.object(clamd_engine, "stop") as stop,
    ):
        clamd_engine.reap()
    stop.assert_called_once()


def test_command_talks_to_private_socket(engine_home: Path) -> None:
    server = FakeClamd(clamd_engine.socket_path())
    try:
        assert clamd_engine.running() is True
    finally:
        server.close()
        clamd_engine.socket_path().unlink()
    assert clamd_engine.command("PING") is None


# --- pack integration -------------------------------------------------------------


def test_scan_paths_uses_engine_and_skips_excluded(fake_clamd: FakeClamd, tree: Path) -> None:
    pack = ClamAVPack()
    seen: list[tuple[int, int | None]] = []
    with (
        patch.object(pack, "ensure_ignore_sigs"),
        patch("oyst_core.packs.clamav_scan.clamd_engine.ensure", return_value=str(fake_clamd.path)),
        patch("oyst_core.packs.clamav_scan.clamd_engine.after_scan") as after,
        patch("oyst_core.packs.clamav_scan.clamd_engine.in_use", return_value=MagicMock()),
        patch(
            "oyst_core.packs.clamav_scan.clamscan_exclude_regexes",
            return_value=["/node_modules(/|$)"],
        ),
    ):
        findings = pack.scan_paths(
            [str(tree)], backend="engine", on_progress=lambda d, t: seen.append((d, t))
        )
    assert [f.path for f in findings] == [str(tree / "Downloads" / "bad.com")]
    assert findings[0].threat_name == EICAR_NAME
    assert seen[0] == (0, 2) and seen[-1] == (2, 2)
    after.assert_called_once()


def test_engine_errors_make_scan_partial(fake_clamd: FakeClamd, tree: Path) -> None:
    pack = ClamAVPack()
    with (
        patch.object(pack, "ensure_ignore_sigs"),
        patch("oyst_core.packs.clamav_scan.clamd_engine.ensure", return_value=str(fake_clamd.path)),
        patch("oyst_core.packs.clamav_scan.clamd_engine.after_scan"),
        patch("oyst_core.packs.clamav_scan.clamd_engine.in_use", return_value=MagicMock()),
        pytest.raises(PartialScanError, match="couldn't be scanned") as exc,
    ):
        pack.scan_paths([str(tree), str(tree / "gone")], backend="engine")
    assert str(tree / "Downloads" / "bad.com") in [f.path for f in exc.value.findings]


def test_engine_unavailable_falls_back_to_one_clamscan_run() -> None:
    pack = ClamAVPack()
    with (
        patch.object(pack, "ensure_ignore_sigs"),
        patch("oyst_core.packs.clamav_scan.clamd_engine.ensure", return_value=None),
        patch.object(pack, "scan", return_value=CommandResult(0, "", "")) as scan,
    ):
        assert pack.scan_paths(["/a", "/b", "/c"], backend="engine") == []
    scan.assert_called_once()
    assert scan.call_args.args[0] == ["/a", "/b", "/c"]
    assert scan.call_args.kwargs["backend"] == "clamscan"


def test_clamscan_batches_many_paths() -> None:
    pack = ClamAVPack()
    paths = [f"/f{i}" for i in range(1200)]
    with patch.object(pack, "scan", return_value=CommandResult(0, "", "")) as scan:
        pack.scan_paths(paths, backend="clamscan")
    assert [len(c.args[0]) for c in scan.call_args_list] == [500, 500, 200]


def test_clamscan_argv_holds_every_path(tmp_path: Path) -> None:
    pack = ClamAVPack()
    a, b = tmp_path / "a", tmp_path / "b"
    with (
        patch.object(pack, "ensure_ignore_sigs"),
        patch(
            "oyst_core.packs.clamav_scan.resolve_pack_binary",
            return_value=("/usr/bin/clamscan", "system"),
        ),
        patch(
            "oyst_core.packs.clamav_scan.run_command_cancellable",
            return_value=CommandResult(0, "", ""),
        ) as run,
    ):
        pack.scan([str(a), str(b)], backend="clamscan")
    argv = run.call_args.args[0]
    assert argv[-2:] == [str(a), str(b)]
    assert "--no-summary" in argv
