"""The root-owned vault, driven through the real helper code in a child process."""

from __future__ import annotations

import json
import os
import sys
import textwrap
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from oyst_core import config as config_mod
from oyst_core import quarantine_allow, system_paths, sysvault, vaults
from oyst_core.privileged.vault_store import SystemVaultStore
from oyst_core.quarantine import QuarantineVault, StillDetectedError
from oyst_core.quarantine_guards import root_take_refuse_reason

REPO = str(Path(__file__).resolve().parents[2])
HELPER = f"""
import sys
from pathlib import Path
sys.path.insert(0, {REPO!r})
from oyst_core import system_paths
state = Path(sys.argv[1])
system_paths.STATE_DIR = state
system_paths.VAULT_DIR = state / "quarantine"
system_paths.VAULT_STAMP = state / "vault.json"
system_paths.ALLOWED_FILE = state / "allowed.json"
system_paths.TAMPER_LOG = state / "tamper.jsonl"
system_paths.POLICY_FILE = state / "policy.toml"
system_paths.ALERTS_DIR = state / "alerts"
from oyst_core.privileged import clamav_approved
clamav_approved.DB_DIR = state / "no-clamav"
from oyst_core.privileged.oyst_helper import run_helper_argv
raise SystemExit(run_helper_argv(sys.argv[2:]))
"""


@pytest.fixture
def system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A system vault under tmp, reached through a stand-in for pkexec + oyst-helper."""
    home = tmp_path / "home"
    (home / "Downloads").mkdir(parents=True)
    cfg = tmp_path / "config"
    cfg.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(config_mod, "config_dir", lambda: cfg)
    monkeypatch.setattr(config_mod, "config_path", lambda: cfg / "config.toml")
    monkeypatch.setattr(config_mod, "data_dir", lambda: home / "data")
    (home / "data").mkdir()
    script = tmp_path / "helper.py"
    script.write_text(textwrap.dedent(HELPER))
    system_paths.VAULT_DIR.mkdir(parents=True)

    def argv(subcommand: str, args: list[str]) -> list[str]:
        return [sys.executable, str(script), str(system_paths.STATE_DIR), subcommand, *args]

    monkeypatch.setattr(sysvault, "helper_argv", argv)
    monkeypatch.setattr(sysvault, "system_vault_active", lambda: True)
    monkeypatch.setattr(
        "oyst_core.quarantine_rescan.rescan_chunks",
        lambda vault_dir, chunks: {"checked": False, "threat": None, "note": ""},
    )
    return home


def _bad(home: Path, name: str = "bad.sh", body: bytes = b"malware bytes") -> Path:
    path = home / "Downloads" / name
    path.write_bytes(body)
    path.chmod(0o755)
    return path


def test_add_list_restore_round_trip(system: Path) -> None:
    path = _bad(system)
    vault = vaults.open_vault(QuarantineVault)
    assert isinstance(vault, sysvault.SystemVault)
    entry = vault.add(str(path), "Test.Threat", context={"found_by": "you"})
    assert not path.exists()
    assert entry.sealed and entry.size == 13 and entry.found_by == "you"
    assert entry.vault_path.startswith(str(system_paths.VAULT_DIR))
    assert b"malware bytes" not in Path(entry.vault_path).read_bytes()
    assert [e.id for e in vault.list_entries()] == [entry.id]
    assert sysvault.my_count() == 1 and vault.verify() == []
    restored = vault.restore(entry.id)
    assert restored == path and path.read_bytes() == b"malware bytes"
    assert path.stat().st_mode & 0o111 == 0, "a restored file never comes back executable"
    assert vault.list_entries() == [] and sysvault.my_count() == 0
    log = system_paths.TAMPER_LOG.read_text()
    assert "vault.restore" in log and str(path) in log


def test_restore_refuses_an_existing_destination_before_asking(system: Path) -> None:
    path = _bad(system)
    vault = sysvault.SystemVault()
    entry = vault.add(str(path), "T")
    path.write_text("something new")
    with pytest.raises(ValueError, match="refuse overwrite"):
        vault.restore(entry.id)
    other = system / "Checked"
    other.mkdir()
    assert vault.restore(entry.id, to_dir=str(other)) == other / "bad.sh"


def test_a_failed_write_keeps_the_entry(system: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = sysvault.SystemVault()
    entry = vault.add(str(_bad(system)), "T")

    def boom(*_args: object, **_kwargs: object) -> Path:
        raise ValueError("disk full")

    monkeypatch.setattr(sysvault, "write_restored", boom)
    with pytest.raises(ValueError, match="disk full"):
        vault.restore(entry.id)
    assert [e.id for e in vault.list_entries()] == [entry.id]


def test_still_detected_and_stop_flagging(system: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = sysvault.helper_argv("x", [])[1]
    patched = (
        Path(script)
        .read_text()
        .replace(
            "from oyst_core.privileged.oyst_helper",
            "from oyst_core.privileged import helper_vault\n"
            "helper_vault.rescan_chunks = lambda d, c: (list(c), {'checked': True, "
            "'threat': 'Still.Bad'})[1]\n"
            "from oyst_core.privileged.oyst_helper",
        )
    )
    Path(script).write_text(patched)
    path = _bad(system)
    vault = sysvault.SystemVault()
    entry = vault.add(str(path), "Still.Bad")
    with pytest.raises(StillDetectedError) as info:
        vault.restore(entry.id, rescan=True)
    assert info.value.threat == "Still.Bad" and not path.exists()
    vault.restore(entry.id, rescan=True, stop_flagging=True)
    assert path.exists()
    allowed = quarantine_allow.list_allowed()
    assert [row["sha256"] for row in allowed] == [entry.sha256]
    assert quarantine_allow.is_allowed(str(path))
    assert quarantine_allow.forget(entry.sha256) is True
    assert quarantine_allow.list_allowed() == []


def test_delete_and_missing_entries(system: Path) -> None:
    vault = sysvault.SystemVault()
    entry = vault.add(str(_bad(system)), "T")
    vault.delete(entry.id)
    assert vault.list_entries() == [] and not Path(entry.vault_path).exists()
    with pytest.raises(KeyError):
        vault.delete(entry.id)
    with pytest.raises(KeyError):
        vault.restore(999)


def test_the_original_goes_only_if_it_is_the_file_that_was_sealed(
    system: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _bad(system)
    real = sysvault.call_helper

    def swap_then_call(sub: str, args: list[str], **kwargs: object) -> dict[str, object]:
        reply = real(sub, args, **kwargs)  # type: ignore[arg-type]
        if args[0] == "add":
            path.unlink()
            path.write_text("a different file put there meanwhile")
        return reply

    monkeypatch.setattr(sysvault, "call_helper", swap_then_call)
    with pytest.raises(ValueError, match="changed during copy"):
        sysvault.SystemVault().add(str(path), "T")
    assert path.read_text() == "a different file put there meanwhile"
    monkeypatch.setattr(sysvault, "call_helper", real)
    assert sysvault.SystemVault().list_entries() == [], "the half-made entry was undone"


def test_an_older_user_vault_moves_over(system: Path) -> None:
    old = QuarantineVault()
    first = old.add(str(_bad(system, "one.bin", b"one")), "Old.One")
    old.add(str(_bad(system, "two.bin", b"two")), "Old.Two")
    vault = vaults.open_vault(QuarantineVault)
    moved = sorted(vault.list_entries(), key=lambda e: e.original_path)
    assert [e.threat_name for e in moved] == ["Old.One", "Old.Two"]
    assert moved[0].sha256 == first.sha256
    assert abs(moved[0].quarantined_at - first.quarantined_at) < timedelta(seconds=1)
    assert QuarantineVault().list_entries() == []


def test_store_keeps_users_apart_and_caps_each_on_their_own(
    system: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = SystemVaultStore()

    def take(uid: int, body: bytes, when: datetime | None = None) -> int:
        read_fd, write_fd = os.pipe()
        os.write(write_fd, body)
        os.close(write_fd)
        try:
            taken = store.take_stream(
                read_fd,
                original="/home/x/f",
                threat_name="T",
                metadata=json.dumps({"size": len(body)}),
                owner_uid=uid,
                when=when,
            )
        finally:
            os.close(read_fd)
        return int(taken["id"])

    mine = take(1000, b"a" * 10)
    theirs = take(1001, b"b" * 10)
    assert [e.id for e in store.entries_for(1000)] == [mine]
    assert [e.id for e in store.entries_for(0)] == [theirs, mine]
    assert store.may_touch(mine, 1000) and not store.may_touch(mine, 1001)
    assert store.may_touch(mine, 0) and not store.may_touch(999, 1000)
    old = take(1001, b"c", when=datetime.now() - timedelta(days=400))
    assert old not in [e.id for e in store.entries_for(0)], "past the keep time: gone on arrival"
    future = take(1001, b"d", when=datetime.now() + timedelta(days=400))
    kept = next(e for e in store.entries_for(1001) if e.id == future)
    assert kept.quarantined_at <= datetime.now(), "a date in the future is not believed"


def test_undo_needs_the_token_and_expires(system: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store = SystemVaultStore()
    read_fd, write_fd = os.pipe()
    os.write(write_fd, b"x")
    os.close(write_fd)
    taken = store.take_stream(
        read_fd, original="/home/x/f", threat_name="T", metadata="not json", owner_uid=1000
    )
    os.close(read_fd)
    assert store.undo(taken["id"], "wrong") is False
    monkeypatch.setattr("oyst_core.privileged.vault_store.UNDO_SECONDS", -1)
    assert store.undo(taken["id"], taken["undo"]) is False
    monkeypatch.setattr("oyst_core.privileged.vault_store.UNDO_SECONDS", 120)
    assert store.undo(taken["id"], taken["undo"]) is True
    assert store.entries_for(0) == []


def test_root_takes_only_from_places_people_keep_files() -> None:
    assert "system file" in (root_take_refuse_reason("/etc/passwd") or "")
    assert "system file" in (root_take_refuse_reason("/usr/lib/libc.so.6") or "")
    assert "real absolute path" in (root_take_refuse_reason("relative/x") or "")
    assert "real absolute path" in (root_take_refuse_reason("/home/../etc/passwd") or "")
    assert root_take_refuse_reason("/home/al/Downloads/x.bin") is None
    assert root_take_refuse_reason("/opt/thing/x.bin") is None


def _cap_one_mb(home: Path) -> None:
    cfg = home / ".config" / "oysterav"
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / "config.toml").write_text("[quarantine]\nmax_mb = 1\n")


def test_a_full_vault_refuses_new_files_and_keeps_the_old(system: Path) -> None:
    """Handing files over needs no password, so it must never delete what is already held."""
    _cap_one_mb(system)
    vault = sysvault.SystemVault()
    first = vault.add(str(_bad(system, "first.sh", b"a" * 700_000)), "T")
    second = vault.add(str(_bad(system, "second.sh", b"b" * 700_000)), "T")
    assert {e.id for e in vault.list_entries()} == {first.id, second.id}
    junk = _bad(system, "junk.sh", b"c" * 10)
    with pytest.raises(Exception, match="quarantine is full"):
        vault.add(str(junk), "T")
    assert junk.exists(), "a refused file stays where it was"
    assert {e.id for e in vault.list_entries()} == {first.id, second.id}
    assert "vault.full" in system_paths.TAMPER_LOG.read_text()


def test_upkeep_expires_by_age_but_never_by_size(system: Path) -> None:
    _cap_one_mb(system)
    vault = sysvault.SystemVault()
    first = vault.add(str(_bad(system, "first.sh", b"a" * 700_000)), "T")
    second = vault.add(str(_bad(system, "second.sh", b"b" * 700_000)), "T")
    store = SystemVaultStore()
    assert store.purge() == {"ok": True, "expired": [], "over_cap": []}
    later = datetime.now() + timedelta(days=91)
    assert sorted(store.purge(now=later)["expired"]) == sorted([first.id, second.id])


def test_a_file_is_approved_where_it_is_by_an_administrator(system: Path) -> None:
    file = _bad(system)
    sha = quarantine_allow.approve_file(str(file), "PUA.Tool")
    assert file.exists()
    [row] = quarantine_allow.list_allowed()
    assert (row["sha256"], row["name"], row["threat_name"]) == (sha, "bad.sh", "PUA.Tool")
    assert quarantine_allow.is_allowed(str(file))
    reply = sysvault.call_helper("vault-admin", ["allow", "not-a-sha"])
    assert reply["ok"] is False
