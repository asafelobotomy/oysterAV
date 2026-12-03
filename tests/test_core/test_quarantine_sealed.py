"""Quarantine 2.0: sealed storage, old-entry upgrade, guarded restore, expiry."""

from __future__ import annotations

import hashlib
import os
import stat
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from oyst_core import quarantine as q_mod
from oyst_core import quarantine_seal as seal
from oyst_core.config import OysterConfig
from oyst_core.quarantine import QuarantineVault, StillDetectedError

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _vault(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **quarantine: int
) -> tuple[QuarantineVault, OysterConfig]:
    from oyst_core import config as cfg_mod
    from oyst_core import quarantine_upkeep as upkeep_mod

    vault_dir = tmp_path / "vault"
    cfg = OysterConfig()
    cfg.quarantine.vault_dir = str(vault_dir)
    for key, value in quarantine.items():
        setattr(cfg.quarantine, key, value)
    for mod in (cfg_mod, q_mod, upkeep_mod):
        monkeypatch.setattr(mod, "load_config", lambda: cfg)
    return QuarantineVault(vault_dir), cfg


def _seal_bytes(tmp_path: Path, data: bytes, key: bytes) -> Path:
    src = tmp_path / "plain"
    src.write_bytes(data)
    out = tmp_path / "sealed.oyq"
    src_fd = os.open(src, os.O_RDONLY)
    out_fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        assert seal.seal_fd(src_fd, out_fd, key) == hashlib.sha256(data).hexdigest()
    finally:
        os.close(src_fd)
        os.close(out_fd)
    return out


@pytest.mark.security
@pytest.mark.parametrize("size", [0, 1, seal.CHUNK - 1, seal.CHUNK, seal.CHUNK + 1, 3 * seal.CHUNK])
def test_seal_round_trip(tmp_path: Path, size: int) -> None:
    data = os.urandom(size)
    key = seal.new_key()
    sealed = _seal_bytes(tmp_path, data, key)
    assert seal.is_sealed(sealed)
    assert b"".join(seal.unseal(sealed, key)) == data
    assert seal.plain_sha256(sealed, key) == hashlib.sha256(data).hexdigest()


@pytest.mark.security
def test_sealed_file_does_not_contain_the_malware(tmp_path: Path) -> None:
    sealed = _seal_bytes(tmp_path, EICAR * 50, seal.new_key())
    raw = sealed.read_bytes()
    assert b"EICAR" not in raw and EICAR[:16] not in raw


@pytest.mark.security
def test_unseal_refuses_any_change(tmp_path: Path) -> None:
    data = os.urandom(2 * seal.CHUNK + 100)
    key = seal.new_key()
    sealed = _seal_bytes(tmp_path, data, key)
    good = sealed.read_bytes()
    record = seal.CHUNK + 16 + 5

    def opens(raw: bytes, with_key: bytes = key) -> bytes:
        sealed.write_bytes(raw)
        return b"".join(seal.unseal(sealed, with_key))

    flipped = bytearray(good)
    flipped[40] ^= 1
    first, second = good[15 : 15 + record], good[15 + record : 15 + 2 * record]
    for bad in (
        bytes(flipped),  # one bit changed
        good[:-1],  # cut short by a byte
        good[: 15 + record],  # last records dropped
        good + b"x",  # data appended
        good[:15] + second + first + good[15 + 2 * record :],  # records swapped
        b"not a container",
    ):
        with pytest.raises(seal.SealError):
            opens(bad)
    with pytest.raises(seal.SealError):
        opens(good, seal.new_key())
    assert opens(good) == data


@pytest.mark.security
def test_add_stores_a_sealed_file_and_restores_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault, _cfg = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "bad.sh"
    sample.write_bytes(EICAR)
    sample.chmod(0o755)
    entry = vault.add(str(sample), "Eicar", context={"pack": "clamav", "job_id": "j1"})
    stored = Path(entry.vault_path)
    assert stored.suffix == ".oyq" and seal.is_sealed(stored)
    assert EICAR not in stored.read_bytes()
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert entry.sealed and entry.size == len(EICAR) and entry.found_by == "clamav"
    assert entry.sha256 == hashlib.sha256(EICAR).hexdigest()
    assert "seal_key" not in entry.model_dump()
    assert vault.verify() == []
    dest = vault.restore(entry.id)
    assert dest.read_bytes() == EICAR
    assert stat.S_IMODE(dest.stat().st_mode) & 0o111 == 0  # never runnable after restore


@pytest.mark.security
def test_tampered_sealed_file_is_caught(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault, _cfg = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "f"
    sample.write_bytes(b"payload" * 100)
    entry = vault.add(str(sample), "T")
    stored = Path(entry.vault_path)
    raw = bytearray(stored.read_bytes())
    raw[-1] ^= 0xFF
    stored.write_bytes(bytes(raw))
    assert vault.verify() == [entry.id]
    with pytest.raises(ValueError, match="tampering"):
        vault.restore(entry.id)
    assert not sample.exists()


def test_entries_from_before_sealing_are_sealed_on_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault, _cfg = _vault(tmp_path, monkeypatch)
    old = vault.vault_dir / ("20260101120000_" + "ab" * 16 + ".bin")
    old.write_bytes(EICAR)
    damaged = vault.vault_dir / ("20260101120001_" + "cd" * 16 + ".bin")
    damaged.write_bytes(b"changed since")
    with vault._connect() as conn:
        for path, sha in ((old, hashlib.sha256(EICAR).hexdigest()), (damaged, "0" * 64)):
            conn.execute(
                "INSERT INTO entries (original_path, vault_path, sha256, threat_name,"
                " quarantined_at, metadata) VALUES (?, ?, ?, 'Eicar', ?, NULL)",
                (str(tmp_path / path.name), str(path), sha, datetime.now().isoformat()),
            )
    reopened = QuarantineVault(vault.vault_dir)
    by_name = {Path(e.original_path).name: e for e in reopened.list_entries()}
    upgraded = by_name[old.name]
    assert upgraded.sealed and not old.exists()
    assert seal.is_sealed(Path(upgraded.vault_path))
    assert reopened.restore(upgraded.id).read_bytes() == EICAR
    # A damaged old entry is left alone and still reported.
    assert not by_name[damaged.name].sealed and damaged.exists()
    assert reopened.verify() == [by_name[damaged.name].id]


@pytest.mark.security
def test_restore_rescan_blocks_a_file_still_detected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault, _cfg = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "f"
    sample.write_bytes(EICAR)
    entry = vault.add(str(sample), "Eicar")
    seen: list[bytes] = []

    def fake_rescan(vault_dir: Path, chunks: object) -> dict[str, object]:
        seen.append(b"".join(chunks))  # type: ignore[arg-type]
        return {"checked": True, "threat": "Eicar-Signature", "note": "still detected"}

    monkeypatch.setattr(q_mod, "rescan_chunks", fake_rescan)
    with pytest.raises(StillDetectedError, match="Eicar-Signature"):
        vault.restore(entry.id, rescan=True)
    assert seen == [EICAR] and not sample.exists() and vault.get(entry.id) is not None
    assert vault.restore(entry.id, rescan=True, allow_detected=True).read_bytes() == EICAR


def test_rescan_leaves_nothing_behind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_core import quarantine_rescan as rescan_mod

    scanned: list[bytes] = []

    def fake_argv(target: Path) -> list[str]:
        scanned.append(target.read_bytes())
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
        return ["/bin/sh", "-c", f"echo '{target}: Eicar-Test FOUND'; exit 1"]

    monkeypatch.setattr(rescan_mod, "_clamscan_argv", fake_argv)
    verdict = rescan_mod.rescan_chunks(tmp_path, [b"ab", b"cd"])
    assert verdict == {"checked": True, "threat": "Eicar-Test", "note": "still detected"}
    assert scanned == [b"abcd"] and list(tmp_path.iterdir()) == []
    monkeypatch.setattr(rescan_mod, "_clamscan_argv", lambda _t: None)
    assert rescan_mod.rescan_chunks(tmp_path, [b"x"])["checked"] is False
    monkeypatch.setattr(rescan_mod, "_clamscan_argv", lambda _t: ["/bin/true"])
    assert rescan_mod.rescan_chunks(tmp_path, [b"x"])["threat"] == ""


@pytest.mark.security
def test_restore_to_another_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault, _cfg = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "f.txt"
    sample.write_bytes(b"data")
    entry = vault.add(str(sample), "T")
    other = tmp_path / "other"
    other.mkdir()
    (tmp_path / "link").symlink_to(other)
    with pytest.raises(ValueError, match="symlink"):
        vault.restore(entry.id, to_dir=str(tmp_path / "link"))
    with pytest.raises(ValueError, match="missing"):
        vault.restore(entry.id, to_dir=str(tmp_path / "nowhere"))
    assert vault.restore(entry.id, to_dir=str(other)) == other / "f.txt"
    assert not sample.exists()


def test_user_xattrs_come_back_and_security_ones_do_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core import quarantine_meta as meta_mod

    sample = tmp_path / "f"
    sample.write_bytes(b"x")
    try:
        os.setxattr(sample, "user.xdg.origin.url", b"https://example.org/f")
    except OSError:
        pytest.skip("no user xattrs on this filesystem")
    vault, _cfg = _vault(tmp_path, monkeypatch)
    entry = vault.add(str(sample), "T")
    with vault._connect() as conn:
        meta = meta_mod.read_metadata(conn, entry.id)
    assert "user.xdg.origin.url" in meta["xattrs"]
    dest = vault.restore(entry.id)
    assert os.getxattr(dest, "user.xdg.origin.url") == b"https://example.org/f"
    applied: list[str] = []
    monkeypatch.setattr(meta_mod.os, "setxattr", lambda _fd, name, _v: applied.append(name))
    fd = os.open(dest, os.O_RDONLY)
    try:
        meta_mod.apply_restored_metadata(
            fd, {"xattrs": {"security.capability": "AAAA", "user.ok": "eA=="}}
        )
    finally:
        os.close(fd)
    assert applied == ["user.ok"]


def test_old_entries_expire_and_the_cap_drops_the_oldest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault, cfg = _vault(tmp_path, monkeypatch, keep_days=90, max_mb=0)
    ids = []
    for index in range(4):
        sample = tmp_path / f"f{index}"
        sample.write_bytes(os.urandom(700_000))
        ids.append(vault.add(str(sample), "T").id)
    with vault._connect() as conn:
        for age, entry_id in zip((200, 30, 20, 10), ids, strict=True):
            when = (datetime.now() - timedelta(days=age)).isoformat()
            conn.execute("UPDATE entries SET quarantined_at = ? WHERE id = ?", (when, entry_id))
    entry = vault.get(ids[1])
    assert entry is not None and entry.expires_at is not None
    assert entry.expires_at > datetime.now() + timedelta(days=50)
    assert vault.purge()["expired"] == [ids[0]]
    assert {e.id for e in vault.list_entries()} == set(ids[1:])
    cfg.quarantine.max_mb = 1  # three 0.7 MB entries: the two oldest go
    assert vault.purge()["over_cap"] == ids[1:3]
    assert [e.id for e in vault.list_entries()] == [ids[3]]
    assert len(list(vault.vault_dir.glob("*.oyq"))) == 1
    cfg.quarantine.keep_days = 0
    survivor = vault.get(ids[3])
    assert survivor is not None and survivor.expires_at is None


@pytest.mark.security
def test_stop_flagging_follows_the_exact_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core import quarantine_allow as allow_mod
    from oyst_core.models import Finding

    vault, _cfg = _vault(tmp_path, monkeypatch)
    monkeypatch.setattr(allow_mod, "_db_path", lambda: vault.db_path)
    sample = tmp_path / "tool.exe"
    sample.write_bytes(EICAR)
    entry = vault.add(str(sample), "Eicar")
    monkeypatch.setattr(
        q_mod, "rescan_chunks", lambda *_a: {"checked": True, "threat": "Eicar", "note": ""}
    )
    dest = vault.restore(entry.id, rescan=True, stop_flagging=True)
    assert [r["sha256"] for r in allow_mod.list_allowed()] == [entry.sha256]
    moved = tmp_path / "renamed.bin"
    dest.rename(moved)
    other = tmp_path / "other.exe"
    other.write_bytes(EICAR + b"!")
    link = tmp_path / "link.exe"
    link.symlink_to(moved)
    found = [
        Finding(pack="clamav", path=str(p), threat_name="Eicar") for p in (moved, other, link)
    ] + [Finding(pack="rkhunter", path=str(moved), threat_name="x")]
    kept = allow_mod.drop_allowed(found, frozenset({"clamav", "maldet"}))
    # Same bytes under a new name are let through; a changed copy, a symlink
    # and another kind of finding are still reported.
    assert [Path(f.path).name for f in kept] == ["other.exe", "link.exe", "renamed.bin"]
    assert allow_mod.forget(entry.sha256) and not allow_mod.is_allowed(str(moved))
    with pytest.raises(ValueError):
        allow_mod.allow("zz", "x")
