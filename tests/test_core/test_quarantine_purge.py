"""Delete all: the quarantine emptied for good, files overwritten, other people's entries kept."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from oyst_core import quarantine_upkeep, system_paths, sysvault
from oyst_core.privileged.vault_store import SystemVaultStore
from oyst_core.quarantine import QuarantineVault
from tests.test_core.test_quarantine import _vault
from tests.test_core.test_system_vault import _bad, system  # noqa: F401 - the fixture


def _wipes(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    seen: list[Path] = []
    real = quarantine_upkeep.secure_wipe

    def spy(path: Path) -> None:
        seen.append(path)
        real(path)

    monkeypatch.setattr(quarantine_upkeep, "secure_wipe", spy)
    monkeypatch.setattr("oyst_core.quarantine.secure_wipe", spy)
    return seen


def test_user_vault_delete_all_overwrites_every_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _vault(tmp_path, monkeypatch)
    wiped = _wipes(monkeypatch)
    files = []
    for name in ("a.bin", "b.bin", "c.bin"):
        sample = tmp_path / name
        sample.write_bytes(b"evil " + name.encode())
        files.append(Path(vault.add(str(sample), "Eicar").vault_path))
    stray = vault.vault_dir / "20260101000000_0123abcd0123456789abcdef01234567.oyq"
    stray.write_bytes(b"ciphertext with no key")
    os.utime(stray, (time.time() - 3600, time.time() - 3600))
    fresh = vault.vault_dir / "20260101000000_89abcdef0123456789abcdef01234567.oyq"
    fresh.write_bytes(b"an add still in progress")

    result = vault.delete_all()

    assert result["ok"] and len(result["deleted"]) == 3 and result["strays"] == 1
    assert vault.list_entries() == []
    assert not any(p.exists() for p in files) and not stray.exists()
    assert fresh.exists(), "a file younger than a minute may be an add with no row yet"
    assert set(files) | {stray} <= set(wiped), "each file was overwritten before it went"


def test_user_vault_delete_all_reports_what_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vault = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "x.bin"
    sample.write_bytes(b"evil")
    entry = vault.add(str(sample), "Eicar")
    result = vault.delete_all([entry.id, 999])
    assert result == {"ok": False, "deleted": [entry.id], "failed": [999], "strays": 0}


def test_system_vault_purge_is_one_helper_call_and_keeps_others(
    system: Path,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PKEXEC_UID", "1000")
    vault = sysvault.SystemVault()
    mine = [vault.add(str(_bad(system, f"m{i}.sh", f"bad {i}".encode())), "T") for i in range(3)]
    store = SystemVaultStore()
    read_fd, write_fd = os.pipe()
    os.write(write_fd, b"someone else's file")
    os.close(write_fd)
    try:
        theirs = store.take_stream(
            read_fd,
            original="/home/other/f",
            threat_name="T",
            metadata=json.dumps({}),
            owner_uid=1001,
        )
    finally:
        os.close(read_fd)
    calls: list[list[str]] = []
    real = sysvault.call_helper

    def counted(sub: str, args: list[str], **kwargs: object) -> dict[str, object]:
        calls.append([sub, *args])
        return real(sub, args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(sysvault, "call_helper", counted)
    result = vault.delete_all()

    assert calls == [["vault-admin", "purge-all", "mine"]], "one administrator prompt"
    assert result["ok"] and sorted(result["deleted"]) == sorted(e.id for e in mine)
    assert not any(Path(e.vault_path).exists() for e in mine)
    left = SystemVaultStore().list_entries()
    assert [e.id for e in left] == [int(theirs["id"])], "another person's file stays"
    tamper = system_paths.TAMPER_LOG.read_text(encoding="utf-8")
    assert "deleted 3 quarantined files for good" in tamper


def test_cli_delete_all_plans_then_purges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_cli.main import cli

    vault = _vault(tmp_path, monkeypatch)
    for name in ("a.bin", "b.bin"):
        sample = tmp_path / name
        sample.write_bytes(b"evil")
        vault.add(str(sample), "Eicar")
    monkeypatch.setattr("oyst_cli.commands.quarantine_purge.open_vault", lambda _f: vault)
    runner = CliRunner()

    plan = runner.invoke(cli, ["quarantine", "delete", "all", "--dry-run", "--json"])
    doc = json.loads(plan.output)
    assert plan.exit_code == 0 and doc["dry_run"] and doc["entry_id"] == "all"
    assert doc["summary"] == "Delete all 2 quarantined files for good"
    assert len(doc["changes"]) == 2 and not doc["would_refuse"]
    assert len(vault.list_entries()) == 2, "a plan changes nothing"

    refused = runner.invoke(cli, ["quarantine", "delete", "all", "--json"])
    assert refused.exit_code != 0 and len(vault.list_entries()) == 2, "--confirm is required"

    done = runner.invoke(cli, ["quarantine", "delete", "all", "--confirm", "--json"])
    out = json.loads(done.output)
    assert done.exit_code == 0 and out["ok"] and out["deleted"] == 2
    assert vault.list_entries() == []

    empty = runner.invoke(cli, ["quarantine", "delete", "all", "--dry-run", "--json"])
    assert json.loads(empty.output)["would_refuse"] is True

    bad = runner.invoke(cli, ["quarantine", "delete", "everything", "--confirm", "--json"])
    assert bad.exit_code != 0


def test_rpc_delete_all(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_core.rpc_handlers import data

    vault = _vault(tmp_path, monkeypatch)
    sample = tmp_path / "a.bin"
    sample.write_bytes(b"evil")
    vault.add(str(sample), "Eicar")
    monkeypatch.setattr(data, "open_vault", lambda _f: vault)
    assert data.handle_quarantine_delete_all({"dry_run": True}, None) == {  # type: ignore[arg-type]
        "ok": True,
        "dry_run": True,
        "count": 1,
    }
    result = data.handle_quarantine_delete_all({}, None)  # type: ignore[arg-type]
    assert result["ok"] and len(result["deleted"]) == 1
    assert isinstance(vault, QuarantineVault) and vault.list_entries() == []
