"""Root's side of acting on a threat: it proves the case itself and never loses a file."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from oyst_core import alerts, system_paths
from oyst_core.privileged import clamav_approved, helper_threat, helper_vault, root_alerts
from oyst_core.privileged.vault_store import SystemVaultStore, allow_system, forget_system

BAD = "Win.Trojan.Agent-1"


@pytest.fixture
def store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SystemVaultStore:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(helper_threat, "_scanner_ids", lambda: (0, 0))
    monkeypatch.setattr(helper_threat, "root_take_refuse_reason", lambda _path: None)
    monkeypatch.setattr(helper_threat, "owner_of", lambda _path, _uid: 1234)
    monkeypatch.setattr(root_alerts.os, "chown", lambda *_a, **_k: None)
    _verdict(monkeypatch, BAD)
    system_paths.VAULT_DIR.mkdir(parents=True, exist_ok=True)
    return SystemVaultStore()


def _verdict(monkeypatch: pytest.MonkeyPatch, threat: str, checked: bool = True) -> None:
    def rescan(_dir: Path, chunks: Any) -> dict[str, Any]:
        assert b"".join(chunks)
        return {"checked": checked, "threat": threat, "note": "n"}

    monkeypatch.setattr(helper_threat, "rescan_chunks", rescan)


def _told() -> list[str]:
    return [r["kind"] for r in alerts.read_file(system_paths.ALERTS_DIR / "1234.json")]


def _file(tmp_path: Path, name: str = "bad.exe", body: bytes = b"malware") -> Path:
    path = tmp_path / name
    path.write_bytes(body)
    return path


def test_real_time_takes_known_malware_and_tells_its_owner(
    store: SystemVaultStore, tmp_path: Path
) -> None:
    path = _file(tmp_path)
    done = helper_threat.realtime(store, str(path), BAD)
    assert done["quarantined"] and not path.exists()
    entry = store.list_entries()[0]
    assert (entry.threat_name, entry.original_path) == (BAD, str(path))
    assert store.owner_of(entry.id) == 1234 and _told() == ["quarantined"]
    assert str(path) not in system_paths.TAMPER_LOG.read_text(encoding="utf-8")
    assert helper_threat.realtime(store, str(path), BAD) == {
        "ok": True,
        "quarantined": False,
        "gone": True,
    }


@pytest.mark.parametrize(
    ("threat", "verdict", "body", "auto", "kind"),
    [
        ("Heuristics.Odd", BAD, b"x", True, "suspicious"),
        (BAD, BAD, b"x", False, "held"),
        (BAD, BAD, b"SQLite format 3\0", True, "held"),
        (BAD, "Heuristics.Odd", b"x", True, "failed"),  # the caller's word is not enough
        (BAD, "", b"x", True, "failed"),
    ],
)
def test_what_stays_in_place(
    store: SystemVaultStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    threat: str,
    verdict: str,
    body: bytes,
    auto: bool,
    kind: str,
) -> None:
    _verdict(monkeypatch, verdict)
    monkeypatch.setattr(helper_threat, "wants_auto", lambda _uid: auto)
    path = _file(tmp_path, body=body)
    assert helper_threat.realtime(store, str(path), threat)["quarantined"] is False
    assert path.read_bytes() == body and store.list_entries() == [] and _told() == [kind]


def test_an_approved_file_is_left_alone(store: SystemVaultStore, tmp_path: Path) -> None:
    path = _file(tmp_path)
    allow_system(helper_threat.sha_of(str(path)), path.name)
    assert helper_threat.realtime(store, str(path), BAD)["allowed"] is True
    assert path.exists() and store.list_entries() == [] and _told() == []


def test_a_link_or_a_swapped_file_is_not_followed(
    store: SystemVaultStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = _file(tmp_path, "secret", b"mine")
    link = tmp_path / "link"
    link.symlink_to(target)
    with pytest.raises(OSError):
        helper_threat.take_verified(store, str(link), 1234)
    path = _file(tmp_path)

    def swap(_dir: Path, chunks: Any) -> dict[str, Any]:
        path.unlink()
        path.write_bytes(b"something else entirely")
        return {"checked": True, "threat": BAD, "note": ""}

    monkeypatch.setattr(helper_threat, "rescan_chunks", swap)
    with pytest.raises(ValueError, match="changed"):
        helper_threat.take_verified(store, str(path), 1234)
    assert path.read_bytes() == b"something else entirely" and store.list_entries() == []


def test_only_the_scanner_may_report(
    store: SystemVaultStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _file(tmp_path)
    monkeypatch.setattr(helper_vault, "caller_uid", lambda: 1234)
    monkeypatch.setattr(helper_vault, "caller_name", lambda: "al")
    args = ["realtime", "--path", str(path), "--threat", BAD]
    assert helper_vault.run_vault(args) == 1 and path.exists()
    monkeypatch.setattr(helper_vault, "caller_name", lambda: "clamav")
    assert helper_vault.run_vault(args) == 0 and not path.exists()


def test_clamav_learns_what_was_approved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(clamav_approved, "DB_DIR", tmp_path)
    monkeypatch.setattr(clamav_approved, "_RELOAD", ("/nonexistent",))
    system_paths.STATE_DIR.mkdir(parents=True, exist_ok=True)
    sha = "a" * 64
    allow_system(sha, "x")
    listed = tmp_path / clamav_approved.NAME
    assert listed.read_text(encoding="utf-8") == f"{sha}:*:oysterAV.Approved:73\n"
    assert os.stat(listed).st_mode & 0o777 == 0o644
    forget_system(sha)
    assert not listed.exists()


def test_the_owners_own_setting_counts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import pwd

    me = os.getuid()
    user = pwd.struct_passwd(("al", "x", me, me, "", str(tmp_path), "/bin/sh"))
    monkeypatch.setattr(helper_threat.pwd, "getpwuid", lambda _uid: user)
    assert helper_threat.wants_auto(me) is True
    conf = tmp_path / ".config/oysterav/config.toml"
    conf.parent.mkdir(parents=True)
    conf.write_text("[quarantine]\nauto = false\n", encoding="utf-8")
    assert helper_threat.wants_auto(me) is False
    conf.write_text("not toml [", encoding="utf-8")
    assert helper_threat.wants_auto(me) is True
