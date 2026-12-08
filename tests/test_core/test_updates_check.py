"""The updates check: parsing, the sensitive list, the tracker match and the summary."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from oyst_core import updates_check as uc

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def test_parse_updates_marks_sensitive_packages() -> None:
    text = (
        "linux-zen 6.18.2.zen1-1 -> 6.18.4.zen1-1\n"
        "qt6-base 6.12.0-2 -> 6.12.1-1\n"
        "cowsay 3.8.4-1 -> 3.8.5-1\n"
        ":: some notice\n"
        "held 1-1 -> 2-1 [ignored]\n"
    )
    updates = uc.parse_updates(text)
    assert [u["name"] for u in updates] == ["linux-zen", "qt6-base", "cowsay", "held"]
    assert updates[0]["group"] == "Kernel and firmware"
    assert updates[1]["group"] == "Desktop"
    assert updates[2]["group"] == ""


def test_sensitive_group_needs_a_whole_name_part() -> None:
    assert uc.sensitive_group("linux") == "Kernel and firmware"
    assert uc.sensitive_group("linuxconsole") == ""
    assert uc.sensitive_group("xdg-desktop-portal-hyprland") == "Desktop"
    assert uc.sensitive_group("pamixer") == ""


def test_uqportal_is_watched_with_the_other_file_managers() -> None:
    assert uc.sensitive_group("uqportal") == "Desktop"
    assert uc.sensitive_group("uqportal-git") == "Desktop"
    assert uc.sensitive_group("uqportals") == ""


def test_last_full_upgrade_reads_the_newest_line(tmp_path: Path) -> None:
    log = tmp_path / "pacman.log"
    log.write_text(
        "[2026-11-01T08:00:00+0000] [PACMAN] starting full system upgrade\n"
        "[2026-11-20T09:00:00+0000] [PACMAN] starting full system upgrade\n"
        "[2026-11-25T09:00:00+0000] [ALPM] installed cowsay (3.8.4-1)\n",
        encoding="utf-8",
    )
    assert uc.last_full_upgrade(log) == datetime(2026, 11, 20, 9, 0, tzinfo=UTC)
    assert uc.last_full_upgrade(tmp_path / "missing.log") is None


def test_known_issues_only_lists_fixes_that_are_waiting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(uc, "_older", lambda a, b: a < b)
    groups = [
        {
            "name": "AVG-1",
            "packages": ["clamav"],
            "status": "Fixed",
            "fixed": "1.4.3-1",
            "severity": "High",
            "issues": ["CVE-2025-20260"],
        },
        {
            "name": "AVG-2",
            "packages": ["openssl"],
            "status": "Fixed",
            "fixed": "3.0.0-1",
            "issues": [],
        },
        {"name": "AVG-3", "packages": ["pam"], "status": "Vulnerable", "fixed": None, "issues": []},
        {
            "name": "AVG-4",
            "packages": ["notinstalled"],
            "status": "Fixed",
            "fixed": "9-1",
            "issues": [],
        },
    ]
    installed = {"clamav": "1.4.2-1", "openssl": "3.5.0-1", "pam": "1.7.0-2"}
    issues = uc.known_issues(groups, installed)
    assert [i["package"] for i in issues] == ["clamav"]
    assert issues[0]["fixed"] == "1.4.3-1"
    assert issues[0]["issues"] == ["CVE-2025-20260"]


def test_summarise_states() -> None:
    old = NOW - timedelta(days=12)
    recent = NOW - timedelta(days=2)
    kernel = [{"name": "linux", "old": "1", "new": "2", "group": "Kernel and firmware"}]
    plain = [{"name": "cowsay", "old": "1", "new": "2", "group": ""}]
    assert uc.summarise([], recent, [], NOW) == (
        "ok",
        "Everything is up to date. The last full update was 2 days ago.",
    )
    assert uc.summarise(plain, old, [], NOW)[0] == "info"
    assert uc.summarise(kernel, recent, [], NOW)[0] == "info"
    state, text = uc.summarise(kernel + plain, old, [], NOW)
    assert state == "warn"
    assert text == (
        "2 updates are waiting, 1 of them security-sensitive. The last full update was 12 days ago."
    )
    assert uc.summarise(None, None, [], NOW)[0] == "unknown"
    assert uc.summarise([], recent, [{"package": "clamav"}], NOW)[0] == "warn"


def test_assess_updates_without_pacman_is_unsupported(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(uc.shutil, "which", lambda _name: None)
    assert uc.assess_updates()["supported"] is False


def test_assess_updates_builds_and_caches(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.setattr(uc.shutil, "which", lambda name: f"/usr/bin/{name}")
    calls: list[str] = []

    def fake_pending() -> tuple[list[dict[str, str]], str]:
        calls.append("pending")
        return uc.parse_updates("linux 1-1 -> 2-1\n"), "checkupdates"

    monkeypatch.setattr(uc, "pending_updates", fake_pending)
    monkeypatch.setattr(uc, "load_tracker", lambda refresh=False: [])
    monkeypatch.setattr(uc, "installed_versions", lambda: {})
    first = uc.assess_updates(log=tmp_path / "none.log")
    assert first["pending"] == 1
    assert first["state"] == "warn"  # a kernel update and no record of a full update
    assert first["sensitive"][0]["name"] == "linux"
    assert first["cached"] is False
    second = uc.assess_updates(log=tmp_path / "none.log")
    assert second["cached"] is True
    assert calls == ["pending"]
    uc.assess_updates(refresh=True, log=tmp_path / "none.log")
    assert calls == ["pending", "pending"]
