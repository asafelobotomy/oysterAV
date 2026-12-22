"""Shared pytest fixtures and collection hooks."""

from __future__ import annotations

import pytest


def _gi_available() -> bool:
    """True when PyGObject imports and the GTK4/libadwaita typelibs exist."""
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
    except (ImportError, ValueError):
        return False
    return True


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "gui: test requires PyGObject (gi)")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if _gi_available():
        return
    skip_gi = pytest.mark.skip(reason="PyGObject (gi) not installed; uv sync --extra gui")
    for item in items:
        path = str(item.fspath)
        if "/test_gui/" in path or item.get_closest_marker("gui"):
            item.add_marker(skip_gi)


@pytest.fixture(autouse=True)
def _sandbox_signature_timer(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never write ~/.config/systemd/user units or call real `systemctl --user`.

    Bootstrap / config.set paths reconcile the full-mode signature timer; tests
    that exercise it re-patch these with their own fakes.
    """
    from oyst_core import signature_timer
    from oyst_core.privileged.runner import CommandResult

    unit_dir = tmp_path_factory.mktemp("systemd-user")
    monkeypatch.setattr(signature_timer, "_user_systemd_dir", lambda: unit_dir)
    monkeypatch.setattr(
        signature_timer, "_run_user_systemctl", lambda _args: CommandResult(0, "", "")
    )


@pytest.fixture(autouse=True)
def system_root(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch):
    """Point the root-owned paths at an empty temp tree: no test reads this machine's policy."""
    from oyst_core import system_paths

    root = tmp_path_factory.mktemp("system")
    state = root / "var"
    monkeypatch.setattr(system_paths, "STATE_DIR", state)
    monkeypatch.setattr(system_paths, "VAULT_DIR", state / "quarantine")
    monkeypatch.setattr(system_paths, "VAULT_STAMP", state / "vault.json")
    monkeypatch.setattr(system_paths, "ALLOWED_FILE", state / "allowed.json")
    monkeypatch.setattr(system_paths, "ALERTS_DIR", state / "alerts")
    monkeypatch.setattr(system_paths, "GUARD_STATE", state / "guard.json")
    monkeypatch.setattr(system_paths, "TAMPER_LOG", state / "tamper.jsonl")
    monkeypatch.setattr(system_paths, "POLICY_FILE", root / "etc" / "policy.toml")
    monkeypatch.setattr(system_paths, "SYSTEMD_DIR", root / "systemd")
    # A machine with oysterAV installed has the guard's units: tests must not see them.
    from oyst_core import protection

    monkeypatch.setattr(protection, "_UNIT_DIRS", ())
    from oyst_core.privileged import clamav_approved

    monkeypatch.setattr(clamav_approved, "DB_DIR", root / "no-clamav")
    return root


@pytest.fixture(autouse=True)
def _no_hauler(monkeypatch: pytest.MonkeyPatch) -> None:
    """Runtime downloads never go to a real Hauler in tests (oyst_core.runtime.hauler)."""
    monkeypatch.setenv("OYSTERAV_HAULER", "")
    # The scan engine never starts as a real systemd user unit in tests.
    monkeypatch.setenv("OYST_ENGINE_NO_SYSTEMD", "1")
