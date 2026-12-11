"""systemctl list-unit-files adds no .service suffix: short names must be looked up whole."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from oyst_core.unit_files import list_argv, list_pattern, listed

# Real `systemctl list-unit-files --no-legend clamav-clamonacc.service` on Arch (clamav 1.5.5).
ARCH_ROW = "clamav-clamonacc.service disabled disabled\n"


@pytest.mark.parametrize(
    ("unit", "pattern"),
    [
        ("clamav-clamonacc", "clamav-clamonacc.service"),
        ("clamav-clamonacc.service", "clamav-clamonacc.service"),
        ("clamd@scan", "clamd@.service"),
        ("clamd@scan.service", "clamd@.service"),
        ("clamav-freshclam-once.timer", "clamav-freshclam-once.timer"),
        ("clamav-daemon.socket", "clamav-daemon.socket"),
    ],
)
def test_list_pattern(unit: str, pattern: str) -> None:
    assert list_pattern(unit) == pattern
    assert list_argv(unit)[-1] == pattern


def test_listed_matches_whole_first_column_only() -> None:
    assert listed(ARCH_ROW, "clamav-clamonacc")
    assert not listed("clamav-freshclam-once.timer enabled -\n", "clamav-freshclam")
    assert listed("clamd@.service indirect disabled\n", "clamd@scan")
    assert not listed("", "clamav-clamonacc")


def _fake_run(stdout: str):
    def run(argv, **_kw):
        # The bug: a bare name lists nothing, so the probe must ask for the .service name.
        hit = argv[-1].endswith(".service")
        return SimpleNamespace(returncode=0 if hit else 1, stdout=stdout if hit else "")

    return run


def test_root_probe_finds_arch_clamonacc_unit() -> None:
    from oyst_core.privileged import helper_harden_reprobe as rp

    with (
        patch.object(rp, "resolve_trusted_argv", side_effect=lambda a: a),
        patch.object(subprocess, "run", side_effect=_fake_run(ARCH_ROW)),
    ):
        assert rp.probe_clamonacc_unit() == "clamav-clamonacc"


def test_root_probe_finds_clamd_daemon_unit() -> None:
    from oyst_core.privileged import helper_harden_reprobe as rp

    rows = "clamav-daemon.service enabled disabled\n"
    with (
        patch.object(rp, "resolve_trusted_argv", side_effect=lambda a: a),
        patch.object(subprocess, "run", side_effect=_fake_run(rows)),
    ):
        assert rp.probe_clamd_unit() == "clamav-daemon"


def test_user_side_pack_and_services_agree() -> None:
    from oyst_core import services
    from oyst_core.packs import clamonacc

    run = _fake_run(ARCH_ROW)
    with (
        patch.object(clamonacc, "run_command", side_effect=run),
        patch.object(services, "run_command", side_effect=run),
    ):
        assert clamonacc.ClamonaccPack()._systemd_unit() == "clamav-clamonacc"
        assert services._clamonacc_systemd_unit() == "clamav-clamonacc"


def test_restart_flags_find_clamd_unit() -> None:
    from oyst_core.packs import clamd_ensure

    rows = "clamav-daemon.service enabled disabled\n"
    with patch.object(clamd_ensure, "run_command", side_effect=_fake_run(rows)):
        assert clamd_ensure._clamd_unit() == "clamav-daemon"
