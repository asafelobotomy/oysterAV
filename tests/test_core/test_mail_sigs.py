"""Mail-filter signatures stay out of file scans; caches stay out of maldet scans."""

from __future__ import annotations

import re
from pathlib import Path
from unittest.mock import patch

import pytest

from oyst_core.mail_sigs import (
    MAIL_ONLY_SANESECURITY,
    drop_mail_only,
    is_mail_only,
    remove_mail_only_files,
)
from oyst_core.models import Finding
from oyst_core.packs.fangfrisch import FangfrischPack
from oyst_core.virusevent import ENV_FILENAME, ENV_VIRUSNAME, handle_virusevent

# Names from solon64's 2026-12-12 home scan, all harmless files.
MAIL_HITS = [
    "Sanesecurity.Foxhole.Zip_SFN1.UNOFFICIAL",
    "Sanesecurity.Foxhole.Zip_fs198.UNOFFICIAL",
    "Porcupine.Phishing.52261.UNOFFICIAL",
    "Sanesecurity.Phishing.Fake.31740.UNOFFICIAL",
    "Sanesecurity.Junk.12345.UNOFFICIAL",
]
REAL_HITS = [
    "Win.Test.EICAR_HDB-1",
    "Sanesecurity.Badmacro.Doc.123.UNOFFICIAL",
    "{HEX}php.inject.generic.565",
    "Porcupin.Trojan",  # not the Porcupine family
    None,
]


@pytest.mark.parametrize("name", MAIL_HITS)
def test_mail_rules_are_recognised(name: str) -> None:
    assert is_mail_only(name)


@pytest.mark.parametrize("name", REAL_HITS)
def test_real_threats_are_kept(name: str | None) -> None:
    assert not is_mail_only(name)


def test_drop_mail_only_keeps_real_findings() -> None:
    findings = [
        Finding(pack="clamav", path="/h/.cache/sccache/0/a", threat_name=MAIL_HITS[0]),
        Finding(pack="clamav", path="/h/Downloads/x.exe", threat_name="Win.Trojan.Agent-1"),
    ]
    kept = drop_mail_only(findings)
    assert [f.path for f in kept] == ["/h/Downloads/x.exe"]


def test_fangfrisch_conf_disables_mail_files(tmp_path: Path) -> None:
    text = FangfrischPack()._render_config(tmp_path, ["sanesecurity", "interserver"])
    sane = text.split("[sanesecurity]", 1)[1].split("[interserver]", 1)[0]
    for stem in MAIL_ONLY_SANESECURITY:
        assert f"url_{stem} = disabled" in sane
    assert "disabled" not in text.split("[interserver]", 1)[1]
    # File rules (macro malware, hashes) stay on: fangfrisch's own defaults are untouched.
    assert "url_badmacro" not in text and "url_malwarehash" not in text


def test_old_mail_files_are_removed(tmp_path: Path) -> None:
    (tmp_path / "foxhole_filename.cdb").write_text("x", encoding="utf-8")
    (tmp_path / "phish.ndb").write_text("x", encoding="utf-8")
    (tmp_path / "badmacro.ndb").write_text("x", encoding="utf-8")
    (tmp_path / "main.cvd").write_text("x", encoding="utf-8")
    assert remove_mail_only_files(tmp_path) == ["foxhole_filename.cdb", "phish.ndb"]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["badmacro.ndb", "main.cvd"]
    assert remove_mail_only_files(tmp_path / "missing") == []


def test_realtime_mail_rule_is_not_quarantined(tmp_path: Path) -> None:
    victim = tmp_path / "list.txt"
    victim.write_text("phishing urls", encoding="utf-8")
    env = {ENV_FILENAME: str(victim), ENV_VIRUSNAME: MAIL_HITS[2]}
    with (
        patch("oyst_core.virusevent.is_allowed", return_value=False),
        patch("oyst_core.virusevent.SecurityAudit"),
        patch("oyst_core.virusevent.QuarantineVault") as vault_cls,
        patch("oyst_core.virusevent.alerts.add") as notify,
    ):
        result = handle_virusevent(env=env, quarantine=True)
    assert result["mail_rule"] is True
    vault_cls.assert_not_called()
    notify.assert_not_called()
    assert victim.exists()


def test_maldet_regex_skips_what_clamav_skips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    from oyst_core.scan_excludes import maldet_exclude_regex

    rx = maldet_exclude_regex()
    home = str(Path.home())
    skipped = [
        f"{home}/.cache/sccache/0/f/0f9b",
        f"{home}/.cargo/registry/src/index/cfb-0.14.0/tests/loop_in_alloc",
        f"{home}/Projects/app/node_modules/x/y.js",
        f"{home}/Projects/app/target/debug/app",
    ]
    scanned = [
        f"{home}/Downloads/setup.exe",
        f"{home}/.cargo/registryX/a",
        f"{home}/Projects/app/src/main.rs",
        f"{home}/.cache/sccache-notes.txt",
    ]
    for path in skipped:
        assert re.fullmatch(rx, path), path
    for path in scanned:
        assert not re.fullmatch(rx, path), path


def test_maldet_scan_passes_exclude_regex(monkeypatch: pytest.MonkeyPatch) -> None:
    from oyst_core.packs import maldet as maldet_mod
    from oyst_core.privileged.runner import CommandResult

    seen: list[list[str]] = []

    def fake_run(argv: list[str], **_: object) -> CommandResult:
        seen.append(argv)
        return CommandResult(0, "", "")

    pack = maldet_mod.MaldetPack()
    monkeypatch.setattr(pack, "_binary", lambda: "/usr/local/sbin/maldet")
    monkeypatch.setattr(maldet_mod, "run_command", fake_run)
    monkeypatch.setattr(maldet_mod, "maldet_exclude_regex", lambda: "(/h/\\.cache/sccache(/.*)?)")
    pack.scan("/h")
    assert seen == [["/usr/local/sbin/maldet", "-x", "(/h/\\.cache/sccache(/.*)?)", "-a", "/h"]]
