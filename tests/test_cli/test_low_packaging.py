"""Low-severity packaging audit fixes: version sync, metainfo, helpers."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "packaging"


def _sync_version() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "sync_version", ROOT / "scripts" / "sync_version.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sv = _sync_version()


def test_metainfo_date_kept_when_version_unchanged() -> None:
    text = '<release version="0.2.2" date="2026-07-27"/>'
    assert sv._replace_metainfo("0.2.2", text, today="2030-01-01") == text
    bumped = sv._replace_metainfo("0.2.3", text, today="2030-01-01")
    assert bumped == '<release version="0.2.3" date="2030-01-01"/>'


def test_sync_version_check_passes_and_covers_distro_files(
    capsys: pytest.CaptureFixture[str],
) -> None:
    found = sv.current_versions()
    for key in (
        "packaging/arch/PKGBUILD",
        "packaging/arch/.SRCINFO",
        "packaging/oysterav/io.github.asafelobotomy.OysterAV.metainfo.xml",
    ):
        assert key in found
    # Not strict: a release bump carries sha256sums=SKIP until its tag exists
    # (the hash of the tag archive cannot be known beforehand).
    sv.check(sv.read_version())
    assert "in sync" in capsys.readouterr().out


def test_check_fails_on_skip_sha_when_strict(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    pkgbuild = tmp_path / "PKGBUILD"
    pkgbuild.write_text("pkgver=0.2.2\nsha256sums=('SKIP')\n", encoding="utf-8")
    monkeypatch.setattr(sv, "PKGBUILD", pkgbuild)
    monkeypatch.setattr(sv, "current_versions", lambda: {})
    with pytest.raises(SystemExit, match="SKIP"):
        sv.check("0.2.2", strict_sha256=True)
    monkeypatch.setattr(sv, "_tag_exists", lambda _v: True)
    monkeypatch.setattr(sv, "_head_is_tag", lambda _v: False)
    with pytest.raises(SystemExit, match="SKIP"):
        sv.check("0.2.2")  # commit after the tag: hash should be pinned
    monkeypatch.setattr(sv, "_head_is_tag", lambda _v: True)
    sv.check("0.2.2")  # release build of the tag commit itself: note only
    with pytest.raises(SystemExit, match="SKIP"):
        sv.check("0.2.2", strict_sha256=True)
    monkeypatch.setattr(sv, "_tag_exists", lambda _v: False)
    monkeypatch.setattr(sv, "_head_is_tag", lambda _v: False)
    sv.check("0.2.2")  # pre-tag release prep: note only


def test_head_is_tag_uses_git(monkeypatch: pytest.MonkeyPatch) -> None:
    revs = {"refs/tags/v9.9.9^{commit}": "abc", "HEAD": "abc"}
    monkeypatch.setattr(sv, "_git_rev", revs.get)
    assert sv._tag_exists("9.9.9") and sv._head_is_tag("9.9.9")
    assert not sv._skip_is_stale("9.9.9")
    revs["HEAD"] = "def"
    assert sv._skip_is_stale("9.9.9")
    assert not sv._tag_exists("1.0.0") and not sv._skip_is_stale("1.0.0")


def test_metainfo_has_no_invalid_oars_ids() -> None:
    meta = PKG / "oysterav" / "io.github.asafelobotomy.OysterAV.metainfo.xml"
    text = meta.read_text(encoding="utf-8")
    assert "network-internet" not in text and "system-access" not in text
    tool = shutil.which("appstreamcli")
    if tool:
        proc = subprocess.run(
            [tool, "validate", "--no-net", str(meta)], capture_output=True, text=True
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr


def test_helper_shebangs_are_isolated() -> None:
    for path in (
        PKG / "arch" / "PKGBUILD.in",
        PKG / "arch" / "PKGBUILD",
    ):
        text = path.read_text(encoding="utf-8")
        assert "#!/usr/bin/python3 -I" in text, path
        assert "#!/usr/bin/env python3" not in text, path
