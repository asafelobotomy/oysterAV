"""Opt-in YARA rules: Linux filter, private-rule dependencies, update staging, pack parsing."""

from __future__ import annotations

import io
import shutil
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from oyst_core import yara_rules
from oyst_core.models import ScanProfile
from oyst_core.packs.yara import YaraPack

RULES = """\
import "pe"

private rule ELF_Head { condition: uint32(0) == 0x464c457f }

rule Linux_Miner_X {
  meta: description = "xmrig miner for Linux"
  strings: $a = "xmrig-oyst-test-marker"
  condition: ELF_Head and $a
}

rule Win_Thing {
  strings: $a = "x"
  condition: uint16(0) == 0x5a4d and $a
}

rule Generic_Webpage { strings: $a = "html" condition: $a }
"""


def _zip(text: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("packages/core/yara-rules-core.yar", text)
    return buf.getvalue()


def test_split_filter_and_dependencies() -> None:
    imports, rules = yara_rules.split_rules(RULES)
    assert imports == 'import "pe"' and len(rules) == 4
    linux = [r for r in rules if yara_rules.is_linux(r)]
    assert [yara_rules.rule_name(r) for r in linux] == ["ELF_Head", "Linux_Miner_X"]
    kept = yara_rules.with_dependencies(linux[1:], rules)
    assert [yara_rules.rule_name(r) for r in kept] == ["ELF_Head", "Linux_Miner_X"]


def test_update_without_yara_installed(tmp_path: Path) -> None:
    with patch.object(yara_rules, "yara_binary", return_value=None):
        assert not yara_rules.update(lambda: b"")["ok"]


def test_update_keeps_old_rules_on_bad_download(tmp_path: Path) -> None:
    with (
        patch.object(yara_rules, "folder", return_value=tmp_path),
        patch.object(yara_rules, "compiled_path", return_value=tmp_path / "linux.yarc"),
        patch.object(yara_rules, "yara_binary", return_value="/usr/bin/yara"),
    ):
        (tmp_path / "linux.yarc").write_bytes(b"old")
        res = yara_rules.update(lambda: b"not a zip")
        assert not res["ok"] and (tmp_path / "linux.yarc").read_bytes() == b"old"


@pytest.mark.skipif(not shutil.which("yarac"), reason="yara not installed")
def test_update_compiles_and_pack_finds(tmp_path: Path) -> None:
    with (
        patch.object(yara_rules, "folder", return_value=tmp_path / "y"),
        patch.object(yara_rules, "compiled_path", return_value=tmp_path / "y/linux.yarc"),
    ):
        res = yara_rules.update(lambda: _zip(RULES))
        assert res["ok"] and res["rules"] == 2, res
        assert yara_rules.status()["rules"] == 2
        bad = tmp_path / "bad"
        bad.write_bytes(b"\x7fELF" + b"\0" * 60 + b"xmrig-oyst-test-marker")
        (tmp_path / "good").write_bytes(b"\x7fELF" + b"\0" * 60)
        found = YaraPack().scan_paths([str(tmp_path / "bad"), str(tmp_path / "good")])
        assert [(f.path, f.threat_name) for f in found] == [(str(bad), "YARA.Linux_Miner_X")]
        listed = YaraPack().scan_list([str(bad), str(tmp_path / "good")])
        assert [f.path for f in listed] == [str(bad)]


def test_pack_parse() -> None:
    out = "Linux_Miner_X /home/me/a b\nwarning: whatever\n"
    (f,) = YaraPack().parse(out)
    assert f.path == "/home/me/a b" and f.threat_name == "YARA.Linux_Miner_X"


def test_orchestrator_adds_yara_only_when_on() -> None:
    from oyst_core import orchestrator

    job = orchestrator.JobOrchestrator.__new__(orchestrator.JobOrchestrator)
    with patch.object(orchestrator, "_yara_on", return_value=True):
        assert "yara" in job._resolve_packs(ScanProfile.QUICK, None)
        assert job._resolve_packs(ScanProfile.QUICK, ["clamav"]) == ["clamav"]
    with patch.object(orchestrator, "_yara_on", return_value=False):
        assert "yara" not in job._resolve_packs(ScanProfile.FULL, None)
