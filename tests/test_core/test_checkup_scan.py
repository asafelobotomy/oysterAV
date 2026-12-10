"""The check-up's virus scan copies running programs out of /proc and never drops a problem."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from oyst_core import checkup_scan
from oyst_core.models import Finding, FindingSeverity, PartialScanError


def _finding(path: str) -> Finding:
    return Finding(pack="clamav", path=path, threat_name="Eicar", severity=FindingSeverity.HIGH)


def test_proc_programs_are_copied_and_named_back(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    seen: list[list[str]] = []

    def fake_scan(self, paths, profile):
        seen.append(list(paths))
        copies = [p for p in paths if "/checkup/" in p]
        assert all(Path(p).stat().st_size > 0 for p in copies)
        return [_finding(copies[0])]

    with patch("oyst_core.packs.clamav.ClamAVPack.scan_paths", fake_scan):
        hits, problems = checkup_scan.scan(
            ["/proc/self/exe", "/usr/bin/true"], {"/proc/self/exe": "python (process 1)"}
        )
    assert hits == {"python (process 1)": "Eicar"}
    assert problems == []
    assert "/usr/bin/true" in seen[0]
    # The private copies are gone afterwards.
    assert not any((tmp_path / ".local/share/oysterav/checkup").iterdir())


def test_unreadable_and_partial_are_reported(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))

    def partial(self, paths, profile):
        raise PartialScanError("1 couldn't be scanned", [_finding("/home/me/a")])

    with patch("oyst_core.packs.clamav.ClamAVPack.scan_paths", partial):
        hits, problems = checkup_scan.scan(["/proc/999999999/exe", "/home/me/a"])
    assert hits == {"/home/me/a": "Eicar"}
    assert any("/proc/999999999/exe" in p for p in problems)
    assert any("couldn't be scanned" in p for p in problems)


def test_too_big_is_not_fully_scanned(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(checkup_scan, "MAX_COPY", 10)
    src = tmp_path / "big"
    src.write_bytes(b"x" * 100)
    copy, problem = checkup_scan._copy_proc(str(src), tmp_path, 0)
    assert copy is None and "not fully scanned" in problem


def test_nothing_to_scan() -> None:
    assert checkup_scan.scan([]) == ({}, [])
