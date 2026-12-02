"""`oysterav PATH...` (Dolphin's "Scan with oysterAV"): the Scan tab scans exactly those paths."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

gi = pytest.importorskip("gi", reason="PyGObject (gi) not installed", exc_type=ImportError)

try:
    gi.require_version("Gtk", "4.0")
    gi.require_version("Adw", "1")
except ValueError:  # pragma: no cover — typelibs missing
    pytest.skip("GTK4 / libadwaita typelibs not installed", allow_module_level=True)

from oyst_core.models import ScanProfile  # noqa: E402
from oysterav.gui.widgets import scan_path_ui  # noqa: E402
from oysterav.gui.widgets.scan_const import SCAN_PROFILES  # noqa: E402


class _Row:
    def __init__(self, selected: int = 0) -> None:
        self.selected = selected

    def get_selected(self) -> int:
        return self.selected

    def set_selected(self, idx: int) -> None:
        self.selected = idx


class _Label:
    def __init__(self) -> None:
        self.text = ""

    def set_text(self, text: str) -> None:
        self.text = text


def _page(profile: ScanProfile = ScanProfile.QUICK) -> Any:
    page = SimpleNamespace(
        path_row=_Row(),
        profile_row=_Row(SCAN_PROFILES.index(profile)),
        path_label=_Label(),
        clear_path_btn=SimpleNamespace(set_visible=lambda _v: None),
        _custom_path=None,
        _custom_paths=[],
    )
    page._profile = lambda: SCAN_PROFILES[page.profile_row.get_selected()]
    page._profile_value = lambda: str(page._profile().value)
    page._is_integrity = lambda: page._profile() is ScanProfile.INTEGRITY
    return page


def test_use_paths_scans_every_path_handed_over() -> None:
    page = _page()
    scan_path_ui.use_paths(page, ["/home/u/Downloads/a.zip", "/home/u/Downloads/b"])
    assert page.path_row.get_selected() == 3
    assert scan_path_ui.resolved_paths(page) == ["/home/u/Downloads/a.zip", "/home/u/Downloads/b"]
    assert "a.zip" in page.path_label.text and "/b" in page.path_label.text


def test_rootkit_check_gives_way_to_quick() -> None:
    page = _page(ScanProfile.INTEGRITY)
    scan_path_ui.use_paths(page, ["/tmp/x"])
    assert page._profile() is ScanProfile.QUICK
    assert scan_path_ui.resolved_paths(page) == ["/tmp/x"]


def test_clear_choice_forgets_the_handed_over_paths() -> None:
    page = _page()
    scan_path_ui.use_paths(page, ["/a", "/b"])
    scan_path_ui.on_clear_path(page)
    assert page._custom_paths == []
    assert page.path_row.get_selected() == 0
