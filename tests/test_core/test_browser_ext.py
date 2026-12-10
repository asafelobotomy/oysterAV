"""Browser extensions: side-loaded, unsigned or unpacked ones warn; every-site access is a note."""

from __future__ import annotations

import json
from pathlib import Path

from oyst_core import browser_ext, checkup_rows


def _put(path: Path, doc: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    addons = [
        {
            "id": "ok@x",
            "type": "extension",
            "location": "app-profile",
            "signedState": 2,
            "defaultLocale": {"name": "Fine"},
        },
        {
            "id": "side@x",
            "type": "extension",
            "location": "app-profile",
            "foreignInstall": True,
            "signedState": 2,
            "defaultLocale": {"name": "Sideloaded"},
        },
        {
            "id": "wide@x",
            "type": "extension",
            "location": "app-profile",
            "signedState": 2,
            "userPermissions": {"origins": ["<all_urls>"]},
            "defaultLocale": {"name": "Wide"},
        },
        {"id": "sys@x", "type": "extension", "location": "app-system-defaults"},
        {"id": "theme@x", "type": "theme", "location": "app-profile"},
    ]
    _put(home / ".mozilla/firefox/abc.default/extensions.json", {"addons": addons})
    settings = {
        "aaa": {"location": 1, "from_webstore": True, "manifest": {"name": "Store one"}},
        "bbb": {"location": 4, "path": "/tmp/x", "manifest": {"name": "Dev one"}},
        "ccc": {"location": 6, "manifest": {"name": "Pushed", "host_permissions": ["*://*/*"]}},
        "ddd": {"location": 5, "manifest": {"name": "Component"}},
        "eee": {"location": 1, "from_webstore": True, "manifest": {"name": "T", "theme": {}}},
    }
    _put(home / ".config/chromium/Default/Preferences", {"extensions": {"settings": settings}})
    return home


def test_scan_firefox_and_chromium(tmp_path: Path) -> None:
    exts = {e.name: e for e in browser_ext.scan(_home(tmp_path))}
    assert set(exts) == {"Fine", "Sideloaded", "Wide", "Store one", "Dev one", "Pushed"}
    assert exts["Fine"].state == "ok" and exts["Store one"].state == "ok"
    assert exts["Sideloaded"].state == "warn" and exts["Dev one"].state == "warn"
    assert exts["Wide"].state == "info"
    assert exts["Pushed"].state == "warn" and len(exts["Pushed"].reasons) == 2
    assert exts["Fine"].browser == "Mozilla" and exts["Dev one"].browser == "Chromium"


def test_chromium_manifest_from_extensions_folder(tmp_path: Path) -> None:
    profile = tmp_path / "p"
    _put(profile / "Secure Preferences", {"extensions": {"settings": {"zzz": {"location": 8}}}})
    _put(profile / "Extensions/zzz/1.0_0/manifest.json", {"name": "__MSG_x__"})
    (ext,) = browser_ext.chromium(profile, "Brave")
    assert ext.name == "zzz" and ext.state == "warn"


def test_browser_rows_lists_warn_first(tmp_path: Path) -> None:
    rows, total = checkup_rows.browser_rows(_home(tmp_path))
    assert total == 6 and len(rows) == 4
    assert [r["state"] for r in rows][:3] == ["warn"] * 3 and rows[-1]["state"] == "info"


def test_broken_files_are_ignored(tmp_path: Path) -> None:
    home = tmp_path / "home"
    bad = home / ".mozilla/firefox/x/extensions.json"
    bad.parent.mkdir(parents=True)
    bad.write_text("{not json")
    assert browser_ext.scan(home) == []
