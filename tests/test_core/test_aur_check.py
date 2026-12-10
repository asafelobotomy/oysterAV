"""AUR malware check: campaign lists, build dates from pacman.log, IOCs, prompt shadows, npm."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from unittest.mock import patch

from oyst_core import aur_check, aur_online, checkup_rows
from oyst_core.aur_check import Hit


def _log(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_campaign_data_is_well_formed() -> None:
    doc = aur_check.campaigns()
    ids = {c["id"] for c in doc["campaigns"]}
    assert {"aur-2026-06", "aur-2025-07"} <= ids
    for camp in doc["campaigns"]:
        assert len(camp["window"]) == 2 and camp["packages"]
    assert (
        "librewolf-fix-bin"
        in next(c for c in doc["campaigns"] if c["id"] == "aur-2025-07")["packages"]
    )
    assert all(len(i["sha256"]) == 64 for i in doc["ioc_files"])


def test_build_dates_reads_rotations(tmp_path: Path) -> None:
    log = _log(
        tmp_path / "pacman.log",
        ["[2025-07-18T10:00:00+0100] [ALPM] installed librewolf-fix-bin (1.0-1)"],
    )
    with gzip.open(tmp_path / "pacman.log.1.gz", "wt") as fh:
        fh.write("[2024-01-02T10:00:00+0000] [ALPM] upgraded firefox-patch-bin (1 -> 2)\n")
    got = aur_check.build_dates({"librewolf-fix-bin", "firefox-patch-bin"}, log)
    assert str(got["librewolf-fix-bin"][0]) == "2025-07-18"
    assert str(got["firefox-patch-bin"][0]) == "2024-01-02"


def test_package_hits_inside_outside_and_unknown(tmp_path: Path) -> None:
    log = _log(
        tmp_path / "pacman.log",
        [
            "[2025-07-18T10:00:00+0000] [ALPM] installed librewolf-fix-bin (1.0-1)",
            "[2024-03-01T10:00:00+0000] [ALPM] installed firefox-patch-bin (1.0-1)",
        ],
    )
    foreign = {"librewolf-fix-bin", "firefox-patch-bin", "zen-browser-patched-bin", "paru"}
    hits = {h.title: h for h in aur_check.package_hits(foreign, log)}
    assert set(hits) == {"librewolf-fix-bin", "firefox-patch-bin", "zen-browser-patched-bin"}
    assert hits["librewolf-fix-bin"].state == "warn"
    assert (
        hits["firefox-patch-bin"].state == "info" and "outside" in hits["firefox-patch-bin"].detail
    )
    assert "doesn't say" in hits["zen-browser-patched-bin"].detail


def test_ioc_and_prompt_shadow(tmp_path: Path) -> None:
    home = tmp_path / "home"
    fake = home / ".local/bin/sudo"
    fake.parent.mkdir(parents=True)
    fake.write_text("#!/bin/sh\n")
    assert aur_check.ioc_hits(home) == []  # same name, different file
    shadows = aur_check.prompt_shadows(home, path_env=f"{home}/.local/bin:/usr/bin")
    assert [h.title for h in shadows] == [str(fake)] and shadows[0].state == "warn"


def test_npm_bun_cache_and_index(tmp_path: Path) -> None:
    home = tmp_path / "home"
    (home / ".bun/install/cache/js-digest@1.0.2").mkdir(parents=True)
    idx = home / ".npm/_cacache/index-v5/aa/bb"
    idx.parent.mkdir(parents=True)
    idx.write_text('{"key":"make-fetch-happen:request-cache:https://r/lockfile-js/-/x.tgz"}\n')
    assert [h.title for h in aur_check.npm_hits(home)] == ["js-digest"]
    deep = [h.title for h in aur_check.npm_hits(home, deep=True)]
    assert deep == ["js-digest", "lockfile-js"]


def test_run_without_pacman(tmp_path: Path) -> None:
    with patch.object(aur_check, "foreign_packages", return_value=None):
        doc = aur_check.run(tmp_path)
    assert doc == {"foreign": [], "supported": False, "hits": []}


def test_online_judge_gone_orphan_and_new_maintainer() -> None:
    info = {"a": {"Name": "a", "Maintainer": "bob"}, "b": {"Name": "b", "Maintainer": None}}
    hits, state = aur_online.judge(["a", "b", "c"], info, {"a": "alice"})
    kinds = {h.id: h.state for h in hits}
    assert kinds == {"aur-owner-a": "warn", "aur-orphan-b": "info", "aur-gone-c": "info"}
    assert state["a"] == "bob"


def test_online_run_saves_state_and_reports_offline(tmp_path: Path) -> None:
    with (
        patch.object(aur_online, "state_path", return_value=tmp_path / "s.json"),
        patch.object(aur_online, "fetch", return_value={"a": {"Name": "a", "Maintainer": "x"}}),
    ):
        hits, problem = aur_online.run(["a"])
    assert hits == [] and problem == ""
    assert json.loads((tmp_path / "s.json").read_text()) == {"a": "x"}
    with patch.object(aur_online, "fetch", return_value=None):
        assert aur_online.run(["a"])[1].startswith("Couldn't reach")


def test_package_rows_adds_online_problem(tmp_path: Path) -> None:
    result = {"foreign": ["a"], "supported": True, "hits": [Hit("x", "x", "warn", "d")]}
    with (
        patch.object(aur_check, "run", return_value=result),
        patch.object(aur_online, "run", return_value=([], "offline")),
    ):
        rows, count = checkup_rows.package_rows(tmp_path, online=True)
    assert count == 1 and [r["state"] for r in rows] == ["warn", "info"]
    assert all(r["group"] == "packages" and r["action"] == "" for r in rows)
