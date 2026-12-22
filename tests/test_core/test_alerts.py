"""Alerts: told once, with the right choices, and closed when there is nothing left to decide."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from oyst_core import alert_actions, alerts, alerts_show, system_paths
from oyst_core.privileged import root_alerts


@pytest.fixture(autouse=True)
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def _file(home: Path, name: str) -> str:
    path = home / name
    path.write_text("x", encoding="utf-8")
    os.utime(path)
    return str(path)


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    out: list[list[str]] = []
    monkeypatch.setattr(alerts_show.shutil, "which", lambda _name: "/usr/bin/notify-send")
    monkeypatch.setattr(alerts_show, "_can_click", lambda: True)
    monkeypatch.setattr(alerts_show, "_send", lambda argv, _id, actions: out.append(argv) or True)
    return out


def test_each_alert_is_told_once(home: Path, sent: list[list[str]]) -> None:
    alerts.add([alerts.make(alerts.QUARANTINED, path="/h/<b>.exe", threat="T", entry=1)])
    assert alerts_show.show() == {"ok": True, "shown": 1}
    assert alerts_show.show()["shown"] == 0
    assert any(a.startswith("--action=undo=") for a in sent[0])
    assert "--urgency=critical" in sent[0] and "Threat removed: <b>.exe" in sent[0]


def test_many_of_a_kind_are_one_notification(home: Path, sent: list[list[str]]) -> None:
    rows = [alerts.make(alerts.HELD, path=_file(home, f"f{n}"), threat="T") for n in range(5)]
    alerts.add(rows)
    assert alerts_show.show()["shown"] == 5
    assert len(sent) == 1 and "5 files need your choice" in sent[0]
    assert "--action=quarantine-all=Quarantine all" in sent[0]


def test_without_a_desktop_they_wait(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(alerts_show.shutil, "which", lambda _name: "/usr/bin/notify-send")
    monkeypatch.setattr(alerts_show, "_can_click", lambda: True)
    monkeypatch.setattr(alerts_show, "_send", lambda *_a, **_k: False)
    alerts.add([alerts.make(alerts.QUARANTINED, path="/h/a", threat="T", entry=1)])
    assert alerts_show.show()["ok"] is False
    assert len(alerts_show.pending()) == 1


def test_an_alert_closes_when_its_file_is_gone_or_changed(home: Path) -> None:
    path = _file(home, "odd.doc")
    row = alerts.make(alerts.SUSPICIOUS, path=path, threat="T")
    alerts.add([row])
    assert alerts.listing()[0]["open"]
    row["at"] = (datetime.now() - timedelta(hours=1)).isoformat(timespec="seconds")
    (home / ".local/share/oysterav/alerts.json").write_text(json.dumps([row]), encoding="utf-8")
    assert not alerts.listing()[0]["open"], "written to since"
    os.unlink(path)
    assert not alerts.listing()[0]["open"]


def test_root_tells_only_the_person_it_concerns(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(root_alerts.os, "chown", lambda *_a, **_k: None)
    row = alerts.make(alerts.QUARANTINED, path="/home/al/x", threat="T", entry=2)
    root_alerts.tell([row], 1234)
    mine = system_paths.ALERTS_DIR / "1234.json"
    assert mine.stat().st_mode & 0o777 == 0o600
    assert alerts.listing() == [], "someone else's"
    monkeypatch.setattr(alerts.os, "getuid", lambda: 1234)
    assert [r["path"] for r in alerts.listing()] == ["/home/al/x"]
    root_alerts.tell_check("weekly integrity check", ["/usr/bin/x was changed"])
    root_alerts.tell_check("weekly integrity check", [])
    assert (system_paths.ALERTS_DIR / "all.json").stat().st_mode & 0o777 == 0o644
    before = (system_paths.ALERTS_DIR / "all.json").stat().st_mtime_ns
    root_alerts.tell_check("weekly integrity check", ["/usr/bin/x was changed"])
    assert (system_paths.ALERTS_DIR / "all.json").stat().st_mtime_ns == before, "old news"


def test_what_a_click_does(home: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    vault = MagicMock()
    monkeypatch.setattr(alert_actions, "_vault", lambda: vault)
    path = _file(home, "a")
    gone = alerts.make(alerts.QUARANTINED, path="/h/b", threat="T", entry=7)
    held = alerts.make(alerts.HELD, path=path, threat="T", why="w")
    alerts.add([gone, held])
    vault.restore.side_effect = PermissionError("an administrator's password is needed for this")
    assert alert_actions.act("undo", gone["id"])["ok"] is False
    assert alerts.get(gone["id"])["done"] is False, "the choice stays"
    vault.restore.side_effect = None
    vault.restore.return_value = Path(_file(home, "b"))
    assert alert_actions.act("undo", gone["id"])["ok"]
    vault.restore.assert_called_with(7, allow_detected=True)  # back, but never approved too
    asked = [r for r in alerts.listing() if r.get("why") == alert_actions.PUT_BACK]
    assert len(asked) == 1 and asked[0]["kind"] == alerts.HELD and asked[0]["threat"] == "T"
    assert alert_actions.act("quarantine", held["id"])["ok"]
    assert vault.add.call_args.args == (path, "T")
    assert alert_actions.act("quarantine", held["id"])["ok"] is False, "once is enough"
    assert alert_actions.act("undo", "nope")["ok"] is False


def test_real_time_finds_get_the_same_buttons_as_a_scans(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core.finding_actions import plan_action, run_action
    from oyst_core.status_summary import build_summary

    vault = MagicMock()
    vault.add.return_value.model_dump.return_value = {"id": 1}
    monkeypatch.setattr("oyst_core.history_actions.open_vault", lambda _f: vault)
    paths = [_file(home, "a"), _file(home, "b")]
    alerts.add([alerts.make(alerts.HELD, path=p, threat="T", why="w") for p in paths])
    options: dict[str, Any] = {"signature_age_hours": 1.0, "checks": [], "setup_completed": True}
    summary = build_summary(**options)
    assert summary["state"] == "threat" and summary["open_threats"] == 2
    assert summary["notify_state"] == "threat", "no alert unit here: the desktop has to say it"
    monkeypatch.setattr("oyst_core.status_summary.tells_you", lambda: True)
    assert build_summary(**options)["notify_state"] == "warning", "only: no scan has run yet"
    assert len(plan_action("quarantine", "threats")["changes"]) == 2
    done = run_action("quarantine", "threats")
    assert done["ok"] and done["handled"] == 2
    assert build_summary(**options)["to_handle"] == []


def test_the_summary_lists_what_was_removed(home: Path) -> None:
    from oyst_core.finding_actions import plan_action
    from oyst_core.status_summary import recent_actions

    row = alerts.make(alerts.QUARANTINED, path="/h/b", threat="T", entry=7, source="scan")
    alerts.add([row])
    assert [r["entry"] for r in recent_actions(datetime.now())] == [7]
    assert plan_action("undo", row["id"])["would_refuse"] is False
    alerts.mark([row], done=True)
    assert recent_actions(datetime.now()) == []
    assert plan_action("undo", row["id"])["would_refuse"] is True


def test_an_alerts_button_settles_the_scans_finding_too(
    home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from oyst_core.events import EventLog
    from oyst_core.finding_actions import open_findings
    from oyst_core.finding_grade import grade_findings
    from oyst_core.models import Finding

    monkeypatch.setattr("oyst_core.quarantine_allow.approve_file", lambda *_a: None)
    monkeypatch.setattr("oyst_core.quarantine_guards.quarantine_refuse_reason", lambda _p: None)
    path = _file(home, "a")
    finding = Finding(pack="yara", path=path, threat_name="Rule_X")
    grade_findings([finding])
    assert finding.can_quarantine, "a YARA match is the person's choice, never oysterAV's"
    now = datetime.now().isoformat()
    scan = {"job_id": "j1", "profile": "quick", "paths": [path], "started_at": now}
    found = [finding.model_dump(mode="json")]
    EventLog().save_scan({**scan, "finished_at": now, "clean": False, "findings": found})
    assert [f["path"] for f in open_findings("j1")] == [path]
    row = alerts.make(alerts.SUSPICIOUS, path=path, threat="Rule_X")
    alerts.add([row])
    assert alert_actions.act("approve", row["id"])["ok"]
    assert open_findings("j1") == []
