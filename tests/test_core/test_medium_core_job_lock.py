"""Regression: job lock acquire/release/heartbeat races (AUDIT medium)."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta
from pathlib import Path

from oyst_core.events import EventLog


def _set(events: EventLog, **cols: str) -> None:
    sets = ", ".join(f"{k} = ?" for k in cols)
    with events._connect() as conn:
        conn.execute(f"UPDATE job_lock SET {sets} WHERE id = 1", tuple(cols.values()))


def test_concurrent_acquire_only_one_wins(tmp_path: Path) -> None:
    db = tmp_path / "events.db"
    EventLog(db_path=db)
    barrier = threading.Barrier(8)
    wins: list[str] = []

    def _go(i: int) -> None:
        ev = EventLog(db_path=db)
        barrier.wait()
        if ev.acquire_job_lock(f"job-{i}"):
            wins.append(f"job-{i}")

    threads = [threading.Thread(target=_go, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1
    assert EventLog(db_path=db).active_job() == wins[0]


def test_acquire_does_not_reset_cancel_when_lock_held(tmp_path: Path) -> None:
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("a")
    assert events.request_cancel("a")
    assert not events.acquire_job_lock("b")
    assert events.cancel_requested()


def test_release_by_non_owner_keeps_cancel_flag(tmp_path: Path) -> None:
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("owner")
    assert events.request_cancel("owner")
    events.release_job_lock("someone-else")
    assert events.active_job() == "owner"
    assert events.cancel_requested()


def test_long_running_job_with_fresh_heartbeat_not_stale(tmp_path: Path) -> None:
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("long")
    _set(events, started_at=(datetime.now() - timedelta(hours=3)).isoformat())
    events.set_job_progress("long", pack="clamav", message="Running", percent=10)
    assert events.active_job() == "long"
    assert events.touch_job_heartbeat("long")
    assert not events.touch_job_heartbeat("other")


def test_missing_heartbeat_clears_lock(tmp_path: Path) -> None:
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("dead")
    _set(events, heartbeat_at=(datetime.now() - timedelta(minutes=11)).isoformat())
    assert events.clear_stale_job_lock() == "dead"
    assert events.active_job() is None
    assert events.acquire_job_lock("next")


def test_heartbeat_thread_refreshes_lock(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from oyst_core import orchestrator_helpers as oh
    from oyst_core.orchestrator import JobOrchestrator

    monkeypatch.setattr(oh, "JOB_HEARTBEAT_INTERVAL_SEC", 0.02)
    events = EventLog(db_path=tmp_path / "events.db")
    orch = JobOrchestrator(events=events)
    assert events.acquire_job_lock("hb")
    old = (datetime.now() - timedelta(minutes=30)).isoformat()
    orch._ensure_job_heartbeat("hb")
    _set(events, heartbeat_at=old)
    deadline = datetime.now() + timedelta(seconds=3)
    while datetime.now() < deadline:
        with events._connect() as conn:
            beat = conn.execute("SELECT heartbeat_at FROM job_lock").fetchone()[0]
        if beat != old:
            break
    assert beat != old
    events.release_job_lock("hb")


# --- lock owner: reboot / dead worker frees the lock at once ----------------------------


def test_lock_from_before_a_reboot_is_freed_at_once(tmp_path: Path) -> None:
    """2026-12-06: a scan cut off by a reboot kept refusing new scans for 10 minutes."""
    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("before-reboot")
    from oyst_core import events_jobs

    token = events_jobs.owner_token().split("|")
    token[0] = "00000000-0000-0000-0000-000000000000"
    _set(events, owner="|".join(token))
    assert events.acquire_job_lock("after-reboot")
    assert events.active_job() == "after-reboot"


def test_lock_of_a_dead_process_is_freed_at_once(tmp_path: Path) -> None:
    import subprocess
    import sys

    from oyst_core import events_jobs

    events = EventLog(db_path=tmp_path / "events.db")
    proc = subprocess.Popen([sys.executable, "-c", "pass"])  # noqa: S603
    started = events_jobs._start_time(proc.pid)
    proc.wait()
    boot, ns, _pid, _st = events_jobs.owner_token().split("|")
    assert events.acquire_job_lock("crashed")
    _set(events, owner=f"{boot}|{ns}|{proc.pid}|{started}")
    assert events.active_job() is None


def test_live_owner_and_unknown_owner_keep_the_lock(tmp_path: Path) -> None:
    from oyst_core import events_jobs

    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("live")
    assert events.active_job() == "live"  # this process owns it
    boot = events_jobs.owner_token().split("|")[0]
    for token in ("", "garbage", f"{boot}|pid:[1]|1|1"):  # old rows, another sandbox
        _set(events, owner=token)
        assert events.active_job() == "live"


def test_ownerless_lock_older_than_boot_is_freed(tmp_path: Path) -> None:
    """Rows written before the owner column (0.15.0 and older) still clear after a reboot."""
    from unittest.mock import patch

    from oyst_core import events_jobs

    events = EventLog(db_path=tmp_path / "events.db")
    assert events.acquire_job_lock("old")
    _set(events, owner="")
    assert events.active_job() == "old"
    with patch.object(events_jobs, "booted_at", return_value=datetime.now() + timedelta(seconds=5)):
        assert events.active_job() is None
