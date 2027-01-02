"""Follow a scan whose ``job.start`` call lost its connection.

A scan is one long call: the answer comes when the scan ends. A whole-home scan can
outlast the connection's time limit, and a connection can drop for other reasons too.
The scan itself runs on in the server and is saved to history when it ends, so the
caller asks how the job is doing until it is over and then reads the saved result,
instead of reporting a failure for a scan that is still running.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

POLL_SEC = 2.0
# Unanswered status calls in a row before giving up (the server is gone).
MAX_MISSES = 5


class RpcSendError(RuntimeError):
    """The request was sent but no answer came back (time limit, dropped connection)."""


def wait_for_scan(
    job_id: str,
    job_status: Callable[[], dict[str, Any]],
    history_get: Callable[[str], dict[str, Any]],
    *,
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any] | None:
    """The saved result of scan ``job_id`` once it is over; None when there is none."""
    misses = 0
    while True:
        try:
            status = job_status()
        except RuntimeError:
            misses += 1
            if misses >= MAX_MISSES:
                return None
            sleep(POLL_SEC)
            continue
        misses = 0
        if not (status.get("active") and status.get("job_id") == job_id):
            break
        sleep(POLL_SEC)
    try:
        scan = history_get(job_id)
    except RuntimeError:
        return None
    return scan if scan.get("job_id") == job_id else None


def recovered_result(scan: dict[str, Any]) -> dict[str, Any]:
    """The shape ``job.start`` answers with, built from a saved scan."""
    findings = scan.get("findings") or []
    handled = any(isinstance(f, dict) and f.get("quarantined") for f in findings)
    code = 0 if scan.get("clean") and not handled else 1
    if scan.get("state") == "cancelled" or (scan.get("pack_errors") and not findings):
        code = 2
    return {"scan": scan, "exit_code": code}


__all__ = ["RpcSendError", "recovered_result", "wait_for_scan"]
