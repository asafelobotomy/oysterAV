"""The parts of ``oyst-helper vault`` that act on a threat nobody is there to confirm.

They need no password, so they prove their case first: root scans the file again and only takes
known malware. ``take-verified`` is for a scan whose user may not move the file, ``realtime`` for
the virus scanner's own account, which can neither read a private home folder nor reach the
person whose file it is. Everything they take can be put back by an administrator.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import tomllib
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from oyst_core import alerts, system_paths
from oyst_core.finding_grade import confirmed_name
from oyst_core.models import QuarantineEntry
from oyst_core.privileged.root_alerts import owner_of, tell
from oyst_core.privileged.scanner_read import chunks, scanner_stream
from oyst_core.privileged.tamper_log import caller_name, record
from oyst_core.privileged.vault_store import SystemVaultStore, read_allowed
from oyst_core.quarantine_guards import root_take_refuse_reason
from oyst_core.quarantine_meta import found_context
from oyst_core.quarantine_rescan import rescan_chunks
from oyst_core.threat_procs import stop_running
from oyst_core.threat_response import (
    BIG_FILE,
    HELD_CONTAINER,
    HELD_OFF,
    looks_like_a_container,
    named_like_a_container,
)

_MAX_CONFIG = 256 * 1024
SOURCE = "real-time protection"
SCANNER_ACCOUNTS = ("clamav", "clamscan")


class Hold(ValueError):
    """Known malware that is left in place on purpose; the text says why."""


class Allowed(ValueError):
    """The person approved this exact file."""


def wants_auto(uid: int | None) -> bool:
    """Whether this person lets oysterAV quarantine by itself: the policy, else their setting."""
    from oyst_core.policy import load_policy

    locked = load_policy().locked.get("quarantine.auto")
    if isinstance(locked, bool):
        return locked
    if uid is None:
        return True
    try:
        path = Path(pwd.getpwuid(uid).pw_dir) / ".config/oysterav/config.toml"
        euid = os.geteuid()
        os.seteuid(uid)  # read as them: never something only root could open
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        finally:
            os.seteuid(euid)
        try:
            text = os.read(fd, _MAX_CONFIG).decode("utf-8")
        finally:
            os.close(fd)
        return tomllib.loads(text).get("quarantine", {}).get("auto") is not False
    except (KeyError, OSError, ValueError, AttributeError):
        return True


def _unlink_same_file(path: str, seen: tuple[int, ...]) -> None:
    from oyst_core.quarantine import _open_dir_nofollow

    parent = _open_dir_nofollow(Path(path).parent)
    try:
        name = os.path.basename(path)
        now = os.stat(name, dir_fd=parent, follow_symlinks=False)
        if (now.st_dev, now.st_ino, now.st_mtime_ns, now.st_size) != seen:
            raise ValueError("the file changed while it was being quarantined")
        os.unlink(name, dir_fd=parent)
    finally:
        os.close(parent)


def _scanner_ids() -> tuple[int, int]:
    """The virus scanner's account, or root's own when there is none."""
    for name in SCANNER_ACCOUNTS:
        try:
            user = pwd.getpwnam(name)
            return user.pw_uid, user.pw_gid
        except KeyError:
            continue
    return 0, 0


def _take(store: SystemVaultStore, path: str, owner: int, found_by: str) -> dict[str, Any]:
    """Seal ``path`` into the vault, prove the sealed copy is known malware, then remove the file.

    Checking the copy, not the file, leaves no gap in which the file could be swapped.
    Raises Hold when it is a judgement call, ValueError when it can't or shouldn't be taken.
    """
    if refuse := root_take_refuse_reason(path):
        raise ValueError(refuse)
    if named_like_a_container(path):
        raise Hold(HELD_CONTAINER)
    context = json.dumps(found_context("clamav", "", found_by))
    with scanner_stream(path, *_scanner_ids()) as (seen, fd):
        if seen[3] > BIG_FILE:
            raise Hold(HELD_CONTAINER)
        taken = store.take_stream(
            fd, original=path, threat_name="", metadata=context, owner_uid=owner
        )
    entry_id = int(taken["id"])
    try:
        entry = store.get(entry_id)
        if entry is None:
            raise RuntimeError("quarantine entry vanished after add")
        sealed = store._contained_vault_path(entry.vault_path)
        if any(row.get("sha256") == entry.sha256 for row in read_allowed()):
            raise Allowed(path)
        if looks_like_a_container(next(iter(store._plain_chunks(entry, sealed)), b"")):
            raise Hold(HELD_CONTAINER)
        verdict = rescan_chunks(store.vault_dir, store._plain_chunks(entry, sealed))
        threat = str(verdict.get("threat") or "")
        if not verdict.get("checked"):
            raise ValueError(f"it could not be checked again as root ({verdict.get('note')})")
        if not confirmed_name(threat):
            raise ValueError("a second check did not confirm it as known malware")
        stopped = len(stop_running((seen[0], seen[1])))
        _unlink_same_file(path, seen)
    except BaseException:
        store.delete(entry_id, reason="left in place")
        raise
    with store._connect() as conn:
        conn.execute("UPDATE entries SET threat_name = ? WHERE id = ?", (threat, entry_id))
    entry = entry.model_copy(update={"threat_name": threat})
    return {"entry": entry.model_dump(mode="json"), "stopped": stopped, "threat": threat}


def take_verified(store: SystemVaultStore, path: str, uid: int) -> dict[str, Any]:
    """Quarantine a file its finder may not move, if root's own scan names known malware."""
    # The entry belongs to whoever's file it was, and they hear of it: one person's scan must
    # not make another person's file vanish without a word.
    try:
        owner = owner_of(path, os.lstat(path).st_uid)
    except OSError:
        owner = None
    done = _take(store, path, uid if owner is None else owner, "scan")
    if owner not in (None, uid):
        extra = {"entry": done["entry"]["id"], "stopped": done["stopped"]}
        with contextlib.suppress(OSError):
            tell(
                [alerts.make(alerts.QUARANTINED, path=path, threat=done["threat"], **extra)], owner
            )
    record("vault.take", f"oysterAV quarantined {path} ({done['threat']}) for {caller_name()}")
    return {"ok": True, **done}


def take_for(store: SystemVaultStore, path: str, threat: str, uid: int) -> QuarantineEntry:
    """Quarantine ``path`` because an administrator said so, whatever the scanners think."""
    context = json.dumps(found_context("", "", "you"))
    with scanner_stream(path, *_scanner_ids()) as (seen, fd):
        taken = store.take_stream(
            fd, original=path, threat_name=threat, metadata=context, owner_uid=uid
        )
    entry = store.get(int(taken["id"]))
    if entry is None:
        raise RuntimeError("quarantine entry vanished after add")
    try:
        stop_running((seen[0], seen[1]))
        _unlink_same_file(path, seen)
    except BaseException:
        store.delete(entry.id, reason="left in place")
        raise
    return entry


def sha_of(path: str) -> str:
    if not path.startswith("/") or os.path.realpath(path) != path:
        raise ValueError("give the file's real absolute path (no links)")
    hasher = hashlib.sha256()
    with scanner_stream(path, *_scanner_ids()) as (_seen, fd):
        for chunk in chunks(fd):
            hasher.update(chunk)
    return hasher.hexdigest()


@contextlib.contextmanager
def _one_at_a_time() -> Iterator[None]:
    """A blocked file is reported on every try to open it; one check at a time is enough."""
    fd = os.open(
        system_paths.STATE_DIR / "realtime.lock",
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def realtime(store: SystemVaultStore, path: str, threat: str) -> dict[str, Any]:
    """Real-time protection blocked ``path``: deal with it and tell its owner."""
    if not path.startswith("/") or "\0" in path or len(path) > 4096:
        raise ValueError("vault realtime needs the file's absolute path")
    with _one_at_a_time():
        try:
            st = os.lstat(path)
        except OSError:
            return {"ok": True, "quarantined": False, "gone": True}
        owner = owner_of(path, st.st_uid)
        extra: dict[str, Any] = {}
        try:
            if not confirmed_name(threat):
                kind = alerts.SUSPICIOUS
            elif not wants_auto(owner):
                raise Hold(HELD_OFF)
            else:
                done = _take(store, path, owner or 0, SOURCE)
                kind, threat = alerts.QUARANTINED, done["threat"]
                extra = {"entry": done["entry"]["id"], "stopped": done["stopped"]}
        except Allowed:
            return {"ok": True, "quarantined": False, "allowed": True}
        except Hold as exc:
            kind, extra = alerts.HELD, {"why": str(exc)}
        except (OSError, ValueError, RuntimeError) as exc:
            kind, extra = alerts.FAILED, {"why": str(exc)[:300]}
        tell([alerts.make(kind, path=path, threat=threat, source=SOURCE, **extra)], owner)
        # The tamper log is world-readable, so it never names the file.
        record("vault.realtime", f"Real-time protection: {threat}, {kind}")
        return {"ok": True, "quarantined": kind == alerts.QUARANTINED, "kind": kind, **extra}


__all__ = [
    "SCANNER_ACCOUNTS",
    "realtime",
    "sha_of",
    "take_for",
    "take_verified",
    "wants_auto",
]
