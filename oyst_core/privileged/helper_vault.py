"""oyst-helper vault / vault-admin: the only way into the root-owned vault.

``vault`` needs no password: handing a file over, listing your own entries and
checking them only ever add protection (helper_threat.py: what it does about
a confirmed threat, which it proves by itself). ``vault-admin`` (restore, delete,
take a file you cannot read, forget an allowed file) asks for an
administrator, because those are what malware would want to do.

Restore never writes outside the vault: the plaintext goes to stdout and the
caller, running as the user, creates the file with its own permissions.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from oyst_core.privileged import helper_threat
from oyst_core.privileged.tamper_log import caller_name, caller_uid, record
from oyst_core.privileged.vault_store import SystemVaultStore, allow_system, forget_system
from oyst_core.quarantine_allow import valid_sha
from oyst_core.quarantine_guards import root_take_refuse_reason
from oyst_core.quarantine_meta import read_metadata
from oyst_core.quarantine_rescan import rescan_chunks
from oyst_core.quarantine_seal import SealError

MAX_PATH = 4096
FIRST_HUMAN_UID = 1000


def _say(payload: dict[str, Any]) -> None:
    os.write(1, (json.dumps(payload) + "\n").encode())


def _flag(args: list[str], name: str) -> bool:
    if name in args:
        args.remove(name)
        return True
    return False


def _option(args: list[str], name: str, default: str = "") -> str:
    if name not in args:
        return default
    index = args.index(name)
    if index + 1 >= len(args):
        raise ValueError(f"{name} needs a value")
    value = args[index + 1]
    del args[index : index + 2]
    return value


def _clean_text(value: str, limit: int) -> str:
    return "".join(ch for ch in value if ch.isprintable())[:limit]


def _add(store: SystemVaultStore, args: list[str]) -> dict[str, Any]:
    original = _option(args, "--path")
    if not original.startswith("/") or "\0" in original or len(original) > MAX_PATH:
        raise ValueError("vault add needs the file's absolute path")
    threat = _clean_text(_option(args, "--threat"), 200)
    metadata = _option(args, "--meta", "{}")
    when_raw = _option(args, "--when")
    when = datetime.fromisoformat(when_raw) if when_raw else None
    st = os.fstat(0)
    regular = stat.S_ISREG(st.st_mode)
    if not regular and not stat.S_ISFIFO(st.st_mode):
        raise ValueError("vault add reads the file from standard input")
    uid = caller_uid()
    owner = uid if uid >= FIRST_HUMAN_UID or not regular else st.st_uid
    taken = store.take_stream(
        0, original=original, threat_name=threat, metadata=metadata, owner_uid=owner, when=when
    )
    entry = store.get(int(taken["id"]))
    return {**taken, "entry": entry.model_dump(mode="json") if entry else None}


def run_vault(argv: Sequence[str]) -> int:
    args = list(argv)
    if not args:
        print(
            "usage: oyst-helper vault add|take-verified|realtime|undo|list|verify", file=sys.stderr
        )
        return 2
    action = args.pop(0)
    uid = caller_uid()
    try:
        store = SystemVaultStore()
        if action == "add":
            _say({"ok": True, **_add(store, args)})
        elif action == "take-verified":
            _say(helper_threat.take_verified(store, args[0], uid))
        elif action == "realtime":
            if uid != 0 and caller_name() not in helper_threat.SCANNER_ACCOUNTS:
                raise ValueError("not allowed")
            threat = _clean_text(_option(args, "--threat"), 200)
            _say(helper_threat.realtime(store, _option(args, "--path"), threat))
        elif action == "undo":
            _say({"ok": store.undo(int(args[0]), args[1])})  # the token is the proof
        elif action == "list":
            rows = [e.model_dump(mode="json") for e in store.entries_for(uid)]
            _say({"ok": True, "entries": rows})
        elif action == "verify":
            mine = {e.id for e in store.entries_for(uid)}
            _say({"ok": True, "bad": [i for i in store.verify() if i in mine]})
        else:
            print(f"unknown vault action: {action}", file=sys.stderr)
            return 2
    except (ValueError, OSError, RuntimeError, IndexError) as exc:
        _say({"ok": False, "error": str(exc)})
        return 1
    return 0


def _restore(store: SystemVaultStore, entry_id: int, args: list[str]) -> int:
    force = _flag(args, "--even-if-detected")
    stop_flagging = _flag(args, "--stop-flagging")
    rescan = not _flag(args, "--no-rescan")
    entry = store.get(entry_id)
    if entry is None:
        raise KeyError(entry_id)
    vault = store._contained_vault_path(entry.vault_path)
    size = 0
    try:
        import hashlib

        hasher = hashlib.sha256()
        for chunk in store._plain_chunks(entry, vault):
            hasher.update(chunk)
            size += len(chunk)
        intact = hasher.hexdigest() == entry.sha256
    except (SealError, OSError):
        intact = False
    if not intact:
        raise ValueError("vault file hash mismatch — possible tampering")
    checked_clean = False
    if rescan and not (force or stop_flagging):
        verdict = rescan_chunks(store.vault_dir, store._plain_chunks(entry, vault))
        checked_clean = bool(verdict.get("checked")) and not verdict.get("threat")
        if verdict.get("threat"):
            _say({"ok": False, "still_detected": str(verdict["threat"])})
            return 3
    with store._connect() as conn:
        meta = read_metadata(conn, entry_id)
    _say(
        {
            "ok": True,
            "size": size,
            "sha256": entry.sha256,
            "original_path": entry.original_path,
            "threat_name": entry.threat_name,
            "metadata": meta,
            "checked_clean": checked_clean,  # today's signatures find nothing in it
        }
    )
    for chunk in store._plain_chunks(entry, vault):
        view = memoryview(chunk)
        while view:
            view = view[os.write(1, view) :]
    # The caller says whether the file landed; only then does the entry go.
    answer = sys.stdin.buffer.readline().strip()
    if answer != b"ok":
        _say({"ok": False, "error": "not restored; the entry is still in quarantine"})
        return 1
    vault.unlink(missing_ok=True)
    with store._connect() as conn:
        conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
    store.write_stamp()
    if stop_flagging:
        allow_system(entry.sha256, os.path.basename(entry.original_path), entry.threat_name)
    record(
        "vault.restore",
        f"{caller_name()} restored {entry.original_path} from quarantine",
        threat=entry.threat_name,
        forced=force or stop_flagging,
        stop_flagging=stop_flagging,
    )
    _say({"ok": True})
    return 0


# Entries one restore-many call may name (its argv stays far below ARG_MAX).
_MANY_MAX = 500


def _restore_many(store: SystemVaultStore, target: str, rest: list[str], uid: int) -> int:
    """Restore several entries in one call (one password): one head line per entry, in the
    order given, each followed by the file exactly as a single restore sends it."""
    ids = [int(part) for part in target.split(",") if part]
    if not ids or len(ids) > _MANY_MAX:
        raise ValueError(f"name 1 to {_MANY_MAX} entries")
    from oyst_core.quarantine_rescan_warm import warm_scanner

    with warm_scanner():  # one loaded scanner checks them all
        for entry_id in ids:
            try:
                if not store.may_touch(entry_id, uid):
                    raise KeyError(entry_id)
                _restore(store, entry_id, rest)
            except KeyError:
                _say({"ok": False, "error": "no such quarantine entry"})
            except (ValueError, OSError, RuntimeError) as exc:
                _say({"ok": False, "error": str(exc)})
    return 0


def run_vault_admin(argv: Sequence[str]) -> int:
    args = list(argv)
    if len(args) < 2:
        actions = "restore|restore-many|delete|purge-all|take|allow|allow-file|forget"
        print(f"usage: oyst-helper vault-admin {actions} <what>", file=sys.stderr)
        return 2
    action, target = args[0], args[1]
    rest = args[2:]
    uid = caller_uid()
    try:
        store = SystemVaultStore()
        if action == "forget":
            _say({"ok": forget_system(target)})
            return 0
        if action == "allow-file":  # one real-time protection won't let its owner read
            sha = helper_threat.sha_of(target)
            allow_system(sha, os.path.basename(target), _clean_text(_option(rest, "--threat"), 200))
            record("vault.allow", f"{caller_name()} approved a file as not a threat")
            _say({"ok": True, "sha256": sha})
            return 0
        if action == "allow":  # a file approved where it is, by its SHA-256
            if not valid_sha(target):
                raise ValueError("not a SHA-256")
            name = _clean_text(_option(rest, "--name"), 255)
            allow_system(target, name, _clean_text(_option(rest, "--threat"), 200))
            record("vault.allow", f"{caller_name()} approved {name} as not a threat")
            _say({"ok": True})
            return 0
        if action == "purge-all":  # target: "mine" (root: everyone's)
            ids = [e.id for e in store.list_entries() if store.may_touch(e.id, uid)]
            result = store.delete_all(ids)
            record(
                "vault.purge",
                f"{caller_name()} deleted {len(result['deleted'])} quarantined files for good",
            )
            _say(result)
            return 0 if result["ok"] else 1
        if action == "take":
            refuse = root_take_refuse_reason(target)
            if refuse:
                raise ValueError(refuse)
            threat = _clean_text(_option(rest, "--threat"), 200)
            entry = helper_threat.take_for(store, target, threat, uid)
            record("vault.take", f"{caller_name()} quarantined {entry.original_path}")
            _say({"ok": True, "entry": entry.model_dump(mode="json")})
            return 0
        if action == "restore-many":  # target: "12,13,14"
            return _restore_many(store, target, rest, uid)
        entry_id = int(target)
        if not store.may_touch(entry_id, uid):
            raise KeyError(entry_id)
        if action == "restore":
            return _restore(store, entry_id, rest)
        if action == "delete":
            found = store.get(entry_id)
            store.delete(entry_id, reason=f"deleted by {caller_name()}")
            record(
                "vault.delete",
                f"{caller_name()} deleted {found.original_path if found else entry_id} for good",
            )
            _say({"ok": True})
            return 0
        print(f"unknown vault-admin action: {action}", file=sys.stderr)
        return 2
    except KeyError:
        _say({"ok": False, "error": "no such quarantine entry"})
        return 1
    except (ValueError, OSError, RuntimeError) as exc:
        _say({"ok": False, "error": str(exc)})
        return 1


__all__ = ["run_vault", "run_vault_admin"]
