"""The unprivileged side of the root-owned quarantine vault.

Mirrors QuarantineVault, but every step that touches the vault goes through
oyst-helper. Handing a file over needs no password. Restoring or deleting one
asks for an administrator, and the restored file is written here, as the
user, from bytes the helper streams back: root never writes into a home.
"""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from oyst_core import alerts, system_paths
from oyst_core.audit import SecurityAudit
from oyst_core.models import QuarantineEntry
from oyst_core.privileged.helper import resolve_helper_path
from oyst_core.privileged.runner import which
from oyst_core.quarantine import StillDetectedError
from oyst_core.quarantine_io import (
    check_destination,
    opened_source,
    restore_destination,
    write_restored,
)
from oyst_core.quarantine_meta import capture_metadata

PASSWORD_NEEDED = "an administrator's password is needed for this"
_CHUNK = 65536


def system_vault_active() -> bool:
    """True when this install has the root-owned vault and the helper to reach it."""
    try:
        if not system_paths.VAULT_DIR.is_dir():
            return False
    except OSError:
        return False
    return resolve_helper_path() is not None and (os.geteuid() == 0 or bool(which("pkexec")))


def helper_argv(subcommand: str, args: list[str]) -> list[str]:
    helper = resolve_helper_path()
    if helper is None:
        raise RuntimeError("oyst-helper is not installed")
    if os.geteuid() == 0:
        return [helper, subcommand, *args]
    pkexec = which("pkexec")
    if not pkexec:
        raise RuntimeError("pkexec is not installed")
    return [pkexec, helper, subcommand, *args]


def _reply(line: bytes, returncode: int | None = None) -> dict[str, Any]:
    try:
        data = json.loads(line.decode("utf-8", "replace"))
    except ValueError:
        data = None
    if isinstance(data, dict):
        return data
    if returncode in (126, 127):  # pkexec: dismissed, or not authorised
        raise PermissionError(PASSWORD_NEEDED)
    raise RuntimeError("the quarantine helper did not answer")


def call_helper(
    subcommand: str,
    args: list[str],
    *,
    stdin: int | None = None,
    timeout: int = 600,
) -> dict[str, Any]:
    proc = subprocess.run(
        helper_argv(subcommand, args),
        stdin=stdin if stdin is not None else subprocess.DEVNULL,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    lines = proc.stdout.splitlines()
    return _reply(lines[-1] if lines else b"", proc.returncode)


def _checked(reply: dict[str, Any]) -> dict[str, Any]:
    if not reply.get("ok"):
        raise ValueError(str(reply.get("error") or "the quarantine helper refused"))
    return reply


def stamp() -> dict[str, Any]:
    try:
        data = json.loads(system_paths.VAULT_STAMP.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def my_count() -> int:
    counts = stamp().get("counts")
    if not isinstance(counts, dict):
        return 0
    if os.geteuid() == 0:
        return sum(int(v) for v in counts.values() if isinstance(v, int))
    value = counts.get(str(os.getuid()), 0)
    return value if isinstance(value, int) else 0


class SystemVault:
    """Drop-in for QuarantineVault backed by the root-owned vault."""

    system = True

    def __init__(self) -> None:
        self.vault_dir = system_paths.VAULT_DIR

    def add(
        self,
        source: str,
        threat_name: str = "",
        *,
        context: dict[str, str] | None = None,
        unattended: bool = False,
    ) -> QuarantineEntry:
        """``unattended``: never ask for a password. A file this user may not remove is taken
        only if root's own scan confirms it as known malware."""
        try:
            with opened_source(source, threat_name) as src:
                original = str(src.path)
                args = ["add", "--path", original, "--threat", threat_name]
                args += ["--meta", capture_metadata(src.st, fd=src.fd, context=context)]
                taken = _checked(call_helper("vault", args, stdin=src.fd))
                try:
                    src.unlink_if_unchanged()
                except (OSError, ValueError):
                    with contextlib.suppress(Exception):
                        call_helper("vault", ["undo", str(taken["id"]), str(taken["undo"])])
                    raise
        except PermissionError:
            # Not ours to read: root takes it, which is worth a password.
            path = str(Path(source).expanduser().resolve())
            if unattended:
                reply = _checked(call_helper("vault", ["take-verified", path]))
                return QuarantineEntry.model_validate(reply["entry"])
            reply = _checked(call_helper("vault-admin", ["take", path, "--threat", threat_name]))
            return QuarantineEntry.model_validate(reply["entry"])
        SecurityAudit().log(
            "quarantine.add",
            original,
            success=True,
            data={"threat": threat_name, "vault": "system"},
        )
        if not isinstance(taken.get("entry"), dict):
            raise RuntimeError("quarantine entry vanished after add")
        return QuarantineEntry.model_validate(taken["entry"])

    def import_stream(
        self, chunks: Iterator[bytes], *, original: str, threat: str, meta: str, when: str
    ) -> dict[str, Any]:
        """Hand over bytes that are not a file on disk (an entry from the old vault)."""
        args = ["add", "--path", original, "--threat", threat, "--meta", meta, "--when", when]
        proc = subprocess.Popen(
            helper_argv("vault", args), stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        assert proc.stdin is not None and proc.stdout is not None
        try:
            for chunk in chunks:
                proc.stdin.write(chunk)
            proc.stdin.close()
            out = proc.stdout.read()
        finally:
            proc.wait(timeout=600)
        lines = out.splitlines()
        return _checked(_reply(lines[-1] if lines else b"", proc.returncode))

    def list_entries(self) -> list[QuarantineEntry]:
        reply = _checked(call_helper("vault", ["list"]))
        return [QuarantineEntry.model_validate(row) for row in reply.get("entries", [])]

    def get(self, entry_id: int) -> QuarantineEntry | None:
        return next((e for e in self.list_entries() if e.id == entry_id), None)

    def verify(self) -> list[int]:
        return [int(i) for i in _checked(call_helper("vault", ["verify"])).get("bad", [])]

    def restore(
        self,
        entry_id: int,
        *,
        to_dir: str | None = None,
        rescan: bool = False,
        allow_detected: bool = False,
        stop_flagging: bool = False,
        keep_exec: bool = False,
    ) -> Path:
        entry = self.get(entry_id)
        if entry is None:
            raise KeyError(entry_id)
        dest = restore_destination(entry.original_path, to_dir)
        check_destination(dest)
        args = ["restore", str(entry_id), *_restore_flags(rescan, allow_detected, stop_flagging)]
        forced = allow_detected or stop_flagging
        with _helper_stream(args) as proc:
            return _receive(proc, entry_id, dest, rescan=rescan, forced=forced, keep_exec=keep_exec)

    def restore_many(self, ids: list[int], *, keep_exec: bool = False) -> list[dict[str, Any]]:
        """Restore ``ids`` with one administrator prompt, each checked against today's
        signatures first. One {id, ok, dest | error} per entry; a failure never stops the rest."""
        known = {e.id: e for e in self.list_entries()}
        todo = [i for i in ids if i in known]
        results: list[dict[str, Any]] = [
            {"id": i, "ok": False, "error": "no such quarantine entry"}
            for i in ids
            if i not in known
        ]
        if not todo:
            return results
        args = ["restore-many", ",".join(str(i) for i in todo)]
        with _helper_stream(args) as proc:
            for entry_id in todo:
                dest = restore_destination(known[entry_id].original_path, None)
                try:
                    where = _receive(
                        proc, entry_id, dest, rescan=True, forced=False, keep_exec=keep_exec
                    )
                    results.append({"id": entry_id, "ok": True, "dest": str(where)})
                except PermissionError:
                    raise  # the prompt was dismissed: nothing was restored
                except (ValueError, OSError, RuntimeError) as exc:
                    results.append({"id": entry_id, "ok": False, "error": str(exc)})
        return results

    def delete(self, entry_id: int, *, reason: str = "") -> None:
        reply = call_helper("vault-admin", ["delete", str(entry_id)])
        if not reply.get("ok"):
            if "no such" in str(reply.get("error", "")):
                raise KeyError(entry_id)
            raise ValueError(str(reply.get("error") or "could not delete"))
        data = {"vault": "system", **({"reason": reason} if reason else {})}
        SecurityAudit().log("quarantine.delete", str(entry_id), success=True, data=data)
        alerts.entry_gone(entry_id)

    def delete_all(self, ids: list[int] | None = None) -> dict[str, Any]:
        """Every entry this user may touch, in one administrator prompt (``ids`` unused)."""
        del ids
        reply = call_helper("vault-admin", ["purge-all", "mine"])
        if "deleted" not in reply:
            raise ValueError(str(reply.get("error") or "could not empty the quarantine"))
        data = {"vault": "system", "failed": reply.get("failed") or []}
        count = len(reply.get("deleted") or [])
        if reply.get("ok"):
            alerts.entry_gone(None)
        SecurityAudit().log(
            "quarantine.purge_all", str(count), success=bool(reply.get("ok")), data=data
        )
        return {
            "ok": bool(reply.get("ok")),
            "deleted": list(reply.get("deleted") or []),
            "failed": list(reply.get("failed") or []),
            "strays": int(reply.get("strays") or 0),
        }

    def purge(self, **_: object) -> dict[str, Any]:
        # The guard keeps the system vault within its keep time and size.
        return {"ok": True, "expired": [], "over_cap": [], "system": True}

    def list_orphans(self) -> list[str]:
        return []

    def reconcile_orphans(self, *, delete: bool = False) -> dict[str, object]:
        del delete
        return {"orphans": [], "deleted": [], "ok": True}


def _restore_flags(rescan: bool, allow_detected: bool, stop_flagging: bool) -> list[str]:
    flags = [] if rescan else ["--no-rescan"]
    if allow_detected:
        flags.append("--even-if-detected")
    if stop_flagging:
        flags.append("--stop-flagging")
    return flags


@contextlib.contextmanager
def _helper_stream(args: list[str]) -> Iterator[subprocess.Popen[bytes]]:
    proc = subprocess.Popen(
        helper_argv("vault-admin", args),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    try:
        yield proc
    finally:
        with contextlib.suppress(OSError):
            if proc.stdin is not None:
                proc.stdin.close()
        try:
            proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()


def _receive(
    proc: subprocess.Popen[bytes],
    entry_id: int,
    dest: Path,
    *,
    rescan: bool,
    forced: bool,
    keep_exec: bool,
) -> Path:
    """Take one entry off the helper's stream and write it to ``dest`` as this user."""
    assert proc.stdin is not None and proc.stdout is not None
    head = _reply(proc.stdout.readline(), proc.poll())
    if head.get("still_detected"):
        raise StillDetectedError(str(head["still_detected"]))
    _checked(head)
    size = int(head["size"])
    taken = [0]

    def chunks() -> Iterator[bytes]:
        for chunk in _read_exact(proc.stdout, size):  # type: ignore[arg-type]
            taken[0] += len(chunk)
            yield chunk

    try:
        check_destination(dest)
        restored = write_restored(
            dest,
            chunks(),
            str(head["sha256"]),
            head.get("metadata") if isinstance(head.get("metadata"), dict) else None,
            keep_exec=keep_exec and head.get("checked_clean") is True,
        )
    except BaseException:
        with contextlib.suppress(OSError, ValueError):
            # What was not read yet must go, or the next entry's head would be file bytes.
            for _ in _read_exact(proc.stdout, size - taken[0]):
                pass
            proc.stdin.write(b"fail\n")
            proc.stdin.flush()
            proc.stdout.readline()
        raise
    proc.stdin.write(b"ok\n")
    proc.stdin.flush()
    proc.stdout.readline()
    audit = {"dest": str(restored), "rescanned": rescan, "forced": forced, "vault": "system"}
    SecurityAudit().log("quarantine.restore", str(entry_id), success=True, data=audit)
    alerts.entry_gone(entry_id)
    return restored


def _read_exact(stream: IO[bytes], size: int) -> Iterator[bytes]:
    remaining = size
    while remaining > 0:
        chunk = stream.read(min(_CHUNK, remaining))
        if not chunk:
            raise ValueError("the quarantine helper stopped before the file was complete")
        remaining -= len(chunk)
        yield chunk
