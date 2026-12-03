"""Quarantine commands."""

from __future__ import annotations

from pathlib import Path
from typing import NoReturn

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.options import json_option
from oyst_cli.output import emit
from oyst_core.models import ExitCode
from oyst_core.plan import change, plan_doc, refused
from oyst_core.quarantine import QuarantineVault, StillDetectedError
from oyst_core.vaults import open_vault


def _vault_size(entry: object) -> int | None:
    """Bytes of the vaulted copy, or None when it is missing."""
    try:
        return Path(str(getattr(entry, "vault_path", ""))).stat().st_size
    except OSError:  # the system vault is root's: use the size recorded with the entry
        size = getattr(entry, "size", None)
        return size if isinstance(size, int) else None


def _where(entry: object) -> tuple[str, str]:
    """(file name, "path (threat)") of an entry, for a plan."""
    path = str(getattr(entry, "original_path", ""))
    threat = str(getattr(entry, "threat_name", "") or "unknown threat")
    return Path(path).name or path, f"{path} ({threat})"


# Vault errors surfaced as a clean failure (never exit 1, which means threats found).
_VAULT_ERRORS = (KeyError, OSError, ValueError, RuntimeError)

_DELETE_EPILOG = """
Examples:
  oyst-cli quarantine delete 1 --dry-run --json
  oyst-cli quarantine delete 1 --confirm --json
"""


def _fail(entry_id: int, exc: BaseException | str, *, json_mode: bool) -> None:
    if isinstance(exc, KeyError):
        message = f"entry {entry_id} not found"
    elif isinstance(exc, FileNotFoundError):
        message = f"vault file missing for entry {entry_id}: {exc}"
    else:
        message = str(exc) or type(exc).__name__
    if json_mode:
        emit({"ok": False, "entry_id": entry_id, "error": message}, json_mode=True)
    else:
        click.echo(f"Error: {message}", err=True)
    raise SystemExit(int(ExitCode.ERROR))


def _vault_unreachable(exc: BaseException, *, json_mode: bool) -> NoReturn:
    """A read that could not reach the vault: one clean line, never a traceback."""
    message = str(exc) or type(exc).__name__
    if json_mode:
        emit({"ok": False, "error": message}, json_mode=True)
    else:
        click.echo(f"Error: {message}", err=True)
    raise SystemExit(int(ExitCode.ERROR))


@click.group("quarantine")
def quarantine_group() -> None:
    """Manage quarantined files."""


@quarantine_group.command("list")
@json_option
def list_cmd(json_mode: bool) -> None:
    try:
        entries = open_vault(QuarantineVault).list_entries()
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    emit([e.model_dump(mode="json") for e in entries], json_mode=json_mode)


@quarantine_group.command("show")
@click.argument("entry_id", type=int)
@json_option
def show_cmd(entry_id: int, json_mode: bool) -> None:
    try:
        entry = open_vault(QuarantineVault).get(entry_id)
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    if not entry:
        raise click.ClickException(f"entry {entry_id} not found")
    emit(entry.model_dump(mode="json"), json_mode=json_mode)


@quarantine_group.command(
    "restore",
    epilog="""
Examples:
  oyst-cli quarantine restore 1 --dry-run --json
  oyst-cli quarantine restore 1 --confirm --json
  oyst-cli quarantine restore 1 --to ~/Checked --confirm

The file is checked against today's signatures first and stays in quarantine
while it is still detected. It comes back without permission to run.
""",
)
@click.argument("entry_id", type=int)
@click.option("--to", "to_dir", default="", help="Restore into this folder instead")
@click.option("--even-if-detected", is_flag=True, help="Restore although it is still detected")
@click.option("--stop-flagging", is_flag=True, help="Restore and never report this file again")
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True)
@json_option
def restore_cmd(
    entry_id: int,
    to_dir: str,
    even_if_detected: bool,
    stop_flagging: bool,
    confirm: bool,
    dry_run: bool,
    json_mode: bool,
) -> None:
    require_confirm(
        confirm,
        dry_run=dry_run,
        message="--confirm required to restore a quarantined file",
    )
    if dry_run:
        try:
            entry = open_vault(QuarantineVault).get(entry_id)
        except _VAULT_ERRORS as exc:
            _fail(entry_id, exc, json_mode=json_mode)
            return
        if not entry:
            _fail(entry_id, f"entry {entry_id} not found", json_mode=json_mode)
            return
        name, where = _where(entry)
        dest_text = str(Path(to_dir).expanduser() / name) if to_dir else entry.original_path
        payload = {
            "ok": True,
            "dry_run": True,
            "entry_id": entry_id,
            "dest": dest_text,
            **plan_doc(
                f"Restore {name}",
                [
                    change(
                        name,
                        group="Into another folder" if to_dir else "Back to where it was found",
                        detail=where,
                        size=_vault_size(entry),
                    )
                ],
            ),
        }
        if json_mode:
            emit(payload, json_mode=True)
        else:
            click.echo(f"Would restore entry {entry_id} to {dest_text}")
        return
    try:
        dest = open_vault(QuarantineVault).restore(
            entry_id,
            to_dir=to_dir or None,
            rescan=True,
            allow_detected=even_if_detected,
            stop_flagging=stop_flagging,
        )
    except StillDetectedError as exc:
        if json_mode:
            emit(
                {
                    "ok": False,
                    "entry_id": entry_id,
                    "still_detected": True,
                    "threat": exc.threat,
                    "error": f"Still detected as {exc.threat}. It stays in quarantine.",
                },
                json_mode=True,
            )
        else:
            click.echo(f"Error: {exc} (--stop-flagging restores it and stops reports)", err=True)
        raise SystemExit(int(ExitCode.ERROR)) from exc
    except _VAULT_ERRORS as exc:
        _fail(entry_id, exc, json_mode=json_mode)
        return
    payload = {"ok": True, "entry_id": entry_id, "dest": str(dest)}
    if json_mode:
        emit(payload, json_mode=True)
    else:
        click.echo(f"Restored to {dest}")


@quarantine_group.command("delete", epilog=_DELETE_EPILOG)
@click.argument("entry_id", type=int)
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True)
@json_option
def delete_cmd(entry_id: int, confirm: bool, dry_run: bool, json_mode: bool) -> None:
    require_confirm(
        confirm,
        dry_run=dry_run,
        message="--confirm required to delete a quarantined file",
    )
    if dry_run:
        try:
            entry = open_vault(QuarantineVault).get(entry_id)
        except _VAULT_ERRORS as exc:
            _fail(entry_id, exc, json_mode=json_mode)
            return
        if not entry:
            _fail(entry_id, f"entry {entry_id} not found", json_mode=json_mode)
            return
        name, where = _where(entry)
        payload = {
            "ok": True,
            "dry_run": True,
            "entry_id": entry_id,
            **plan_doc(
                f"Delete {name} for good",
                [
                    change(
                        name,
                        group="Deleted for good",
                        detail=where,
                        size=_vault_size(entry),
                        reversible=False,
                    )
                ],
            ),
        }
        if json_mode:
            emit(payload, json_mode=True)
        else:
            click.echo(f"Would delete entry {entry_id}")
        return
    try:
        open_vault(QuarantineVault).delete(entry_id)
    except _VAULT_ERRORS as exc:
        _fail(entry_id, exc, json_mode=json_mode)
        return
    payload = {"ok": True, "entry_id": entry_id}
    if json_mode:
        emit(payload, json_mode=True)
    else:
        click.echo(f"Deleted entry {entry_id}")


@quarantine_group.command("add")
@click.argument("path")
@click.option("--threat", default="manual")
@click.option("--job-id", "job_id", default="", help="Patch this history job on success")
@click.option("--pack", default="", help="Finding pack when patching history")
@click.option("--message", default="", help="Finding message when patching history")
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Print what would be moved; move nothing")
@json_option
def add_cmd(
    path: str,
    threat: str,
    job_id: str,
    pack: str,
    message: str,
    confirm: bool,
    dry_run: bool,
    json_mode: bool,
) -> None:
    from oyst_core.history_actions import quarantine_and_patch

    require_confirm(confirm, dry_run=dry_run, message="--confirm required to quarantine a file")
    if dry_run:
        target = Path(path).expanduser()
        try:
            size: int | None = target.stat().st_size
        except OSError:
            size = None
        doc = (
            plan_doc(
                f"Quarantine {target.name or path}",
                [
                    change(
                        target.name or path,
                        group="Moved to the quarantine vault",
                        detail=f"{target} ({threat})",
                        size=size,
                        reversible=True,
                    )
                ],
            )
            if size is not None
            else refused(f"{path} is not there any more.")
        )
        if json_mode:
            emit({"ok": True, "dry_run": True, "path": path, **doc}, json_mode=True)
        else:
            click.echo(f"Would quarantine {path}" if size is not None else doc["reason"])
        return
    try:
        payload = quarantine_and_patch(
            path, threat, job_id=job_id or None, pack=pack, message=message
        )
    except _VAULT_ERRORS as exc:
        if json_mode:
            emit({"ok": False, "path": path, "error": str(exc)}, json_mode=True)
        else:
            click.echo(f"Error: {exc}", err=True)
        raise SystemExit(int(ExitCode.ERROR)) from exc
    if json_mode:
        emit(payload, json_mode=True)
    else:
        click.echo(
            f"Quarantined id={payload.get('id')} sha256={str(payload.get('sha256', ''))[:16]}..."
        )


@quarantine_group.command("purge")
@json_option
def purge_cmd(json_mode: bool) -> None:
    """Delete entries past the keep time or over the size limit."""
    try:
        payload = open_vault(QuarantineVault).purge()
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    emit(payload, json_mode=json_mode)
    if not json_mode:
        click.echo(
            f"Expired: {len(payload['expired'])}  Over the limit: {len(payload['over_cap'])}"
        )


@quarantine_group.command("verify")
@json_option
def verify_cmd(json_mode: bool) -> None:
    try:
        vault = open_vault(QuarantineVault)
        bad = vault.verify()
        orphans = vault.list_orphans()
    except _VAULT_ERRORS as exc:
        _vault_unreachable(exc, json_mode=json_mode)
    emit(
        {
            "invalid_entries": bad,
            "orphans": orphans,
            "orphan_count": len(orphans),
            "ok": len(bad) == 0 and len(orphans) == 0,
        },
        json_mode=json_mode,
    )


@quarantine_group.command(
    "reconcile",
    epilog="""
Examples:
  oyst-cli quarantine reconcile --json
  oyst-cli quarantine reconcile --delete-orphans --confirm --json
""",
)
@click.option("--delete-orphans", is_flag=True, help="Delete vault files with no DB row")
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True)
@json_option
def reconcile_cmd(
    delete_orphans: bool,
    confirm: bool,
    dry_run: bool,
    json_mode: bool,
) -> None:
    vault = open_vault(QuarantineVault)
    orphans = vault.list_orphans()
    if delete_orphans:
        require_confirm(
            confirm,
            dry_run=dry_run,
            message="--confirm required to delete quarantine orphans",
        )
        if dry_run:
            payload = {
                "ok": True,
                "dry_run": True,
                "orphans": orphans,
                "deleted": [],
                **(
                    plan_doc(
                        f"Delete {len(orphans)} stray vault file(s)",
                        [
                            change(
                                Path(str(o)).name or str(o),
                                group="Stray vault files",
                                detail=str(o),
                                reversible=False,
                            )
                            for o in orphans
                        ],
                    )
                    if orphans
                    else refused("The vault has no stray files.")
                ),
            }
            emit(payload, json_mode=json_mode)
            if not json_mode:
                click.echo(f"Would delete {len(orphans)} orphan(s)")
            return
        payload = vault.reconcile_orphans(delete=True)
    else:
        payload = {"ok": True, "orphans": orphans, "deleted": []}
    emit(payload, json_mode=json_mode)
    if not json_mode:
        orphans_out = payload.get("orphans") or []
        deleted_out = payload.get("deleted") or []
        assert isinstance(orphans_out, list)
        assert isinstance(deleted_out, list)
        click.echo(f"Orphans: {len(orphans_out)}")
        if deleted_out:
            click.echo(f"Deleted: {len(deleted_out)}")
