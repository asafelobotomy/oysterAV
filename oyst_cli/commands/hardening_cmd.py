"""``oyst-cli hardening set ACTION``: the Security page's Harden button and the firewall check-up.

``apply``/``revert`` write or remove the sysctl drop-in; the rest are the Firewall tab's
check-up fixes (``oyst_core.net_fix``): ``fw-defaults``, ``ssh-limit``, ``dns-PROVIDER``,
``dns-network``, ``webrtc-on|off``, ``vpn-protect|unprotect`` and ``killswitch-on|off``. One
command keeps the uQ page within its command budget.
"""

from __future__ import annotations

import re

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.output import emit
from oyst_core.net_privacy import FIXES as PRIVACY_FIXES

ACTIONS = ["apply", "revert", "fw-defaults", "ssh-limit", *PRIVACY_FIXES]
# The threat check-up's fixes: switch one of your start-up items off, or back on (check-up id).
STARTUP = re.compile(r"^startup-(off|on)-[0-9a-f]{12}$")
# Your own files and Flatpak overrides: no password, and each has an Undo.
USER_FIX = re.compile(r"^(perm-fix|perm-undo|flatpak-tight|flatpak-undo)-[0-9a-f]{12}$")


def _action(_ctx: click.Context, _param: click.Parameter, value: str) -> str:
    if value in ACTIONS or STARTUP.fullmatch(value) or USER_FIX.fullmatch(value):
        return value
    raise click.BadParameter(
        f"must be one of {', '.join(ACTIONS)} or startup-off|on-ID, perm-fix|undo-ID, "
        "flatpak-tight|undo-ID"
    )


@click.group("hardening")
def hardening_group() -> None:
    """Kernel hardening oysterAV can apply (read the checks with `status hardening`)."""


@hardening_group.command(
    "set",
    epilog="""
Examples:
  oyst-cli hardening set apply --dry-run --json
  oyst-cli hardening set apply --confirm --json
  oyst-cli hardening set revert --confirm --json
  oyst-cli hardening set fw-defaults --dry-run --json
  oyst-cli hardening set ssh-limit --confirm --json
  oyst-cli hardening set startup-off-0123456789ab --dry-run --json
  oyst-cli hardening set startup-on-0123456789ab --confirm --json
""",
)
@click.argument("action", callback=_action)
@click.option("--confirm", is_flag=True)
@click.option("--dry-run", is_flag=True, help="Print what would change; change nothing")
@click.option("--json", "json_mode", is_flag=True)
def hardening_set_cmd(action: str, confirm: bool, dry_run: bool, json_mode: bool) -> None:
    """Kernel settings (apply/revert) or the firewall check-up's fixes, via oyst-helper."""
    from oyst_core.hardening_fix import harden_plan, run_harden
    from oyst_core.net_fix import net_fix_plan, run_net_fix

    require_confirm(
        confirm, dry_run=dry_run, message="--confirm required to change kernel settings"
    )
    if STARTUP.fullmatch(action):
        _startup(action, dry_run=dry_run, json_mode=json_mode)
        return
    if USER_FIX.fullmatch(action):
        _user_fix(action, dry_run=dry_run, json_mode=json_mode)
        return
    kernel = action in ("apply", "revert")
    if dry_run:
        doc = harden_plan(action) if kernel else net_fix_plan(action)
        if json_mode:
            emit({"ok": True, "dry_run": True, "action": action, **doc}, json_mode=True)
        else:
            click.echo(doc["summary"])
            for item in doc["changes"]:
                click.echo(f"  - {item['label']}")
        return
    result = run_harden(action) if kernel else run_net_fix(action)
    emit(result, json_mode=json_mode)
    if not result.get("ok"):
        raise SystemExit(2)


def _startup(action: str, *, dry_run: bool, json_mode: bool) -> None:
    """User-side, no password, nothing deleted: off moves the item aside, on puts it back."""
    from oyst_core.startup_fix import disable, plan, restore, restore_plan

    item_id = action.rsplit("-", 1)[1]
    off = action.startswith("startup-off-")
    if dry_run:
        doc = {**(plan(item_id) if off else restore_plan(item_id))}
        doc.update(ok=True, dry_run=True, action=action)
    else:
        doc = disable(item_id) if off else restore(item_id)
    emit(doc, json_mode=json_mode)
    if not doc.get("ok") and not dry_run:
        raise SystemExit(2)


def _user_fix(action: str, *, dry_run: bool, json_mode: bool) -> None:
    """Tighten a file of yours or a Flatpak's file access; the -undo twin puts it back."""
    from oyst_core import flatpak_check, perm_check
    from oyst_core.audit import SecurityAudit

    kind, item_id = action.rsplit("-", 1)
    undo = kind.endswith("undo")
    if kind.startswith("perm"):
        doc = (
            perm_check.plan(item_id, undo=undo) if dry_run else perm_check.apply(item_id, undo=undo)
        )
    else:
        doc = (
            flatpak_check.plan(item_id, undo=undo)
            if dry_run
            else flatpak_check.apply(item_id, undo=undo)
        )
    if dry_run:
        doc = {**doc, "dry_run": True, "action": action}
    else:
        SecurityAudit().log("user-fix", action, success=bool(doc.get("ok")))
    emit(doc, json_mode=json_mode)
    if not doc.get("ok") and not dry_run:
        raise SystemExit(2)
