"""``oyst-cli hardening set ACTION``: the Security page's Harden button and the firewall check-up.

``apply``/``revert`` write or remove the sysctl drop-in; the rest are the Firewall tab's
check-up fixes (``oyst_core.net_fix``): ``fw-defaults``, ``ssh-limit``, ``dns-PROVIDER``,
``dns-network``, ``webrtc-on|off``, ``vpn-protect|unprotect`` and ``killswitch-on|off``. One
command keeps the uQ page within its command budget.
"""

from __future__ import annotations

import click

from oyst_cli.confirm import require_confirm
from oyst_cli.output import emit
from oyst_core.net_privacy import FIXES as PRIVACY_FIXES

ACTIONS = ["apply", "revert", "fw-defaults", "ssh-limit", *PRIVACY_FIXES]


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
""",
)
@click.argument("action", type=click.Choice(ACTIONS, case_sensitive=True))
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
