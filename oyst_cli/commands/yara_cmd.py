"""``oyst-cli yara``: the opt-in YARA rules (YARA Forge core, Linux rules only).

Off by default. ``on`` downloads and compiles the rules once, then every quick and full scan
and the check-up's scan also run them. Rules are compiled ahead of time (``linux.yarc``), so a
scan never pays the compile cost.
"""

from __future__ import annotations

import click

from oyst_cli.output import emit


@click.group("yara")
def yara_group() -> None:
    """Extra YARA rules for Linux malware (opt-in)."""


@yara_group.command("status")
@click.option("--json", "json_mode", is_flag=True)
def yara_status_cmd(json_mode: bool) -> None:
    """Show whether the rules are on, installed and how many there are."""
    from oyst_core import yara_rules
    from oyst_core.config_io import load_config

    doc = {"enabled": load_config().yara.enabled, **yara_rules.status()}
    emit(doc, json_mode=json_mode)


@yara_group.command("update")
@click.option("--json", "json_mode", is_flag=True)
def yara_update_cmd(json_mode: bool) -> None:
    """Download the latest rules and compile them (old rules stay if this fails)."""
    from oyst_core import yara_rules

    doc = yara_rules.update()
    emit(doc, json_mode=json_mode)
    if not doc.get("ok"):
        raise SystemExit(1)


@yara_group.command("on")
@click.option("--json", "json_mode", is_flag=True)
def yara_on_cmd(json_mode: bool) -> None:
    """Turn the rules on (downloads them first if they aren't there)."""
    from oyst_core import yara_rules
    from oyst_core.config_access import set_config_value

    doc: dict = {"ok": True}
    if not yara_rules.ready():
        doc = yara_rules.update()
    if doc.get("ok"):
        set_config_value("yara.enabled", "true")
    doc["enabled"] = bool(doc.get("ok"))
    emit(doc, json_mode=json_mode)
    if not doc.get("ok"):
        raise SystemExit(1)


@yara_group.command("off")
@click.option("--json", "json_mode", is_flag=True)
def yara_off_cmd(json_mode: bool) -> None:
    """Turn the rules off (the compiled rules stay, so ``on`` is instant)."""
    from oyst_core.config_access import set_config_value

    set_config_value("yara.enabled", "false")
    emit({"ok": True, "enabled": False}, json_mode=json_mode)
