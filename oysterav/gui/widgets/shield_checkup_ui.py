"""Shield tab: the firewall check-up (safe defaults, VPN leaks) and what it blocked lately.

Reads ``firewall.checkup`` (the same rows as uQ's Firewall tab); each fix shows oysterAV's plan
(``firewall.net_fix`` with ``dry_run``) before the one password prompt.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui.rpc_actions_shield import request_firewall_net_fix  # noqa: E402
from oysterav.gui.widgets.common import make_button, run_in_thread  # noqa: E402
from oysterav.gui.widgets.plain_rows import action_row  # noqa: E402
from oysterav.gui.widgets.shield_firewall_dialogs import confirm_and_run  # noqa: E402

if TYPE_CHECKING:
    from oysterav.gui.widgets.shield import ShieldPage

STATE_WORDS = {"ok": "Good", "warn": "Weak", "info": "Note", "unknown": "Can't tell"}
FIX_LABELS = {"fw-defaults": "Use safe defaults", "ssh-limit": "Limit SSH"}


def build_checkup_group(page: ShieldPage) -> Adw.PreferencesGroup:
    group = Adw.PreferencesGroup(
        title="Check-up",
        description="Whether the firewall is set up the safe way, and whether anything goes "
        "around your VPN while one is on.",
    )
    page._checkup_rows = []
    page._checkup_buttons = {}
    for fix, label in FIX_LABELS.items():
        btn = make_button(label)
        btn.set_visible(False)
        btn.connect("clicked", lambda _b, f=fix: present_fix(page, f))
        page._checkup_buttons[fix] = btn
    box = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
    for btn in page._checkup_buttons.values():
        box.append(btn)
    group.set_header_suffix(box)
    page._blocked_row = action_row(title="Blocked in the last 24 hours")
    page._blocked_row.set_subtitle("Loading…")
    group.add(page._blocked_row)
    return group


def blocked_text(blocked: dict[str, Any]) -> str:
    if not blocked or blocked.get("readable") is False:
        return "Can't read the system log as you. Members of the wheel group can."
    count = int(blocked.get("count") or 0)
    if count == 0:
        return "Nothing blocked."
    ports = ", ".join(
        f"{p.get('port')} ({p.get('count')})"
        for p in blocked.get("top_ports") or []
        if isinstance(p, dict)
    )
    text = f"{count} connection{'s' if count != 1 else ''} blocked."
    return f"{text} Most tried: {ports}." if ports else text


def update_checkup(page: ShieldPage, data: dict[str, Any]) -> None:
    group = page._checkup_group
    for row in page._checkup_rows:
        group.remove(row)
    page._checkup_rows = []
    checks = [c for c in data.get("checks") or [] if isinstance(c, dict)]
    for check in checks:
        row = action_row(title=f"{check.get('group')}: {check.get('title')}")
        detail = str(check.get("detail") or "")
        fix = str(check.get("fix") or "")
        if fix and check.get("state") != "ok":
            detail = f"{detail}\n{fix}"
        row.set_subtitle(detail)
        state = STATE_WORDS.get(str(check.get("state")), "Can't tell")
        row.add_suffix(Gtk.Label(label=state))
        group.add(row)
        page._checkup_rows.append(row)
    wanted = {str(c.get("action")) for c in checks}
    for fix, btn in page._checkup_buttons.items():
        btn.set_visible(fix in wanted)
    page._blocked_row.set_subtitle(blocked_text(data.get("blocked") or {}))


def present_fix(page: ShieldPage, fix: str) -> None:
    def worker() -> dict[str, Any]:
        return request_firewall_net_fix(page.client, fix, dry_run=True)

    def done(plan: dict[str, Any]) -> bool:
        if plan.get("would_refuse"):
            page._set_status(str(plan.get("reason") or "Nothing to change."))
            return False
        lines = [f"• {c.get('label')}" for c in plan.get("changes") or [] if isinstance(c, dict)]
        confirm_and_run(
            page,
            heading=f"{FIX_LABELS[fix]}?",
            body="\n".join([str(plan.get("summary") or ""), "", *lines]),
            action_id="apply",
            action_label=FIX_LABELS[fix],
            worker=lambda: request_firewall_net_fix(page.client, fix),
            cli_hint=f"oyst-cli hardening set {fix} --confirm",
        )
        return False

    run_in_thread(worker, done, page._fail_status)


__all__ = ["blocked_text", "build_checkup_group", "present_fix", "update_checkup"]
