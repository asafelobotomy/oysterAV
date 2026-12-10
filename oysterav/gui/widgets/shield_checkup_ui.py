"""Shield tab: the firewall check-up (safe defaults, private DNS, browser policy, VPN leaks, kill
switch) and what it blocked lately.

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
FIX_LABELS = {
    "fw-defaults": "Use safe defaults",
    "ssh-limit": "Limit SSH",
    "dns-quad9": "Use private DNS",
    "dns-adguard": "Use private DNS",
    "dns-cloudflare": "Use private DNS",
    "dns-network": "Use the network's DNS",
    "webrtc-on": "Stop browser IP leaks",
    "webrtc-off": "Remove the browser policy",
    "vpn-protect": "Protect my VPNs",
    "vpn-unprotect": "Undo VPN protection",
    "killswitch-on": "Turn the kill switch on",
    "killswitch-off": "Turn the kill switch off",
    "netid-on": "Hide this computer",
    "netid-off": "Undo network privacy",
    "announce-off": "Stop announcing",
    "announce-on": "Announce again",
    "browser-dns-on": "Use private DNS in browsers",
    "browser-dns-off": "Let browsers choose DNS",
    "browser-privacy-on": "Block browser tracking",
    "browser-privacy-off": "Remove the privacy policy",
}
DNS_PROVIDERS = (
    ("quad9", "Quad9 (blocks malware)"),
    ("adguard", "AdGuard (blocks ads and trackers)"),
    ("cloudflare", "Cloudflare (no blocking)"),
)


def build_checkup_group(page: ShieldPage) -> Adw.PreferencesGroup:
    group = Adw.PreferencesGroup(
        title="Check-up",
        description="Whether the firewall is set up the safe way, whether lookups and browsers "
        "keep your addresses private, and whether anything goes around your VPN while one is on.",
    )
    page._checkup_rows = []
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
    # One button per fix, on the last row offering it (the kill switch's or VPN profiles' own row).
    last = {str(c.get("action") or ""): i for i, c in enumerate(checks)}
    for index, check in enumerate(checks):
        row = action_row(title=f"{check.get('group')}: {check.get('title')}")
        detail = str(check.get("detail") or "")
        fix = str(check.get("fix") or "")
        if fix and check.get("state") != "ok":
            detail = f"{detail}\n{fix}"
        row.set_subtitle(detail)
        state = STATE_WORDS.get(str(check.get("state")), "Can't tell")
        row.add_suffix(Gtk.Label(label=state))
        action = str(check.get("action") or "")
        if action in FIX_LABELS and last[action] == index:
            row.add_suffix(_fix_box(page, action))
        group.add(row)
        page._checkup_rows.append(row)
    page._blocked_row.set_subtitle(blocked_text(data.get("blocked") or {}))


def _fix_box(page: ShieldPage, action: str) -> Gtk.Box:
    """The row's button; the private DNS one comes with a provider list."""
    box = Gtk.Box(spacing=6, valign=Gtk.Align.CENTER)
    btn = make_button(FIX_LABELS[action])
    if action.startswith("dns-") and action != "dns-network":
        names = Gtk.DropDown.new_from_strings([label for _id, label in DNS_PROVIDERS])
        box.append(names)
        btn.connect(
            "clicked",
            lambda _b: present_fix(page, "dns-" + DNS_PROVIDERS[names.get_selected()][0]),
        )
    else:
        btn.connect("clicked", lambda _b: present_fix(page, action))
    box.append(btn)
    return box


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
