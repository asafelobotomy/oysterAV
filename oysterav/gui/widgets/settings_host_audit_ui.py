"""Host & audit Settings section — audit trail only (Shield owns firewall/fail2ban)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw  # noqa: E402

from oysterav.gui.widgets.plain_rows import action_row
from oysterav.gui.rpc_actions import request_audit_list
from oysterav.gui.widgets.common import make_button, run_in_thread

if TYPE_CHECKING:
    from oysterav.gui.widgets.settings import SettingsPage


def build_host_audit_section(page: SettingsPage) -> None:
    prefs = Adw.PreferencesPage()
    audit = Adw.PreferencesGroup(
        title="Change history",
        description=("The latest changes oysterAV made to its settings and to this computer."),
    )
    page.audit_status_row = action_row(title="Recent changes")
    page.audit_status_row.set_subtitle("Loading…")
    refresh_btn = make_button("Refresh", row_suffix=True)
    refresh_btn.connect("clicked", lambda *_: refresh_audit(page))
    page.audit_status_row.add_suffix(refresh_btn)
    audit.add(page.audit_status_row)
    page._audit_detail_rows = []
    page._audit_group = audit
    prefs.add(audit)
    page._add_section_page("host_audit", prefs)


_KIND_TITLES = {
    "config.set": "Setting changed",
    "schedule.install": "Scheduled scan updated",
    "services.set": "Service switched",
    "pack.install": "Tool installed",
    "runtime.bootstrap": "Security tools installed",
    "quarantine.add": "File quarantined",
    "clamonacc": "Real-time protection changed",
    "clamonacc.ensure_prevention": "Blocking of infected files set up",
    "clamonacc.ensure_fdpass": "Scanner access to your files set up",
    "clamav.ensure_virusevent": "Threat alerts set up",
    "clamav.ensure_disable_cache": "Scanner cache switched off",
    "clamav.clamd": "Background virus scanner changed",
}


def describe_audit_entry(entry: dict[str, Any]) -> tuple[str, str]:
    """Readable (title, subtitle) for one change-history entry."""
    kind = str(entry.get("kind") or "")
    action = str(entry.get("action") or "")
    title = _KIND_TITLES.get(kind, kind.replace(".", " ").replace("_", " ").capitalize())
    if action:
        title = f"{title}: {action}" if title else action
    parts: list[str] = []
    data = entry.get("data")
    if kind == "config.set" and isinstance(data, dict) and "new" in data:
        parts.append(f"{data.get('old') or 'not set'} → {data.get('new')}")
    when = str(entry.get("ts") or "")[:16].replace("T", " ")
    if when:
        parts.append(when)
    if entry.get("success") is False:
        parts.append("did not work")
    return title or "Change", " · ".join(parts)


def _worth_showing(entry: dict[str, Any]) -> bool:
    """Hide internal bookkeeping and settings saved without actually changing."""
    kind = str(entry.get("kind") or "")
    if kind.startswith("rpc."):
        return False
    data = entry.get("data")
    if kind == "config.set" and isinstance(data, dict) and "new" in data:
        return data.get("old") != data.get("new")
    return True


def refresh_audit(page: SettingsPage) -> None:
    def worker() -> list[dict[str, Any]]:
        return [e for e in request_audit_list(page.client, limit=40) if _worth_showing(e)]

    def done(entries: list[dict[str, Any]]) -> bool:
        for row in page._audit_detail_rows:
            page._audit_group.remove(row)
        page._audit_detail_rows.clear()
        if not entries:
            page.audit_status_row.set_subtitle("Nothing has been changed yet")
            return False
        page.audit_status_row.set_subtitle(f"Showing the latest {min(len(entries), 8)}")
        for entry in entries[:8]:
            title, subtitle = describe_audit_entry(entry)
            row = action_row(title=title, subtitle=subtitle)
            page._audit_group.add(row)
            page._audit_detail_rows.append(row)
        return False

    def failed(message: str) -> bool:
        for row in page._audit_detail_rows:
            page._audit_group.remove(row)
        page._audit_detail_rows.clear()
        page.audit_status_row.set_subtitle(f"Could not load the history: {message}")
        return False

    run_in_thread(worker, done, failed)


def refresh_host_security(page: SettingsPage) -> None:
    """No-op: firewall/fail2ban moved to the Shield tab."""
    del page
