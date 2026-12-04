"""Shield tab — host firewall + fail2ban posture."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oyst_core.client import OystClient
from oysterav.gui.widgets.plain_rows import action_row, entry_row, switch_row
from oysterav.gui.rpc_actions import (
    request_fail2ban_unban,
    request_firewall_status,
    request_services_set,
)
from oysterav.gui.rpc_actions_shield import (
    request_firewall_checkup,
    request_fail2ban_banned,
    request_fail2ban_jail_disable,
    request_fail2ban_jail_enable,
    request_fail2ban_reload,
    request_fail2ban_status,
    request_firewall_firewalld_reload,
    request_firewall_rules,
)
from oysterav.gui.widgets.common import (
    make_button,
    make_scrolled_page,
    run_in_thread,
    show_command_dialog,
)
from oysterav.gui.widgets import shield_checkup_ui, shield_fail2ban_ui, shield_firewall_ui


class ShieldPage:
    def __init__(
        self,
        client: OystClient,
        *,
        window: Gtk.Window | None = None,
        on_status: Callable[[str], None] | None = None,
    ) -> None:
        self.client = client
        self._window = window
        self._on_status = on_status
        self._loading = False
        self._fw_active = "none"
        self._expect_managed = False
        self._jail_rows: list[Adw.ActionRow] = []
        self._ban_rows: list[Adw.ActionRow] = []
        self._rule_rows: list[Adw.ActionRow] = []
        self._rule_checks: list[tuple[Gtk.CheckButton, dict[str, Any]]] = []
        self._rules_empty_row: Adw.ActionRow | None = None
        self._fw_action_btns: dict[str, Gtk.Button] = {}
        self._choose_fw_btn: Gtk.Button | None = None
        self._checkup_rows: list[Adw.ActionRow] = []
        self._blocked_row: Adw.ActionRow

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        root.set_margin_top(12)
        root.set_margin_bottom(12)
        root.set_margin_start(12)
        root.set_margin_end(12)

        self._posture = Adw.PreferencesGroup(title="Firewall")
        self.fw_managed_row = switch_row(title="Firewall")
        self.fw_managed_row.set_subtitle("Loading…")
        self.fw_managed_row.connect(
            "notify::active",
            lambda row, *_: shield_firewall_ui.on_managed_toggled(self, row),
        )
        self._posture.add(self.fw_managed_row)
        root.append(self._posture)
        self._checkup_group = shield_checkup_ui.build_checkup_group(self)
        root.append(self._checkup_group)

        (
            self._rules_box,
            self._rules_list_group,
            self._rules_fallback,
            self.rules_buffer,
            self._rich_group,
            rich_entry,
            rich_add,
            rich_rem,
            self._fw_action_btns,
        ) = shield_firewall_ui.build_rules_section(
            on_export=self._on_export_rules,
            on_add=self._on_add_rule,
            on_delete_selected=lambda: shield_firewall_ui.present_delete_selected(self),
            on_default=self._on_ufw_default,
            on_fw_reload=self._on_firewalld_reload,
            on_choose=lambda: shield_firewall_ui.present_backend_picker(self),
        )
        shield_firewall_ui.wire_rich_rule_buttons(self, rich_entry, rich_add, rich_rem)
        root.append(self._rules_box)

        self._f2b_group = Adw.PreferencesGroup(
            title="Block repeated sign-in attempts",
            description="fail2ban bans an address for a while after too many failed sign-ins.",
        )
        self.f2b_service_row = switch_row(title="fail2ban")
        self.f2b_service_row.set_subtitle(
            "Only useful if this computer accepts sign-ins from the network, such as SSH"
        )
        self.f2b_service_row.connect("notify::active", self._on_f2b_service_toggled)
        self._f2b_group.add(self.f2b_service_row)
        reload_row = action_row(title="Apply changed fail2ban settings")
        reload_btn = make_button("Reload", row_suffix=True)
        reload_btn.connect("clicked", lambda *_: self._on_f2b_reload(False))
        clear_btn = make_button("Reload and lift all bans", row_suffix=True)
        clear_btn.connect("clicked", lambda *_: self._on_f2b_reload(True))
        reload_row.add_suffix(reload_btn)
        reload_row.add_suffix(clear_btn)
        self._f2b_group.add(reload_row)
        self._jails_header = action_row(title="Protected services")
        self._jails_header.set_subtitle("Loading…")
        self._f2b_group.add(self._jails_header)
        root.append(self._f2b_group)

        self._bans_group = Adw.PreferencesGroup(title="Banned addresses")
        unban_row = entry_row(title="Lift a ban (type the address)")
        unban_row.set_show_apply_button(True)
        unban_row.connect("apply", lambda *a: self._on_unban_entry(*a))
        self._bans_group.add(unban_row)
        self._bans_status = action_row(title="Current bans")
        self._bans_status.set_subtitle("Not loaded yet. Refreshing asks for your password.")
        load_bans = make_button("Refresh", row_suffix=True)
        load_bans.connect("clicked", lambda *_: self._on_load_bans())
        self._bans_status.add_suffix(load_bans)
        self._bans_group.add(self._bans_status)
        root.append(self._bans_group)

        self.widget = make_scrolled_page(root)

    def set_window(self, window: Gtk.Window) -> None:
        self._window = window

    def _set_status(self, text: str) -> None:
        if self._on_status:
            self._on_status(text)

    def _fail_status(self, message: str) -> bool:
        self._set_status(message)
        return False

    def refresh(self) -> None:
        def worker() -> dict[str, Any]:
            # Skip fail2ban.banned — polkit; use Refresh bans instead.
            return {
                "fw": request_firewall_status(self.client),
                "rules": request_firewall_rules(self.client),
                "f2b": request_fail2ban_status(self.client),
                "services": self.client.services_status(),
                "checkup": request_firewall_checkup(self.client),
            }

        def done(data: dict[str, Any]) -> bool:
            self._apply_data(data)
            return False

        def failed(message: str) -> bool:
            self.fw_managed_row.set_subtitle(f"Could not check: {message}")
            return False

        run_in_thread(worker, done, failed)

    def _apply_data(self, data: dict[str, Any]) -> None:
        self._loading = True
        try:
            fw_raw = data.get("fw")
            fw: dict[str, Any] = fw_raw if isinstance(fw_raw, dict) else {}
            active = str(fw.get("active") or "none")
            self._fw_active = active
            conflict = bool(fw.get("conflict"))
            shield_firewall_ui.update_firewall_posture(self, active, conflict=conflict)
            rules_raw = data.get("rules")
            rules: dict[str, Any] = rules_raw if isinstance(rules_raw, dict) else {}
            entries_raw = rules.get("entries")
            entries = (
                [e for e in entries_raw if isinstance(e, dict)]
                if isinstance(entries_raw, list)
                else []
            )
            shield_firewall_ui.rebuild_rule_rows(
                self,
                entries,
                fallback_text=str(rules.get("rules") or ""),
                backend=active,
            )
            checkup = data.get("checkup")
            shield_checkup_ui.update_checkup(self, checkup if isinstance(checkup, dict) else {})
            editable = active in {"ufw", "firewalld"} and not conflict
            self._rules_box.set_sensitive(editable)

            services_wrap = data.get("services")
            services_outer: dict[str, Any] = (
                services_wrap if isinstance(services_wrap, dict) else {}
            )
            svc_map_raw = services_outer.get("services")
            svc_map: dict[str, Any] = svc_map_raw if isinstance(svc_map_raw, dict) else {}
            f2b_svc_raw = svc_map.get("fail2ban")
            f2b_svc: dict[str, Any] = f2b_svc_raw if isinstance(f2b_svc_raw, dict) else {}
            f2b_running = bool(f2b_svc.get("running"))
            self.f2b_service_row.set_active(f2b_running)

            f2b_raw = data.get("f2b")
            f2b: dict[str, Any] = f2b_raw if isinstance(f2b_raw, dict) else {}
            jails_raw = f2b.get("jails")
            jails: list[Any] = jails_raw if isinstance(jails_raw, list) else []
            if f2b_running:
                self._jails_header.set_subtitle(
                    f"{len(jails)} jail(s)" if jails else "Running",
                )
            else:
                self._jails_header.set_subtitle("Not running")
            shield_fail2ban_ui.rebuild_jail_rows(
                self,
                [str(j) for j in jails],
                on_enable=self._on_jail_enable,
                on_disable=self._on_jail_disable,
            )
        finally:
            self._loading = False
            if self._expect_managed:
                self._expect_managed = False
                if self._fw_active not in {"ufw", "firewalld"}:
                    shield_firewall_ui._revert_switch(self, False)
                    self._set_status(
                        "The firewall did not come on. Try Choose firewall… to pick one.",
                    )

    def _on_load_bans(self) -> None:
        def worker() -> dict[str, Any]:
            return request_fail2ban_banned(self.client)

        def done(banned: dict[str, Any]) -> bool:
            jails_raw = banned.get("jails")
            jails: dict[str, Any] = jails_raw if isinstance(jails_raw, dict) else {}
            shield_fail2ban_ui.rebuild_ban_rows(self, jails, on_unban=self._on_unban_ip)
            if banned.get("ok") is False:
                self._set_status(str(banned.get("error") or "Could not load bans"))
            return False

        run_in_thread(worker, done, self._fail_status)

    def _on_export_rules(self) -> None:
        def worker() -> dict[str, Any]:
            return request_firewall_rules(self.client)

        def done(result: dict[str, Any]) -> bool:
            entries_raw = result.get("entries")
            entries = (
                [e for e in entries_raw if isinstance(e, dict)]
                if isinstance(entries_raw, list)
                else []
            )
            shield_firewall_ui.rebuild_rule_rows(
                self,
                entries,
                fallback_text=str(result.get("rules") or ""),
                backend=self._fw_active,
            )
            self._set_status("Firewall rules refreshed")
            return False

        run_in_thread(worker, done, lambda m: self._fail_status(f"Refresh failed: {m}"))

    def _on_add_rule(self) -> None:
        shield_firewall_ui.present_add_rule_dialog(self)

    def _on_ufw_default(self) -> None:
        if self._fw_active != "ufw":
            self._set_status("Default rules can only be changed while UFW is on")
            return
        shield_firewall_ui.present_ufw_default_dialog(self)

    def _on_firewalld_reload(self) -> None:
        if self._fw_active != "firewalld":
            self._set_status("Reload only works while firewalld is on")
            return
        shield_firewall_ui.confirm_and_run(
            self,
            heading="Reload firewalld?",
            body="Applies saved rule changes to the running firewall.",
            action_id="reload",
            action_label="Reload",
            worker=lambda: request_firewall_firewalld_reload(self.client),
            cli_hint="oyst-cli firewall firewalld reload --confirm",
        )

    def _on_f2b_service_toggled(self, row: Adw.SwitchRow, *_args: object) -> None:
        if self._loading:
            return
        on = row.get_active()

        def worker() -> dict[str, Any]:
            return request_services_set(self.client, "fail2ban", on=on)

        def done(result: dict[str, Any]) -> bool:
            state = "on" if on else "off"
            self._set_status(str(result.get("message") or f"fail2ban {state}"))
            self.refresh()
            return False

        run_in_thread(worker, done, self._fail_status)

    def _on_f2b_reload(self, unban: bool) -> None:
        body = (
            "Applies changed settings and lifts every current ban."
            if unban
            else "Applies changed settings. Current bans stay."
        )
        shield_firewall_ui.confirm_and_run(
            self,
            heading="Reload fail2ban?",
            body=body,
            action_id="reload",
            action_label="Reload",
            destructive=unban,
            worker=lambda: request_fail2ban_reload(self.client, unban=unban),
            cli_hint=(
                "oyst-cli fail2ban reload --unban --confirm"
                if unban
                else "oyst-cli fail2ban reload"
            ),
        )

    def _on_jail_enable(self, name: str) -> None:
        shield_firewall_ui.confirm_and_run(
            self,
            heading=f"Protect {name}?",
            body="Addresses that keep failing to sign in to this service will be banned.",
            action_id="enable",
            action_label="Enable",
            worker=lambda: request_fail2ban_jail_enable(self.client, name),
            cli_hint=f"oyst-cli fail2ban jail-control enable {name} --confirm",
        )

    def _on_jail_disable(self, name: str) -> None:
        shield_firewall_ui.confirm_and_run(
            self,
            heading=f"Stop protecting {name}?",
            body="Failed sign-ins to this service will no longer lead to a ban.",
            action_id="disable",
            action_label="Disable",
            destructive=True,
            worker=lambda: request_fail2ban_jail_disable(self.client, name),
            cli_hint=f"oyst-cli fail2ban jail-control disable {name} --confirm",
        )

    def _on_unban_entry(self, row: Adw.EntryRow, *_args: object) -> None:
        ip = row.get_text().strip()
        if ip:
            self._on_unban_ip(ip, jail=None)
            row.set_text("")

    def _on_unban_ip(self, ip: str, jail: str | None) -> None:
        shield_firewall_ui.confirm_and_run(
            self,
            heading="Lift this ban?",
            body=f"{ip} will be allowed to connect again" + (f" to {jail}" if jail else ""),
            action_id="unban",
            action_label="Unban",
            destructive=True,
            worker=lambda: request_fail2ban_unban(self.client, ip, jail=jail),
            cli_hint=f"oyst-cli fail2ban unban {ip} --confirm",
        )

    def _mutation_done(self, result: dict[str, Any], ok_msg: str) -> bool:
        if result.get("ok"):
            self._set_status(ok_msg)
            self.refresh()
        else:
            show_command_dialog(
                self._window,
                heading="That did not work",
                body=str(
                    result.get("message")
                    or result.get("error")
                    or "oysterAV gave no reason. See Activity for what ran."
                ),
            )
        return False
