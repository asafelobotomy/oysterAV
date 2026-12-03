"""Settings Services / Auth UI helpers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oyst_core.client import OystClient
from oyst_core.services import SERVICE_NAMES
from oysterav.gui.widgets.plain_rows import action_row, switch_row
from oysterav.gui.rpc_actions import (
    request_auth_grant,
    request_auth_revoke,
    request_auth_status,
    request_helper_install,
    request_services_set,
    request_services_status,
)
from oysterav.gui.widgets.common import make_button, run_in_thread, show_command_dialog

_SERVICE_TITLES = {
    "clamd": "Background virus scanner",
    "clamonacc": "Real-time protection",
    "freshclam-timer": "Automatic virus definition updates",
    "fail2ban": "Block repeated sign-in attempts (fail2ban)",
    "maldet-monitor": "Malware Detect folder watch",
    "schedule-linger": "Run scheduled scans while signed out",
    "protection": "Tamper protection",
}


def build_services_group(
    client: OystClient,
    *,
    window: Gtk.Window | None,
    on_status: Callable[[str], None] | None,
) -> tuple[Adw.PreferencesGroup, Callable[[], None]]:
    """Build Services preferences group; returns (group, refresh_fn)."""
    group = Adw.PreferencesGroup(
        title="Background services",
        description="The jobs oysterAV relies on. Changing one may ask for your password.",
    )
    helper_row = action_row(
        title="Admin helper",
        subtitle="Checking…",
    )
    install_btn = make_button("Install")
    install_btn.set_valign(Gtk.Align.CENTER)
    install_btn.add_css_class("suggested-action")
    helper_row.add_suffix(install_btn)
    group.add(helper_row)

    auth_switch = switch_row(
        title="Start services without a password",
        subtitle="Checking…",
    )
    group.add(auth_switch)

    switches: dict[str, Adw.SwitchRow] = {}
    status_rows: dict[str, Adw.ActionRow] = {}
    # Tamper protection first: it is what keeps the rest on.
    for name in sorted(SERVICE_NAMES, key=lambda n: n != "protection"):
        title = _SERVICE_TITLES.get(name, name)
        if name == "clamonacc":
            # Enable/disable lives under Real-time (single control plane).
            row = action_row(title=title)
            row.set_subtitle("—")
            status_rows[name] = row
            group.add(row)
            continue
        row = switch_row(title=title)
        row.set_subtitle("—")
        switches[name] = row
        group.add(row)

    state: dict[str, Any] = {"loading": True, "helper_ok": False}

    def _status(msg: str) -> None:
        if on_status:
            on_status(msg)

    def _service_subtitle(name: str, info: dict[str, Any], *, helper_ok: bool) -> str:
        if name == "schedule-linger":
            running = bool(info.get("running"))
            return (
                "On: scheduled scans run even when you are signed out"
                if running
                else "Off: scheduled scans only run while you are signed in"
            )
        if not helper_ok:
            return "Needs the admin helper. Use Install above."
        if name == "protection":
            note = str((info.get("details") or {}).get("note") or "Off")
            return f"{note}. Keeps the scanners on and the protection settings locked."
        running = bool(info.get("running"))
        enabled = bool(info.get("enabled"))
        base = "Running" if running else "Stopped"
        if enabled:
            base += ", starts with the computer"
        details = info.get("details") or {}
        if name == "clamonacc":
            unit_hint = "Switch it on or off under Real-time protection"
            if not running:
                nested = details.get("details") if isinstance(details, dict) else None
                if isinstance(nested, dict) and not nested.get("clamd_running"):
                    return f"{base}. It needs the background virus scanner running. {unit_hint}"
                paths: list[Any] = []
                if isinstance(nested, dict):
                    paths = list(nested.get("configured_paths") or [])
                elif isinstance(details, dict):
                    paths = list(details.get("configured_paths") or [])
                if not paths:
                    return f"{base}. Add folders to watch under Real-time protection."
            return f"{base}. {unit_hint}."
        if name == "maldet-monitor" and not running:
            overlaps = details.get("clamonacc_overlaps") if isinstance(details, dict) else None
            if overlaps:
                return f"{base}. Its folders are already covered by real-time protection."
            if isinstance(details, dict) and details.get("inotify_tools") is False:
                return f"{base}. Install the inotify-tools package to use it."
        return base

    def refresh() -> None:
        state["loading"] = True

        def worker() -> dict[str, Any]:
            return {
                "services": request_services_status(client),
                "auth": request_auth_status(client),
            }

        def done(payload: dict[str, Any]) -> bool:
            services = (payload.get("services") or {}).get("services") or {}
            auth = payload.get("auth") or {}
            helper = auth.get("helper") or {}
            grant = auth.get("service_lifecycle") or {}
            helper_ok = bool(helper.get("installed") and helper.get("policy_current", True))
            state["helper_ok"] = helper_ok
            if helper_ok:
                helper_row.set_subtitle("Installed and up to date")
                install_btn.set_label("Reinstall")
                install_btn.remove_css_class("suggested-action")
            elif helper.get("installed"):
                helper_row.set_subtitle("Installed, but it needs updating to match this version")
                install_btn.set_label("Update")
                install_btn.add_css_class("suggested-action")
            else:
                helper_row.set_subtitle(
                    "Not installed. Anything that needs your password will fail until it is."
                )
                install_btn.set_label("Install")
                install_btn.add_css_class("suggested-action")
            install_btn.set_sensitive(True)
            if grant.get("granted"):
                expires = grant.get("expires") or "unknown"
                auth_switch.set_subtitle(
                    f"On until {expires}. Turning protection off still asks for your password. "
                    "This makes it a little easier for malware in your account to interfere."
                )
            elif grant.get("expired"):
                auth_switch.set_subtitle("This has run out. Switch it on again for another 7 days.")
            else:
                auth_switch.set_subtitle(
                    "Off. When on, starting the scanner services skips the password for 7 days. "
                    "Turning protection off always asks."
                )
            state["loading"] = True
            auth_switch.set_active(bool(grant.get("granted")))
            auth_switch.set_sensitive(True)
            for name, row in switches.items():
                info = services.get(name) or {}
                running = bool(info.get("running"))
                row.set_active(running)
                row.set_subtitle(_service_subtitle(name, info, helper_ok=helper_ok))
                row.set_sensitive(helper_ok or name == "schedule-linger")
            for name, row in status_rows.items():
                info = services.get(name) or {}
                row.set_subtitle(_service_subtitle(name, info, helper_ok=helper_ok))
            state["loading"] = False
            return False

        def failed(message: str) -> bool:
            helper_row.set_subtitle(f"Could not check: {message}")
            state["helper_ok"] = False
            install_btn.set_sensitive(True)
            auth_switch.set_sensitive(False)
            for row in switches.values():
                row.set_sensitive(False)
            state["loading"] = False
            return False

        run_in_thread(worker, done, failed)

    def _on_install(*_a: object) -> None:
        def start() -> None:
            install_btn.set_sensitive(False)
            _status("Installing the admin helper. You may be asked for your password.")

            def worker() -> dict[str, Any]:
                return request_helper_install(client)

            def done(result: dict[str, Any]) -> bool:
                install_btn.set_sensitive(True)
                if result.get("ok"):
                    _status("Admin helper installed")
                else:
                    msg = str(result.get("message") or "Helper install failed")
                    _status(msg)
                    if "user-writable" in msg or "Refusing" in msg:
                        show_command_dialog(
                            window,
                            heading="Helper install refused",
                            body=(
                                f"{msg}\n\n"
                                "Install oysterAV from a distro package or a root-owned "
                                "prefix so the helper can embed a non-user-writable "
                                "oyst_core (development checkouts cannot be used)."
                            ),
                            copy_text="oyst-cli install-privileged-helper",
                        )
                refresh()
                return False

            def failed(message: str) -> bool:
                install_btn.set_sensitive(True)
                _status(f"Helper install failed: {message}")
                if "user-writable" in message or "Refusing" in message:
                    show_command_dialog(
                        window,
                        heading="Helper install refused",
                        body=(
                            f"{message}\n\n"
                            "Install oysterAV from a distro package or a root-owned "
                            "prefix so the helper can embed a non-user-writable "
                            "oyst_core (development checkouts cannot be used)."
                        ),
                        copy_text="oyst-cli install-privileged-helper",
                    )
                return False

            run_in_thread(worker, done, failed)

        if window is None:
            start()
            return
        dialog = Adw.MessageDialog(
            transient_for=window,
            heading="Install the admin helper",
            body="Your password is needed to install the helper oysterAV uses for admin tasks.",
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", "Install")
        dialog.set_default_response("confirm")
        dialog.set_response_appearance("confirm", Adw.ResponseAppearance.SUGGESTED)
        dialog.connect(
            "response",
            lambda _d, r: start() if r == "confirm" else None,
        )
        dialog.present()

    def _on_auth_notify(*_a: object) -> None:
        if state.get("loading"):
            return
        want_on = bool(auth_switch.get_active())

        def start() -> None:
            auth_switch.set_sensitive(False)

            def worker() -> dict[str, Any]:
                if want_on:
                    return request_auth_grant(client)
                return request_auth_revoke(client)

            def done(result: dict[str, Any]) -> bool:
                auth_switch.set_sensitive(True)
                if result.get("ok"):
                    _status(
                        "Starting services without a password is " + ("on" if want_on else "off")
                    )
                else:
                    _status(str(result.get("message") or "Auth change failed"))
                    state["loading"] = True
                    auth_switch.set_active(not want_on)
                    state["loading"] = False
                refresh()
                return False

            def failed(message: str) -> bool:
                auth_switch.set_sensitive(True)
                state["loading"] = True
                auth_switch.set_active(not want_on)
                state["loading"] = False
                _status(f"Could not change that: {message}")
                return False

            run_in_thread(worker, done, failed)

        if window is None:
            start()
            return
        dialog = Adw.MessageDialog(
            transient_for=window,
            heading="Start services without a password",
            body=(
                "For 7 days, starting the scanner services will not ask for your password."
                if want_on
                else "Starting the scanner services will ask for your password again."
            ),
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", "Continue")
        dialog.set_default_response("confirm")
        dialog.set_response_appearance("confirm", Adw.ResponseAppearance.SUGGESTED)

        def on_response(_d: Adw.MessageDialog, response: str) -> None:
            if response == "confirm":
                start()
            else:
                state["loading"] = True
                auth_switch.set_active(not want_on)
                state["loading"] = False

        dialog.connect("response", on_response)
        dialog.present()

    install_btn.connect("clicked", _on_install)
    auth_switch.connect("notify::active", _on_auth_notify)

    def _bind_switch(name: str, row: Adw.SwitchRow) -> None:
        def on_notify(*_a: object) -> None:
            if state.get("loading"):
                return
            if not state.get("helper_ok") and name != "schedule-linger":
                state["loading"] = True
                row.set_active(False)
                state["loading"] = False
                _status("Install the admin helper first")
                return
            want_on = bool(row.get_active())
            row.set_sensitive(False)

            def worker() -> dict[str, Any]:
                return request_services_set(client, name, on=want_on)

            def done(result: dict[str, Any]) -> bool:
                row.set_sensitive(bool(state.get("helper_ok")) or name == "schedule-linger")
                if result.get("ok"):
                    _status(f"{name}: {'on' if want_on else 'off'}")
                else:
                    _status(str(result.get("message") or f"{name} failed"))
                    state["loading"] = True
                    row.set_active(not want_on)
                    state["loading"] = False
                refresh()
                return False

            def failed(message: str) -> bool:
                row.set_sensitive(bool(state.get("helper_ok")) or name == "schedule-linger")
                state["loading"] = True
                row.set_active(not want_on)
                state["loading"] = False
                _status(f"{name} failed: {message}")
                return False

            run_in_thread(worker, done, failed)

        row.connect("notify::active", on_notify)

    for svc_name, row in switches.items():
        _bind_switch(svc_name, row)

    return group, refresh
