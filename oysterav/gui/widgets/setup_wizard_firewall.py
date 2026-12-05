"""Setup wizard Firewall page: turn on UFW or firewalld, or leave the firewall alone."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk  # noqa: E402

from oysterav.gui import uq_copy
from oysterav.gui.widgets.plain_rows import combo_row
from oysterav.gui.widgets.common import make_button, run_in_thread
from oysterav.gui.widgets.setup_wizard_parts import note, page_intro

if TYPE_CHECKING:
    from oysterav.gui.widgets.setup_wizard import SetupWizard

_NAMES = {"ufw": "UFW", "firewalld": "firewalld"}
_KEEP = 2  # combo index of "Leave it as it is"


def build_firewall_page(wizard: SetupWizard, box: Gtk.Box) -> None:
    page_intro(
        box,
        "Firewall",
        "A firewall blocks connections coming in from the network and lets yours out. "
        "Port 22 stays open only when this computer is reached over SSH.",
    )
    wizard.firewall_status_label = note("Checking the firewall…")
    box.append(wizard.firewall_status_label)
    box.append(uq_copy.gtk_follow(wizard.firewall_status_label))

    group = Adw.PreferencesGroup(title="Firewall to use")
    wizard.firewall_backend_row = combo_row(title="Firewall")
    wizard.firewall_backend_row.set_model(
        Gtk.StringList.new(["UFW (recommended)", "firewalld", "Leave it as it is"]),
    )
    wizard.firewall_backend_row.connect("notify::selected", lambda *_: _sync_button(wizard))
    group.add(wizard.firewall_backend_row)
    box.append(group)

    wizard.firewall_hint = note()
    box.append(wizard.firewall_hint)

    wizard.firewall_apply_btn = make_button("Turn on the firewall", suggested=True)
    wizard.firewall_apply_btn.connect("clicked", lambda *_: apply_firewall_choice(wizard))
    box.append(wizard.firewall_apply_btn)

    refresh_firewall_page(wizard)


def _choice_to_backend(index: int) -> str:
    return ("ufw", "firewalld", "none")[max(0, min(index, 2))]


def firewall_status_text(det: dict[str, Any]) -> str:
    """One or two plain sentences on the firewall as it is now."""
    active = str(det.get("active") or "none")
    installed = [name for key, name in _NAMES.items() if det.get(key)]
    if det.get("conflict"):
        return "UFW and firewalld are both on. Pick one; the other is switched off."
    if active in _NAMES:
        return f"The firewall is on ({_NAMES[active]})."
    if active == "nft-direct":
        return "This computer already filters traffic with hand-made nftables rules."
    if installed:
        return f"The firewall is off. Installed: {' and '.join(installed)}."
    return "The firewall is off and no firewall is installed. The one you pick is installed."


def _sync_button(wizard: SetupWizard) -> None:
    keep = int(wizard.firewall_backend_row.get_selected()) == _KEEP
    det = getattr(wizard, "_firewall_detect", {}) or {}
    choice = _choice_to_backend(int(wizard.firewall_backend_row.get_selected()))
    already = str(det.get("active") or "") == choice and not det.get("conflict")
    wizard.firewall_apply_btn.set_sensitive(not keep and not already)
    if keep:
        wizard.firewall_hint.set_label("oysterAV won't change the firewall.")
    elif already:
        wizard.firewall_hint.set_label("Nothing to do: this firewall is already on.")
    else:
        wizard.firewall_hint.set_label(
            "Asks for your password once. If the other firewall is on, it is switched off first.",
        )


def refresh_firewall_page(wizard: SetupWizard) -> None:
    def worker() -> dict[str, Any]:
        data = dict(wizard.client.firewall_recommend())
        try:
            data["_saved_backend"] = wizard.client.config_get("firewall.managed_backend")
        except Exception:  # noqa: BLE001 — optional preference
            data["_saved_backend"] = None
        return data

    def done(data: dict[str, Any]) -> bool:
        rec = str(data.get("recommended") or "ufw")
        det_raw = data.get("detect")
        det: dict[str, Any] = det_raw if isinstance(det_raw, dict) else {}
        wizard.firewall_status_label.set_label(firewall_status_text(det))
        titles = [
            f"UFW{' (recommended)' if rec == 'ufw' else ''}",
            f"firewalld{' (recommended)' if rec == 'firewalld' else ''}",
            "Leave it as it is",
        ]
        wizard.firewall_backend_row.set_model(Gtk.StringList.new(titles))
        pref = 0 if rec == "ufw" else 1
        saved = data.get("_saved_backend")
        active = str(det.get("active") or "")
        if active == "firewalld" or saved == "firewalld":
            pref = 1
        if active == "ufw" or saved == "ufw":
            pref = 0
        if saved == "none":
            pref = _KEEP
        wizard._firewall_detect = det
        wizard.firewall_backend_row.set_selected(pref)
        _sync_button(wizard)
        return False

    def fail(message: str) -> bool:
        wizard.firewall_status_label.set_label(f"Couldn't check the firewall: {message}")
        return False

    run_in_thread(worker, done, fail)


def apply_firewall_choice(wizard: SetupWizard) -> None:
    backend = selected_firewall_backend(wizard)
    if backend is None:
        return
    name = _NAMES[backend]
    det = getattr(wizard, "_firewall_detect", {}) or {}
    will_install = not det.get(backend)

    def worker() -> dict[str, Any]:
        result = dict(wizard.client.firewall_select(backend))
        if result.get("ok") or result.get("skipped"):
            try:
                wizard.client.config_set("firewall.managed_backend", backend)
            except Exception as exc:  # noqa: BLE001 — the firewall itself is on
                result["config_error"] = str(exc)
        return result

    def done(result: dict[str, Any]) -> bool:
        wizard.firewall_apply_btn.set_sensitive(True)
        if result.get("ok") or result.get("skipped"):
            wizard._set_status(f"The firewall is on ({name}).")
        else:
            detail = " ".join(str(result.get("message") or "").split())
            wizard.firewall_hint.set_label(f"The firewall could not be turned on: {detail}")
        refresh_firewall_page(wizard)
        return False

    def fail(message: str) -> bool:
        wizard.firewall_apply_btn.set_sensitive(True)
        wizard.firewall_hint.set_label(f"The firewall could not be turned on: {message}")
        return False

    body = (
        f"{name} is {'installed and ' if will_install else ''}turned on, now and after every "
        "restart. Incoming connections are blocked and outgoing ones allowed."
    )
    if str(det.get("active") or "") == "nft-direct":
        body += " Your hand-made nftables rules are left as they are."

    dialog = Adw.MessageDialog(
        transient_for=wizard.dialog,
        heading=f"Turn on {name}?",
        body=body,
    )
    dialog.add_response("cancel", "Cancel")
    dialog.add_response("apply", "Turn on")
    dialog.set_response_appearance("apply", Adw.ResponseAppearance.SUGGESTED)
    dialog.set_default_response("cancel")
    dialog.set_close_response("cancel")

    def on_response(_dlg: Adw.MessageDialog, response: str) -> None:
        if response == "apply":
            wizard.firewall_apply_btn.set_sensitive(False)
            wizard.firewall_hint.set_label(f"Turning on {name}…")
            run_in_thread(worker, done, fail)

    dialog.connect("response", on_response)
    dialog.present()


def selected_firewall_backend(wizard: SetupWizard) -> str | None:
    """``ufw`` or ``firewalld``; None when the person chose to leave the firewall alone.

    "Leave it as it is" must change nothing: passing ``none`` on would switch an active
    firewall off.
    """
    row = getattr(wizard, "firewall_backend_row", None)
    if row is None:
        return "ufw"
    backend = _choice_to_backend(int(row.get_selected()))
    return None if backend == "none" else backend
