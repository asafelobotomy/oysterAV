"""Doctor / install / bootstrap / finish actions for the setup wizard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw  # noqa: E402

from oyst_core.maintenance import bootstrap_critical_ok
from oysterav.gui.widgets.common import run_in_thread, show_command_dialog
from oysterav.gui.widgets.runtime_ui import bootstrap_runtime_from_gui
from oysterav.gui.widgets.schedule_ui import apply_schedule_timer
from oysterav.gui.widgets.setup_wizard_text import format_check_summary, runtime_note

if TYPE_CHECKING:
    from oysterav.gui.widgets.setup_wizard import SetupWizard

# Same steps the Finish button runs: mark complete only (no packs, harden or firewall).
FINISH_RETRY_HINT = (
    "oyst-cli setup run --skip-packs --skip-schedule --skip-bootstrap "
    "--skip-harden --no-enable-firewall"
)


def finished_note(ok_count: int, total: int) -> str:
    if ok_count >= total:
        return "Done."
    return f"Done, but {total - ok_count} of {total} steps did not finish. Details are in Reports."


def run_doctor(wizard: SetupWizard) -> None:
    wizard._doctor_running = True
    wizard._doctor_done = False
    wizard.check_spinner.set_visible(True)
    wizard.check_spinner.start()
    wizard.check_label.set_text(format_check_summary(wizard._setup, running=True))
    wizard._update_nav()

    def worker() -> dict[str, Any]:
        packs = wizard.client.doctor()
        setup = wizard.client.setup_status()
        try:
            runtime = wizard.client.runtime_status()
        except RuntimeError:
            runtime = {}
        return {"packs": packs, "setup": setup, "runtime": runtime}

    run_in_thread(
        worker,
        lambda data: apply_doctor(wizard, data),
        lambda message: apply_doctor_error(wizard, message),
    )


def apply_doctor(wizard: SetupWizard, data: dict[str, Any]) -> bool:
    wizard._packs = list(data.get("packs", []))
    wizard._setup = dict(data.get("setup", {}))
    raw_runtime = data.get("runtime")
    runtime: dict[str, Any] = raw_runtime if isinstance(raw_runtime, dict) else {}
    wizard.pack_list.set_packs(wizard._packs, runtime=runtime)
    wizard.runtime_status_label.set_text(runtime_note(runtime))
    wizard._doctor_running = False
    wizard._doctor_done = True
    wizard.check_spinner.stop()
    wizard.check_spinner.set_visible(False)
    wizard.check_label.set_text(format_check_summary(wizard._setup))
    wizard.welcome_status.set_text(format_check_summary(wizard._setup))
    wizard._refresh_install_gate()
    wizard._refresh_ready_summary()
    wizard._update_nav()
    return False


def apply_doctor_error(wizard: SetupWizard, message: str) -> bool:
    wizard._doctor_running = False
    wizard._doctor_done = True
    wizard.check_spinner.stop()
    wizard.check_spinner.set_visible(False)
    wizard.check_label.set_text(f"Couldn't check the security tools: {message}")
    wizard.welcome_status.set_text(f"Couldn't check the security tools: {message}")
    wizard._update_nav()
    return False


def _store_setup(wizard: SetupWizard, setup: object) -> None:
    if isinstance(setup, dict):
        wizard._setup = dict(setup)


def on_packs_changed(wizard: SetupWizard) -> None:
    wizard._packs = wizard.pack_list.get_packs()

    def refresh_ui() -> None:
        wizard._refresh_install_gate()
        wizard.check_label.set_text(format_check_summary(wizard._setup))
        wizard.welcome_status.set_text(format_check_summary(wizard._setup))
        wizard._refresh_ready_summary()
        wizard._update_nav()

    def done(setup: object) -> bool:
        _store_setup(wizard, setup)
        refresh_ui()
        return False

    def failed(message: str) -> bool:
        wizard._set_status(f"Couldn't check the security tools again: {message}")
        refresh_ui()
        return False

    # setup.status runs doctor_all (slow); keep it off the GTK main loop.
    run_in_thread(wizard.client.setup_status, done, failed)
    wizard._emit_changed()


def on_install_skip(wizard: SetupWizard, *_args: object) -> None:
    wizard._install_skipped = True
    wizard.install_warning.set_revealed(False)
    wizard._update_nav()

    def worker() -> dict[str, Any]:
        wizard.client.config_set("setup.skipped_steps", "required_packs")
        return wizard.client.setup_status()

    def done(setup: object) -> bool:
        _store_setup(wizard, setup)
        wizard._refresh_ready_summary()
        wizard._update_nav()
        return False

    def failed(message: str) -> bool:
        wizard._set_status(f"Couldn't save that choice: {message}")
        return False

    run_in_thread(worker, done, failed)


def set_bootstrap_busy(wizard: SetupWizard, busy: bool) -> None:
    wizard._bootstrap_busy = busy
    wizard.bootstrap_primary_btn.set_sensitive(not busy)
    wizard.bootstrap_secondary_btn.set_sensitive(not busy)
    wizard._update_nav()


def on_full_bootstrap(wizard: SetupWizard, *_args: object) -> None:
    if wizard._bootstrap_busy:
        return
    set_bootstrap_busy(wizard, True)
    wizard.bootstrap_label.set_text("Installing tools and downloading virus definitions…")

    def on_complete(steps: list[dict[str, Any]]) -> None:
        ok_count = sum(1 for r in steps if r.get("ok"))
        wizard.bootstrap_label.set_text(finished_note(ok_count, len(steps)))
        sig_ok = any(s.get("step") == "signatures" and s.get("ok") for s in steps)
        maint_ok = False
        for s in steps:
            if s.get("step") != "maintenance":
                continue
            details = s.get("details")
            if isinstance(details, list) and bootstrap_critical_ok(details):
                maint_ok = True
                break
        wizard._bootstrap_ran = sig_ok or maint_ok
        set_bootstrap_busy(wizard, False)
        run_doctor(wizard)
        wizard._emit_changed()

    def on_error(message: str) -> None:
        wizard.bootstrap_label.set_text(f"That didn't work: {message}")
        set_bootstrap_busy(wizard, False)

    bootstrap_runtime_from_gui(
        wizard.client,
        window=wizard._parent_window,
        parent=wizard.dialog,
        on_status=wizard._set_status,
        on_complete=on_complete,
        on_error=on_error,
        update_signatures=True,
        run_maintenance=True,
        progress_button=wizard.bootstrap_primary_btn,
        progress_verb="Installing",
    )


def on_bootstrap_only(wizard: SetupWizard, *_args: object) -> None:
    if wizard._bootstrap_busy:
        return
    set_bootstrap_busy(wizard, True)
    wizard.bootstrap_label.set_text("Downloading virus definitions…")

    def done(steps: list[dict[str, object]]) -> bool:
        ok_count = sum(1 for s in steps if s.get("ok"))
        wizard.bootstrap_label.set_text(finished_note(ok_count, len(steps)))
        wizard._bootstrap_ran = bootstrap_critical_ok(steps)
        set_bootstrap_busy(wizard, False)
        run_doctor(wizard)
        wizard._emit_changed()
        return False

    def on_error(message: str) -> bool:
        set_bootstrap_busy(wizard, False)
        wizard.bootstrap_label.set_text(f"That didn't work: {message}")
        return False

    run_in_thread(
        lambda: wizard.client.maintenance_bootstrap(skip_lynis=True),
        done,
        on_error,
    )


def on_schedule_install(wizard: SetupWizard, *_args: object) -> None:
    profile, frequency, at_time = wizard._selected_schedule()

    wizard.schedule_label.set_text("Turning on the scheduled scan…")
    wizard.schedule_btn.set_sensitive(False)

    def apply_worker() -> dict[str, Any]:
        wizard.client.config_set("schedule.profile", profile)
        wizard.client.config_set("schedule.frequency", frequency)
        wizard.client.config_set("schedule.time", at_time)
        wizard.client.config_set("schedule.enabled", "true")
        return wizard.client.schedule_apply(smoke_test=True)

    def on_complete(result: dict[str, Any]) -> None:
        wizard.schedule_btn.set_sensitive(True)

        def apply_status(status: dict[str, Any]) -> bool:
            wizard._apply_schedule_ui(status)
            wizard._emit_changed()
            return False

        def apply_fallback(_message: str) -> bool:
            wizard._apply_schedule_ui(result)
            wizard._emit_changed()
            return False

        run_in_thread(wizard.client.schedule_status, apply_status, apply_fallback)

    def on_error(message: str) -> None:
        wizard.schedule_btn.set_sensitive(True)
        wizard.schedule_label.set_text(f"The scheduled scan could not be turned on: {message}")

    def on_cancel() -> None:
        wizard.schedule_btn.set_sensitive(True)
        wizard.schedule_label.set_text("Cancelled. The scheduled scan was not changed.")

    apply_schedule_timer(
        wizard.client,
        window=wizard._parent_window,
        parent=wizard.dialog,
        smoke_test=True,
        on_status=wizard._set_status,
        on_error=on_error,
        on_complete=on_complete,
        on_cancel=on_cancel,
        apply_worker=apply_worker,
    )


def finish_gaps(wizard: SetupWizard) -> list[str]:
    gaps: list[str] = []
    if wizard._setup.get("missing_signatures"):
        gaps.append("Virus definitions have not been downloaded, so scans can't find anything")
    elif wizard._full_mode and not wizard._bootstrap_ran:
        gaps.append("Virus definitions were not updated")
    if not wizard._schedule_installed:
        gaps.append("No scheduled scan is on")
    if not wizard._harden_ran:
        gaps.append("The safe scanner settings were not applied")
    if wizard._setup.get("helper_missing"):
        gaps.append("oysterAV's admin helper is missing or out of date")
    return gaps


def finish_setup(wizard: SetupWizard, *, mark_complete: bool = True) -> None:
    if wizard._dismissed or wizard._finish_pending:
        return
    if mark_complete:
        gaps = finish_gaps(wizard)
        if gaps:
            confirm_finish_with_gaps(wizard, gaps)
            return
    complete_finish(wizard, mark_complete=mark_complete)


def confirm_finish_with_gaps(wizard: SetupWizard, gaps: list[str]) -> None:
    wizard._finish_pending = True
    wizard._update_nav()
    body = "You can finish now and do these later in Settings:\n\n" + "\n".join(
        f"• {g}" for g in gaps
    )
    dialog = Adw.MessageDialog(
        transient_for=wizard.dialog,
        heading="Finish with these left open?",
        body=body,
    )
    dialog.add_response("back", "Go back")
    dialog.add_response("finish", "Finish anyway")
    dialog.set_response_appearance("finish", Adw.ResponseAppearance.SUGGESTED)
    dialog.set_default_response("back")
    dialog.set_close_response("back")

    def on_response(_dlg: Adw.MessageDialog, response: str) -> None:
        wizard._finish_pending = False
        wizard._update_nav()
        if response == "finish":
            complete_finish(wizard, mark_complete=True)

    dialog.connect("response", on_response)
    dialog.present()


def complete_finish(wizard: SetupWizard, *, mark_complete: bool = True) -> None:
    if wizard._dismissed:
        return
    wizard._dismissed = True
    if not mark_complete:
        _close_wizard(wizard)
        return
    auto_quarantine = wizard.auto_quarantine.get_active()
    wizard._finish_pending = True
    wizard._update_nav()

    def worker() -> dict[str, Any]:
        return wizard.client.setup_run(
            skip_packs=True,
            skip_schedule=True,
            skip_bootstrap=True,
            skip_harden=True,
            enable_firewall=False,
            auto_quarantine=auto_quarantine,
            mark_complete=True,
        )

    def done(_result: object) -> bool:
        wizard._finish_pending = False
        _close_wizard(wizard)
        return False

    def failed(message: str) -> bool:
        wizard._finish_pending = False
        wizard._dismissed = False
        wizard._update_nav()
        wizard._set_status(f"Setup could not be finished: {message}")
        show_command_dialog(
            wizard.dialog,
            heading="Setup could not be finished",
            body=f"{message}\n\nTry Finish again, or run this in a terminal:",
            copy_text=FINISH_RETRY_HINT,
        )
        return False

    run_in_thread(worker, done, failed)


def _close_wizard(wizard: SetupWizard) -> None:
    wizard.dialog.destroy()
    if wizard._on_complete:
        wizard._on_complete()
    elif wizard._on_changed:
        wizard._on_changed()
