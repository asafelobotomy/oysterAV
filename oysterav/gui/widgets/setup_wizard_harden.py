"""Host hardening actions for the setup wizard."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from oyst_core.privilege import build_harden_plan
from oysterav.gui.widgets.common import run_in_thread, show_command_dialog
from oysterav.gui.widgets.privilege_confirm import confirm_privilege_plan
from oysterav.gui.widgets.setup_wizard_harden_page import enabled_harden_step_ids
from oysterav.gui.widgets.setup_wizard_text import format_issue_lines

if TYPE_CHECKING:
    from oysterav.gui.widgets.setup_wizard import SetupWizard


def on_apply_harden(wizard: SetupWizard, *_args: object) -> None:
    if wizard._harden_busy:
        return
    step_ids = enabled_harden_step_ids(wizard)
    plan = build_harden_plan(
        [],
        step_ids=step_ids or ["harden"],
        disclosure_only=True,
    )
    confirm_privilege_plan(
        wizard.dialog,
        plan,
        on_continue=lambda: _run_apply_harden(wizard),
        continue_label="Continue",
    )


def _run_apply_harden(wizard: SetupWizard) -> None:
    wizard._harden_busy = True
    wizard.harden_label.set_text("Applying the settings…")
    wizard._update_nav()

    def worker() -> dict[str, Any]:
        # The firewall has its own step; this one changes scanner settings only.
        return wizard.client.setup_run(
            skip_packs=True,
            skip_schedule=True,
            skip_bootstrap=True,
            skip_harden=False,
            enable_firewall=False,
            mark_complete=False,
            harden_include=enabled_harden_step_ids(wizard),
        )

    def done(result: dict[str, Any]) -> bool:
        wizard._harden_busy = False
        steps = [s for s in result.get("steps", []) if isinstance(s, dict)]
        harden_steps = [
            s
            for s in steps
            if str(s.get("step", "")).startswith("harden-")
            or s.get("step") in {"firewall-ensure", "firewall-select", "firewall-install"}
        ]
        ok_n = sum(1 for s in harden_steps if s.get("ok") or s.get("skipped"))
        soft = [s for s in harden_steps if s.get("soft_fail")]
        if soft:
            lines = [f"Applied, but {len(soft)} of {len(harden_steps)} settings did not work:"]
            lines.extend(format_issue_lines(soft, limit=4))
        else:
            del ok_n
            lines = ["The settings are applied."]
        wizard.harden_label.set_text("\n".join(lines))
        wizard._harden_ran = len(soft) < len(harden_steps) or not harden_steps
        wizard._refresh_ready_summary()
        wizard._update_nav()
        wizard._emit_changed()
        return False

    def fail(message: str) -> bool:
        wizard._harden_busy = False
        wizard.harden_label.set_text(f"The settings could not be applied: {message}")
        wizard._update_nav()
        show_command_dialog(
            wizard.dialog,
            heading="The settings could not be applied",
            body=f"{message}\n\nTry again, or run this in a terminal:",
            copy_text="oyst-cli setup run --skip-packs --skip-schedule --skip-bootstrap",
        )
        return False

    run_in_thread(worker, done, fail)
