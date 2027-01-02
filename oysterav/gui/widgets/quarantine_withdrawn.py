"""Quarantine tab: the bar offering back files whose rule was withdrawn (a false alarm)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from oyst_core.client import OystClient  # noqa: E402
from oysterav.gui.widgets.common import run_in_thread  # noqa: E402
from oysterav.gui.widgets.plain_rows import banner  # noqa: E402

WITHDRAWN_MARK = "Rule withdrawn, likely a false alarm"


def withdrawn_count(entries: list[dict[str, Any]]) -> int:
    return sum(1 for e in entries if e.get("rule_withdrawn") is True)


def bar_title(count: int) -> str:
    if count == 1:
        return (
            "1 file was flagged by a rule its publisher has since withdrawn. "
            "It is very likely a false alarm."
        )
    return (
        f"{count} files were flagged by a rule its publisher has since withdrawn. "
        "They are very likely false alarms."
    )


def row_subtitle(entry: dict[str, Any], threat: str, when: str) -> str:
    if entry.get("rule_withdrawn") is True:  # first: the end of a long line is cut off
        return f"{WITHDRAWN_MARK} · {when} · {threat}"
    return f"{threat} · {when}"


def result_text(result: dict[str, Any]) -> tuple[str, bool]:
    """(status line, is it an error) for a quarantine.restore_withdrawn answer."""
    restored = int(result.get("restored") or 0)
    failed = list(result.get("failed") or [])
    if failed:
        why = str(failed[0].get("error") or "failed") if isinstance(failed[0], dict) else "failed"
        return f"Restored {restored}; {len(failed)} stayed in quarantine ({why})", True
    return f"Restored {restored} file{'s' if restored != 1 else ''} to where they were", False


class WithdrawnBar:
    """An Adw.Banner with "Restore them…", shown only while such entries exist."""

    def __init__(
        self,
        client: OystClient,
        confirm: Callable[[str, str, str, Callable[[], None]], None],
        after: Callable[..., bool],
    ) -> None:
        self._client = client
        self._confirm = confirm
        self._after = after
        self._count = 0
        self.widget = banner()
        self.widget.set_button_label("Restore them…")
        self.widget.connect("button-clicked", self._on_clicked)

    def update(self, entries: list[dict[str, Any]]) -> None:
        self._count = withdrawn_count(entries)
        self.widget.set_title(bar_title(self._count) if self._count else "")
        self.widget.set_revealed(self._count > 0)

    def _on_clicked(self, *_args: object) -> None:
        if not self._count:
            return

        def done(result: dict[str, Any]) -> bool:
            text, error = result_text(result)
            if error:
                self._after("Restored what could be restored", error=False)  # reload the list
            return self._after(text, error=error)

        def go() -> None:
            run_in_thread(
                self._client.quarantine_restore_withdrawn,
                done,
                lambda msg: self._after(f"Restore failed: {msg}", error=True),
            )

        self._confirm(
            "Restore the files a withdrawn rule flagged?",
            f"{self._count} file{'s go' if self._count != 1 else ' goes'} back to where "
            "they were found, able to run as before. Each is checked against today's "
            "signatures first, and any that is still detected stays in quarantine.",
            "Restore",
            go,
        )


__all__ = ["WithdrawnBar", "bar_title", "result_text", "row_subtitle", "withdrawn_count"]
