"""Quarantine tab — review and manage isolated threats."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gtk, Pango  # noqa: E402

from oyst_core.client import OystClient
from oysterav.gui.finding_present import expires_text, stored_text
from oysterav.gui.rpc_actions import request_quarantine_add
from oysterav.gui.widgets.common import (
    clear_list_box,
    format_relative_time,
    make_button,
    make_section_heading,
    run_in_thread,
)
from oysterav.gui.widgets.plain_rows import list_row
from oysterav.gui.widgets.quarantine_withdrawn import WithdrawnBar, row_subtitle


class QuarantinePage:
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
        self._entries: list[dict[str, Any]] = []
        self._selected_id: int | None = None
        self._row_ids: dict[Gtk.ListBoxRow, int] = {}

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        root.set_margin_start(12)
        root.set_margin_end(12)
        root.set_margin_top(12)
        root.set_margin_bottom(12)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.refresh_btn = make_button("Refresh")
        self.refresh_btn.connect("clicked", lambda *_: self.refresh())
        self.add_btn = make_button("Add file…")
        self.add_btn.connect("clicked", self._on_add)
        self.restore_btn = make_button("Restore")
        self.restore_btn.set_sensitive(False)
        self.restore_btn.connect("clicked", self._on_restore)
        self.delete_btn = make_button("Delete", destructive=True)
        self.delete_btn.set_sensitive(False)
        self.delete_btn.connect("clicked", self._on_delete)
        self.purge_btn = make_button("Delete all…", destructive=True)
        self.purge_btn.set_sensitive(False)
        self.purge_btn.connect("clicked", self._on_delete_all)
        self.verify_btn = make_button("Check stored files")
        self.verify_btn.connect("clicked", self._on_verify)
        toolbar.append(self.refresh_btn)
        toolbar.append(self.add_btn)
        toolbar.append(self.restore_btn)
        toolbar.append(self.delete_btn)
        toolbar.append(self.purge_btn)
        toolbar.append(self.verify_btn)
        toolbar.append(Gtk.Box(hexpand=True))
        root.append(toolbar)
        self.withdrawn_bar = WithdrawnBar(client, self._confirm, self._after_action)
        root.append(self.withdrawn_bar.widget)

        self.paned = Gtk.Paned(orientation=Gtk.Orientation.HORIZONTAL)
        self.paned.set_hexpand(True)
        self.paned.set_vexpand(True)
        self.paned.set_position(320)

        list_box_container = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.list_box = Gtk.ListBox()
        self.list_box.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.list_box.connect("row-selected", self._on_row_selected)
        list_box_container.append(self.list_box)
        self.paned.set_start_child(list_box_container)

        detail_scroll = Gtk.ScrolledWindow()
        detail_scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.detail_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.detail_box.set_margin_start(16)
        self.detail_box.set_margin_end(16)
        self.detail_box.set_margin_top(8)

        self.empty_page = Adw.StatusPage(
            title="No quarantined items",
            description="Threats a scan locks away appear here. They cannot run or be opened.",
        )
        self.empty_page.set_icon_name("dialog-password-symbolic")
        self.detail_box.append(self.empty_page)

        self.detail_group = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        self.detail_group.set_visible(False)
        self._detail_labels: dict[str, Gtk.Label] = {}
        for key, title in (
            ("path", "Original path"),
            ("threat", "Threat"),
            ("hash", "SHA-256"),
            ("vault", "Vault path"),
            ("stored", "How it is kept"),
            ("time", "Quarantined"),
            ("expires", "Deleted for good"),
        ):
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            heading = make_section_heading(title)
            value = Gtk.Label(label="—", xalign=0)
            value.set_wrap(True)
            value.set_selectable(True)
            box.append(heading)
            box.append(value)
            self._detail_labels[key] = value
            self.detail_group.append(box)
        self.detail_box.append(self.detail_group)

        detail_scroll.set_child(self.detail_box)
        self.paned.set_end_child(detail_scroll)
        root.append(self.paned)

        self.widget = root

    def set_window(self, window: Gtk.Window) -> None:
        self._window = window

    def _set_status(self, text: str) -> None:
        if self._on_status:
            self._on_status(text)

    def refresh(self) -> None:
        run_in_thread(self.client.quarantine_list, self._apply_list, self._apply_error)

    def _apply_list(self, entries: list[dict[str, Any]]) -> bool:
        self._entries = entries
        self._row_ids.clear()
        clear_list_box(self.list_box)
        self._selected_id = None
        self.restore_btn.set_sensitive(False)
        self.delete_btn.set_sensitive(False)
        self.purge_btn.set_sensitive(bool(entries))
        self.withdrawn_bar.update(entries)

        if not entries:
            self.empty_page.set_visible(True)
            self.detail_group.set_visible(False)
            return False

        self.empty_page.set_visible(False)
        for entry in entries:
            entry_id = int(entry.get("id", 0))
            box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            box.set_margin_start(12)
            box.set_margin_end(12)
            box.set_margin_top(8)
            box.set_margin_bottom(8)
            path = entry.get("original_path", "")
            basename = path.rsplit("/", 1)[-1] if path else "?"
            title = Gtk.Label(label=basename, xalign=0)
            title.add_css_class("heading")
            title.set_ellipsize(Pango.EllipsizeMode.MIDDLE)  # long names must not push
            threat = entry.get("threat_name", "")
            when = format_relative_time(entry.get("quarantined_at"))
            row = list_row(basename, threat, when)
            self._row_ids[row] = entry_id
            subtitle = Gtk.Label(label=row_subtitle(entry, threat, when), xalign=0)
            subtitle.add_css_class("dim-label")
            subtitle.set_ellipsize(Pango.EllipsizeMode.END)  # the row out of the pane
            box.append(title)
            box.append(subtitle)
            row.set_child(box)
            self.list_box.append(row)

        first = self.list_box.get_row_at_index(0)
        if first:
            self.list_box.select_row(first)
        return False

    def _apply_error(self, message: str) -> bool:
        self._set_status(f"Could not load quarantine: {message}")
        return False

    def _on_row_selected(self, _list: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
        if row is None:
            self._selected_id = None
            self.restore_btn.set_sensitive(False)
            self.delete_btn.set_sensitive(False)
            self.detail_group.set_visible(False)
            return
        entry_id = self._row_ids.get(row) if row is not None else None
        self._selected_id = entry_id
        entry = next((e for e in self._entries if e.get("id") == self._selected_id), None)
        if not entry:
            return
        self.detail_group.set_visible(True)
        self.empty_page.set_visible(False)
        self._detail_labels["path"].set_text(str(entry.get("original_path", "")))
        self._detail_labels["threat"].set_text(str(entry.get("threat_name", "")))
        sha = str(entry.get("sha256", ""))
        self._detail_labels["hash"].set_text(f"{sha[:16]}…{sha[-8:]}" if len(sha) > 24 else sha)
        self._detail_labels["vault"].set_text(str(entry.get("vault_path", "")))
        self._detail_labels["time"].set_text(format_relative_time(entry.get("quarantined_at")))
        self._detail_labels["stored"].set_text(stored_text(entry))
        self._detail_labels["expires"].set_text(expires_text(entry))
        self.restore_btn.set_sensitive(True)
        self.delete_btn.set_sensitive(True)

    def _selected_entry(self) -> dict[str, Any] | None:
        if self._selected_id is None:
            return None
        return next((e for e in self._entries if e.get("id") == self._selected_id), None)

    def _confirm(
        self,
        heading: str,
        body: str,
        confirm_label: str,
        on_confirm: Callable[[], None],
    ) -> None:
        dialog = Adw.MessageDialog(
            transient_for=self._window,
            heading=heading,
            body=body,
        )
        dialog.add_response("cancel", "Cancel")
        dialog.add_response("confirm", confirm_label)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")
        if confirm_label.lower() in ("delete", "restore and stop flagging"):
            dialog.set_response_appearance("confirm", Adw.ResponseAppearance.DESTRUCTIVE)
        else:
            dialog.set_response_appearance("confirm", Adw.ResponseAppearance.SUGGESTED)

        def on_response(_dlg: Adw.MessageDialog, response: str) -> None:
            if response == "confirm":
                on_confirm()

        dialog.connect("response", on_response)
        dialog.present()

    def _on_add(self, *_args: object) -> None:
        dialog = Gtk.FileDialog(title="Choose file to quarantine")
        dialog.open(self._window, None, self._on_add_selected)

    def _on_add_selected(self, dialog: Gtk.FileDialog, result: object) -> None:
        from gi.repository import GLib

        try:
            file = dialog.open_finish(result)
        except GLib.Error:
            return
        if file is None:
            return
        path = file.get_path()
        if not path:
            return

        def worker() -> dict[str, Any]:
            return request_quarantine_add(self.client, path)

        def done(_: dict[str, Any]) -> bool:
            if self._on_status:
                self._on_status(f"Quarantined {path}")
            self.refresh()
            return False

        def failed(message: str) -> bool:
            if self._on_status:
                self._on_status(f"Could not quarantine that file: {message}")
            return False

        run_in_thread(worker, done, failed)

    def _on_restore(self, *_args: object) -> None:
        entry = self._selected_entry()
        if not entry or self._selected_id is None:
            return
        path = str(entry.get("original_path", ""))
        entry_id = self._selected_id

        def restore_anyway() -> None:
            run_in_thread(
                lambda: self.client.quarantine_restore(entry_id, stop_flagging=True),
                lambda dest: self._after_action(f"Restored to {dest}"),
                lambda msg: self._after_action(f"Restore failed: {msg}", error=True),
            )

        def failed(msg: str) -> bool:
            if "still detected" not in msg.lower():
                return self._after_action(f"Restore failed: {msg}", error=True)
            self._set_status("Still detected. The file stays in quarantine.")
            self._confirm(
                "Still detected",
                f"{msg[:1].upper()}{msg[1:]}.\n\nRestoring it puts a file oysterAV "
                "still thinks is harmful back on your disk, and no scan will "
                "report this exact file again.",
                "Restore and stop flagging",
                restore_anyway,
            )
            return False

        def do_restore() -> None:
            self._set_status("Checking the file with today's signatures…")
            run_in_thread(
                lambda: self.client.quarantine_restore(entry_id),
                lambda dest: self._after_action(f"Restored to {dest}"),
                failed,
            )

        self._confirm(
            "Restore file?",
            f"Put {path} back where it was? It is checked with today's signatures first, "
            "and comes back without permission to run.",
            "Restore",
            do_restore,
        )

    def _on_delete(self, *_args: object) -> None:
        entry = self._selected_entry()
        if not entry or self._selected_id is None:
            return
        path = str(entry.get("original_path", ""))
        entry_id = self._selected_id

        def do_delete() -> None:
            run_in_thread(
                lambda: self.client.quarantine_delete(entry_id),
                lambda _: self._after_action("Entry deleted"),
                lambda msg: self._after_action(f"Delete failed: {msg}", error=True),
            )

        self._confirm(
            "Delete quarantined file?",
            f"Delete {path} for good? It cannot be brought back.",
            "Delete",
            do_delete,
        )

    def _on_delete_all(self, *_args: object) -> None:
        count = len(self._entries)
        if not count:
            return

        def done(result: dict[str, Any]) -> bool:
            failed = result.get("failed") or []
            deleted = len(result.get("deleted") or [])
            if failed:
                self.refresh()
                return self._after_action(
                    f"Deleted {deleted}; {len(failed)} could not be deleted", error=True
                )
            return self._after_action(f"Deleted all {deleted} quarantined files")

        def do_delete_all() -> None:
            run_in_thread(
                self.client.quarantine_delete_all,
                done,
                lambda msg: self._after_action(f"Delete all failed: {msg}", error=True),
            )

        self._confirm(
            "Delete every quarantined file?",
            f"All {count} files are overwritten and deleted for good. They cannot be brought back.",
            "Delete all",
            do_delete_all,
        )

    def _on_verify(self, *_args: object) -> None:
        def done(result: dict[str, Any]) -> bool:
            if result.get("ok"):
                self._set_status("All quarantined files are intact")
            else:
                bad = result.get("invalid_entries", [])
                orphans = int(result.get("orphan_count") or len(result.get("orphans") or []))
                parts: list[str] = []
                if bad:
                    parts.append(f"{len(bad)} invalid")
                if orphans:
                    parts.append(f"{orphans} orphan(s)")
                detail = ", ".join(parts) if parts else "issues found"
                self._set_status(f"Some quarantined files are damaged or missing: {detail}")
            return False

        run_in_thread(self.client.quarantine_verify, done, self._apply_error)

    def _after_action(self, message: str, *, error: bool = False) -> bool:
        self._set_status(message)
        if not error:
            self.refresh()
        return False
