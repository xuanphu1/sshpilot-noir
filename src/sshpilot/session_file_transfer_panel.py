"""Section B: Dedicated per-session File Transfer panel & async transfer queue.

Reuses SSH Pilot's daemon-backed :class:`~sshpilot.daemon_sftp_backend.DaemonSftpManager`
(native OpenSSH ``ssh -s sftp`` + daemon ``TransferRuntime``) so multi-hop
``ProxyJump``, ``ProxyCommand``, SSH keys, SSH Agent, existing password
authentication, non-standard ports, ``Include`` directives, and ControlMaster
multiplexing all work automatically without storing plaintext passwords or
modifying ``~/.ssh/config``.
"""

from __future__ import annotations

import logging
import os
import time
from gettext import gettext as _
from typing import Callable, Dict, List, Optional, Sequence, Tuple

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango

from . import icon_utils
from .accessibility import label_icon_button
from .api.connection_identity import file_manager_connection_id
from .api.models.transfers import TransferDirection
from .core.transfers.queue_model import (
    SessionTransferDirection,
    SessionTransferRecord,
    SessionTransferStatus,
    TransferRateTracker,
    TransferSpecItem,
    build_download_items,
    build_upload_items,
    describe_transfer_items,
    format_bytes,
    format_transfer_metrics,
    is_valid_remote_directory,
    join_remote_path,
    new_session_transfer_id,
    parent_remote_path,
    resolve_upload_destination,
)
from .file_manager.common import FileEntry
from .file_manager.transfer_progress import progress_key_for_future
from .session_tools_panel import ensure_session_tools_panel_css

logger = logging.getLogger(__name__)

_FILE_PANEL_CSS = """
.sft-toolbar {
    padding: 4px 8px;
    border-bottom: 1px solid alpha(currentColor, 0.08);
}
.sft-path-entry {
    font-family: monospace;
    font-size: 0.86em;
    min-height: 28px;
}
.sft-entry-row {
    padding: 4px 8px;
}
.sft-drop-highlight {
    outline: 2px dashed @accent_bg_color;
    outline-offset: -4px;
    background-color: alpha(@accent_bg_color, 0.06);
}
.sft-queue-header {
    padding: 5px 10px;
    border-top: 1px solid alpha(currentColor, 0.10);
    border-bottom: 1px solid alpha(currentColor, 0.08);
    background-color: alpha(currentColor, 0.03);
}
.sft-xfer-card {
    padding: 8px 10px;
    border-radius: 8px;
    background-color: alpha(currentColor, 0.04);
    border: 1px solid alpha(currentColor, 0.08);
}
.sft-xfer-title {
    font-weight: 600;
    font-size: 0.88em;
}
.sft-xfer-metrics {
    font-size: 0.80em;
    opacity: 0.82;
}
.sft-xfer-error {
    padding: 4px 6px;
    border-radius: 5px;
    background-color: alpha(@error_color, 0.10);
    color: @error_color;
    font-size: 0.80em;
}
.sft-selection-bar {
    padding: 4px 8px;
    border-top: 1px solid alpha(currentColor, 0.08);
    background-color: alpha(currentColor, 0.02);
}
"""

_css_installed_displays: set = set()


def _ensure_file_panel_css() -> None:
    ensure_session_tools_panel_css()
    display = Gdk.Display.get_default()
    if display is None:
        return
    key = id(display)
    if key in _css_installed_displays:
        return
    try:
        provider = Gtk.CssProvider()
        provider.load_from_data(_FILE_PANEL_CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        _css_installed_displays.add(key)
    except Exception:
        logger.debug("Could not install session file transfer CSS", exc_info=True)


def _extract_dropped_local_paths(value) -> List[str]:
    """Extract local filesystem paths from a GTK4 DropTarget value."""
    paths: List[str] = []
    raw = value
    if isinstance(raw, GObject.Value):
        try:
            raw = raw.get_boxed() or raw.get_object()
        except Exception:
            try:
                raw = raw.get_object()
            except Exception:
                raw = None

    if isinstance(raw, Gdk.FileList):
        for gfile in raw.get_files():
            p = gfile.get_path() if gfile is not None else None
            if p:
                paths.append(p)
    elif isinstance(raw, Gio.File):
        p = raw.get_path()
        if p:
            paths.append(p)
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, Gio.File):
                p = item.get_path()
                if p:
                    paths.append(p)
            elif isinstance(item, str) and item:
                paths.append(item)
    return paths


def _show_text_input_dialog(
    *,
    parent: Optional[Gtk.Window],
    title: str,
    subtitle: str,
    field_label: str,
    initial_text: str,
    confirm_label: str,
    on_confirm: Callable[[str], None],
) -> None:
    """Present a lightweight Adw.Window prompt for a single text value."""
    dialog = Adw.Window(
        title=title,
        modal=True,
        default_width=400,
        resizable=False,
    )
    if parent is not None and isinstance(parent, Gtk.Window):
        dialog.set_transient_for(parent)

    outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
    header = Adw.HeaderBar()
    header.set_show_start_title_buttons(False)
    header.set_show_end_title_buttons(False)

    cancel_btn = Gtk.Button(label=_("Cancel"))
    cancel_btn.connect("clicked", lambda _b: dialog.close())
    header.pack_start(cancel_btn)

    confirm_btn = Gtk.Button(label=confirm_label)
    confirm_btn.add_css_class("suggested-action")
    header.pack_end(confirm_btn)
    outer.append(header)

    body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    body.set_margin_top(14)
    body.set_margin_bottom(16)
    body.set_margin_start(16)
    body.set_margin_end(16)

    if subtitle:
        sub = Gtk.Label(label=subtitle)
        sub.set_xalign(0.0)
        sub.set_wrap(True)
        sub.add_css_class("dim-label")
        sub.add_css_class("caption")
        body.append(sub)

    group = Adw.PreferencesGroup()
    entry_row = Adw.EntryRow(title=field_label)
    entry_row.set_text(initial_text or "")
    group.add(entry_row)
    body.append(group)

    def _submit(*_args) -> None:
        text = entry_row.get_text().strip()
        if not text:
            return
        dialog.close()
        on_confirm(text)

    confirm_btn.connect("clicked", _submit)
    entry_row.connect("entry-activated", _submit)

    outer.append(body)
    dialog.set_content(outer)
    dialog.present()


def _show_confirm_delete_dialog(
    *,
    parent: Optional[Gtk.Window],
    heading: str,
    body: str,
    on_confirmed: Callable[[], None],
) -> None:
    """Confirm destructive remote deletion across libadwaita versions."""
    if hasattr(Adw, "AlertDialog") and parent is not None:
        dialog = Adw.AlertDialog(heading=heading, body=body)
        dialog.add_response("cancel", _("Cancel"))
        dialog.add_response("delete", _("Delete"))
        dialog.set_response_appearance("delete", Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_default_response("cancel")
        dialog.set_close_response("cancel")

        def _on_response(_dlg, response: str) -> None:
            if response == "delete":
                on_confirmed()

        dialog.connect("response", _on_response)
        dialog.present(parent)
        return

    # Fallback for older libadwaita or headless windows
    win = Adw.Window(title=heading, modal=True, default_width=380, resizable=False)
    if parent is not None and isinstance(parent, Gtk.Window):
        win.set_transient_for(parent)
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    box.set_margin_top(16)
    box.set_margin_bottom(16)
    box.set_margin_start(16)
    box.set_margin_end(16)
    lbl = Gtk.Label(label=body)
    lbl.set_wrap(True)
    lbl.set_xalign(0.0)
    box.append(lbl)
    btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    btns.set_halign(Gtk.Align.END)
    c_btn = Gtk.Button(label=_("Cancel"))
    c_btn.connect("clicked", lambda _b: win.close())
    d_btn = Gtk.Button(label=_("Delete"))
    d_btn.add_css_class("destructive-action")

    def _do_delete(_b) -> None:
        win.close()
        on_confirmed()

    d_btn.connect("clicked", _do_delete)
    btns.append(c_btn)
    btns.append(d_btn)
    box.append(btns)
    win.set_content(box)
    win.present()


def _open_native_files_chooser(
    parent: Optional[Gtk.Window],
    title: str,
    on_selected: Callable[[List[str]], None],
) -> None:
    """Open native multi-file chooser directly (Gtk.FileDialog with fallback)."""
    if hasattr(Gtk, "FileDialog"):
        dialog = Gtk.FileDialog()
        dialog.set_title(title)

        def _finish(dlg, result) -> None:
            try:
                files = dlg.open_multiple_finish(result)
            except GLib.Error:
                return
            if files is None:
                return
            selected: List[str] = []
            for idx in range(files.get_n_items()):
                gfile = files.get_item(idx)
                p = gfile.get_path() if gfile is not None else None
                if p:
                    selected.append(p)
            if selected:
                on_selected(selected)

        dialog.open_multiple(parent, None, _finish)
        return

    chooser = Gtk.FileChooserNative.new(
        title,
        parent,
        Gtk.FileChooserAction.OPEN,
        _("Upload"),
        _("Cancel"),
    )
    chooser.set_select_multiple(True)

    def _on_response(dlg, response_id) -> None:
        if response_id == Gtk.ResponseType.ACCEPT:
            files = dlg.get_files()
            selected: List[str] = []
            if files is not None:
                for idx in range(files.get_n_items()):
                    gfile = files.get_item(idx)
                    p = gfile.get_path() if gfile is not None else None
                    if p:
                        selected.append(p)
            if selected:
                on_selected(selected)
        dlg.destroy()

    chooser.connect("response", _on_response)
    chooser.show()


def _open_native_folder_chooser(
    parent: Optional[Gtk.Window],
    title: str,
    accept_label: str,
    on_selected: Callable[[str], None],
) -> None:
    """Open native folder chooser directly (Gtk.FileDialog with fallback)."""
    if hasattr(Gtk, "FileDialog"):
        dialog = Gtk.FileDialog()
        dialog.set_title(title)

        def _finish(dlg, result) -> None:
            try:
                folder = dlg.select_folder_finish(result)
            except GLib.Error:
                return
            if folder is None:
                return
            path = folder.get_path()
            if path:
                on_selected(path)

        dialog.select_folder(parent, None, _finish)
        return

    chooser = Gtk.FileChooserNative.new(
        title,
        parent,
        Gtk.FileChooserAction.SELECT_FOLDER,
        accept_label,
        _("Cancel"),
    )

    def _on_response(dlg, response_id) -> None:
        if response_id == Gtk.ResponseType.ACCEPT:
            gfile = dlg.get_file()
            path = gfile.get_path() if gfile is not None else None
            if path:
                on_selected(path)
        dlg.destroy()

    chooser.connect("response", _on_response)
    chooser.show()


class _RemoteEntryRow(Gtk.ListBoxRow):
    """One file or folder row in the per-session remote directory browser."""

    def __init__(self, entry: FileEntry, full_path: str) -> None:
        super().__init__()
        self.entry = entry
        self.full_path = full_path

        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        box.add_css_class("sft-entry-row")

        icon_name = "folder-symbolic" if entry.is_dir else "text-x-generic-symbolic"
        img = icon_utils.new_image_from_icon_name(icon_name)
        img.set_pixel_size(16)
        box.append(img)

        name_lbl = Gtk.Label(label=entry.name)
        name_lbl.set_xalign(0.0)
        name_lbl.set_hexpand(True)
        name_lbl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        box.append(name_lbl)

        size_text = _("Folder") if entry.is_dir else format_bytes(entry.size)
        size_lbl = Gtk.Label(label=size_text)
        size_lbl.add_css_class("dim-label")
        size_lbl.add_css_class("caption")
        box.append(size_lbl)

        self.set_child(box)


class _TransferQueueRow(Gtk.Box):
    """One transfer job card showing progress, speed, remaining size, cancel/retry."""

    def __init__(
        self,
        record: SessionTransferRecord,
        *,
        on_cancel: Callable[[str], None],
        on_retry: Callable[[str], None],
        on_remove: Callable[[str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.add_css_class("sft-xfer-card")
        self.set_hexpand(True)

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        icon_name = (
            "document-send-symbolic"
            if record.direction is SessionTransferDirection.UPLOAD
            else "folder-download-symbolic"
        )
        icon = icon_utils.new_image_from_icon_name(icon_name)
        icon.set_pixel_size(15)
        top.append(icon)

        title_lbl = Gtk.Label(label=record.title)
        title_lbl.add_css_class("sft-xfer-title")
        title_lbl.set_xalign(0.0)
        title_lbl.set_hexpand(True)
        title_lbl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        top.append(title_lbl)

        if record.is_active:
            cancel_btn = Gtk.Button()
            icon_utils.set_button_icon(cancel_btn, "process-stop-symbolic")
            cancel_btn.add_css_class("flat")
            label_icon_button(cancel_btn, _("Cancel Transfer"))
            cancel_btn.connect("clicked", lambda _b, tid=record.transfer_id: on_cancel(tid))
            top.append(cancel_btn)
        else:
            if record.status is SessionTransferStatus.FAILED:
                retry_btn = Gtk.Button()
                icon_utils.set_button_icon(retry_btn, "system-reboot-symbolic")
                retry_btn.add_css_class("flat")
                label_icon_button(retry_btn, _("Retry Transfer"))
                retry_btn.connect(
                    "clicked", lambda _b, tid=record.transfer_id: on_retry(tid)
                )
                top.append(retry_btn)
            remove_btn = Gtk.Button()
            icon_utils.set_button_icon(remove_btn, "window-close-symbolic")
            remove_btn.add_css_class("flat")
            label_icon_button(remove_btn, _("Dismiss Transfer"))
            remove_btn.connect(
                "clicked", lambda _b, tid=record.transfer_id: on_remove(tid)
            )
            top.append(remove_btn)

        self.append(top)

        if record.destination_label:
            dest_lbl = Gtk.Label(label=record.destination_label)
            dest_lbl.add_css_class("caption")
            dest_lbl.add_css_class("dim-label")
            dest_lbl.set_xalign(0.0)
            dest_lbl.set_ellipsize(Pango.EllipsizeMode.START)
            self.append(dest_lbl)

        if record.is_active or record.status is SessionTransferStatus.COMPLETED:
            pbar = Gtk.ProgressBar()
            pbar.set_hexpand(True)
            frac = record.fraction
            if frac is not None:
                pbar.set_fraction(frac)
            else:
                pbar.pulse()
            self.append(pbar)

        metrics_lbl = Gtk.Label(label=format_transfer_metrics(record))
        metrics_lbl.add_css_class("sft-xfer-metrics")
        metrics_lbl.set_xalign(0.0)
        metrics_lbl.set_wrap(True)
        self.append(metrics_lbl)

        if record.status is SessionTransferStatus.FAILED and record.error_message:
            err_lbl = Gtk.Label(label=record.error_message)
            err_lbl.add_css_class("sft-xfer-error")
            err_lbl.set_xalign(0.0)
            err_lbl.set_wrap(True)
            err_lbl.set_selectable(True)
            self.append(err_lbl)


class SessionFileTransferPanel(Gtk.Box):
    """Collapsible Section B panel with remote browser and async transfer queue."""

    __gtype_name__ = "SshPilotSessionFileTransferPanel"

    def __init__(
        self,
        *,
        terminal,
        connection,
        main_window_provider: Optional[Callable[[], Optional[Gtk.Window]]] = None,
        on_collapse: Optional[Callable[[], None]] = None,
        on_active_count_changed: Optional[Callable[[int], None]] = None,
        on_toast: Optional[Callable[[str], None]] = None,
        sftp_manager_factory: Optional[Callable[[], object]] = None,
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        _ensure_file_panel_css()
        self.add_css_class("card")
        self.add_css_class("session-section-card")
        self.set_overflow(Gtk.Overflow.HIDDEN)
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_margin_start(4)
        self.set_margin_end(6)
        self.set_margin_top(6)
        self.set_margin_bottom(6)

        self._terminal = terminal
        self._connection = connection
        self._main_window_provider = main_window_provider
        self._on_collapse = on_collapse
        self._on_active_count_changed = on_active_count_changed
        self._on_toast = on_toast
        self._sftp_manager_factory = sftp_manager_factory

        self._sftp_manager = None
        self._sftp_connected = False
        self._sftp_connecting = False
        self._connect_generation: int = 0
        self._pending_after_connect: List[Callable[[], None]] = []

        self._current_remote_dir: str = "~"
        self._last_selected_remote_dir: Optional[str] = None
        self._remote_entries: List[FileEntry] = []

        self._transfers: Dict[str, SessionTransferRecord] = {}
        self._transfer_order: List[str] = []
        self._transfer_futures: Dict[str, object] = {}
        self._transfer_trackers: Dict[str, TransferRateTracker] = {}
        self._progress_key_to_tid: Dict[str, str] = {}
        self._tick_source_id: Optional[int] = None
        self._cleaned_up = False

        self._build_ui()
        self._install_drag_and_drop()

    # -- UI construction -----------------------------------------------------

    def _build_ui(self) -> None:
        # Header bar
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        header.add_css_class("session-section-header")

        hdr_icon = icon_utils.new_image_from_icon_name("folder-remote-symbolic")
        hdr_icon.set_pixel_size(16)
        header.append(hdr_icon)

        title = Gtk.Label(label=_("File Transfer"))
        title.add_css_class("session-section-title")
        title.set_xalign(0.0)
        title.set_hexpand(True)
        header.append(title)

        self._active_badge = Gtk.Label(label="0")
        self._active_badge.add_css_class("session-tools-badge")
        self._active_badge.set_valign(Gtk.Align.CENTER)
        self._active_badge.set_visible(False)
        header.append(self._active_badge)

        up_file_btn = Gtk.Button()
        icon_utils.set_button_icon(up_file_btn, "document-send-symbolic")
        up_file_btn.add_css_class("flat")
        label_icon_button(up_file_btn, _("Upload Files to Current Directory"))
        up_file_btn.connect("clicked", lambda _b: self.prompt_upload_files())
        header.append(up_file_btn)

        up_dir_btn = Gtk.Button()
        icon_utils.set_button_icon(
            up_dir_btn, "arrow-pointing-away-from-line-up-symbolic"
        )
        up_dir_btn.add_css_class("flat")
        label_icon_button(up_dir_btn, _("Upload Folder Recursively"))
        up_dir_btn.connect("clicked", lambda _b: self.prompt_upload_folder())
        header.append(up_dir_btn)

        full_fm_btn = Gtk.Button()
        icon_utils.set_button_icon(full_fm_btn, "view-dual-symbolic")
        full_fm_btn.add_css_class("flat")
        label_icon_button(full_fm_btn, _("Open Full Dual-Pane File Manager"))
        full_fm_btn.connect("clicked", self._on_open_full_file_manager)
        header.append(full_fm_btn)

        close_btn = Gtk.Button()
        icon_utils.set_button_icon(close_btn, "window-close-symbolic")
        close_btn.add_css_class("flat")
        label_icon_button(close_btn, _("Collapse File Transfer Panel"))
        close_btn.connect(
            "clicked", lambda _b: self._on_collapse() if self._on_collapse else None
        )
        header.append(close_btn)

        self.append(header)

        # Remote directory navigation bar
        nav = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        nav.add_css_class("sft-toolbar")

        up_btn = Gtk.Button()
        icon_utils.set_button_icon(up_btn, "go-up-symbolic")
        up_btn.add_css_class("flat")
        label_icon_button(up_btn, _("Parent Remote Directory"))
        up_btn.connect("clicked", self._on_parent_dir_clicked)
        nav.append(up_btn)

        home_btn = Gtk.Button()
        icon_utils.set_button_icon(home_btn, "go-home-symbolic")
        home_btn.add_css_class("flat")
        label_icon_button(home_btn, _("Remote Home Directory"))
        home_btn.connect("clicked", lambda _b: self.navigate_to("~", remember=True))
        nav.append(home_btn)

        self._path_entry = Gtk.Entry()
        self._path_entry.add_css_class("sft-path-entry")
        self._path_entry.set_hexpand(True)
        self._path_entry.set_text("~")
        self._path_entry.set_placeholder_text(_("Remote path…"))
        self._path_entry.connect("activate", self._on_path_entry_activated)
        nav.append(self._path_entry)

        sync_cwd_btn = Gtk.Button()
        icon_utils.set_button_icon(sync_cwd_btn, "utilities-terminal-symbolic")
        sync_cwd_btn.add_css_class("flat")
        label_icon_button(sync_cwd_btn, _("Use Terminal Working Directory"))
        sync_cwd_btn.connect("clicked", self._on_sync_terminal_cwd_clicked)
        nav.append(sync_cwd_btn)

        refresh_btn = Gtk.Button()
        icon_utils.set_button_icon(refresh_btn, "view-refresh-symbolic")
        refresh_btn.add_css_class("flat")
        label_icon_button(refresh_btn, _("Refresh Remote Directory"))
        refresh_btn.connect("clicked", lambda _b: self.refresh_directory())
        nav.append(refresh_btn)

        mkdir_btn = Gtk.Button()
        icon_utils.set_button_icon(mkdir_btn, "folder-new-symbolic")
        mkdir_btn.add_css_class("flat")
        label_icon_button(mkdir_btn, _("Create Remote Folder"))
        mkdir_btn.connect("clicked", self._on_mkdir_clicked)
        nav.append(mkdir_btn)

        self.append(nav)

        # Remote directory browser stack (connecting / error / list)
        self._browser_stack = Gtk.Stack()
        self._browser_stack.set_hexpand(True)
        self._browser_stack.set_vexpand(True)

        loading_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        loading_box.set_valign(Gtk.Align.CENTER)
        loading_box.set_halign(Gtk.Align.CENTER)
        spinner = Gtk.Spinner()
        spinner.set_spinning(True)
        loading_box.append(spinner)
        loading_lbl = Gtk.Label(label=_("Connecting SFTP session…"))
        loading_lbl.add_css_class("dim-label")
        loading_lbl.add_css_class("caption")
        loading_box.append(loading_lbl)
        self._browser_stack.add_named(loading_box, "loading")

        error_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        error_box.set_valign(Gtk.Align.CENTER)
        error_box.set_halign(Gtk.Align.CENTER)
        error_box.set_margin_start(14)
        error_box.set_margin_end(14)
        self._browser_error_lbl = Gtk.Label(label=_("SFTP connection unavailable"))
        self._browser_error_lbl.set_wrap(True)
        self._browser_error_lbl.set_justify(Gtk.Justification.CENTER)
        self._browser_error_lbl.add_css_class("dim-label")
        error_box.append(self._browser_error_lbl)
        retry_conn_btn = Gtk.Button(label=_("Reconnect SFTP"))
        retry_conn_btn.add_css_class("pill")
        retry_conn_btn.set_halign(Gtk.Align.CENTER)
        retry_conn_btn.connect("clicked", lambda _b: self.ensure_connected(force=True))
        error_box.append(retry_conn_btn)
        self._browser_stack.add_named(error_box, "error")

        self._entry_listbox = Gtk.ListBox()
        self._entry_listbox.set_selection_mode(Gtk.SelectionMode.MULTIPLE)
        self._entry_listbox.set_activate_on_single_click(False)
        self._entry_listbox.connect("row-activated", self._on_entry_row_activated)
        self._entry_listbox.connect(
            "selected-rows-changed", self._on_entry_selection_changed
        )

        self._browser_scroller = Gtk.ScrolledWindow()
        self._browser_scroller.set_policy(
            Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC
        )
        self._browser_scroller.set_hexpand(True)
        self._browser_scroller.set_vexpand(True)
        self._browser_scroller.set_child(self._entry_listbox)
        self._browser_stack.add_named(self._browser_scroller, "entries")

        # Selection actions bar (Download, Rename, Delete)
        sel_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        sel_bar.add_css_class("sft-selection-bar")

        self._download_btn = Gtk.Button()
        icon_utils.set_button_icon(self._download_btn, "folder-download-symbolic")
        self._download_btn.add_css_class("flat")
        label_icon_button(self._download_btn, _("Download Selected Files/Folders"))
        self._download_btn.set_sensitive(False)
        self._download_btn.connect("clicked", self._on_download_selected_clicked)
        sel_bar.append(self._download_btn)

        self._rename_btn = Gtk.Button()
        icon_utils.set_button_icon(self._rename_btn, "document-edit-symbolic")
        self._rename_btn.add_css_class("flat")
        label_icon_button(self._rename_btn, _("Rename Selected Item"))
        self._rename_btn.set_sensitive(False)
        self._rename_btn.connect("clicked", self._on_rename_selected_clicked)
        sel_bar.append(self._rename_btn)

        self._delete_btn = Gtk.Button()
        icon_utils.set_button_icon(self._delete_btn, "user-trash-symbolic")
        self._delete_btn.add_css_class("flat")
        label_icon_button(self._delete_btn, _("Delete Selected Items"))
        self._delete_btn.set_sensitive(False)
        self._delete_btn.connect("clicked", self._on_delete_selected_clicked)
        sel_bar.append(self._delete_btn)

        drop_hint = Gtk.Label(label=_("Drop local files or folders to upload"))
        drop_hint.add_css_class("caption")
        drop_hint.add_css_class("dim-label")
        drop_hint.set_hexpand(True)
        drop_hint.set_xalign(1.0)
        drop_hint.set_ellipsize(Pango.EllipsizeMode.END)
        sel_bar.append(drop_hint)

        browser_area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        browser_area.set_vexpand(True)
        browser_area.append(self._browser_stack)
        browser_area.append(sel_bar)

        # Transfer Queue area
        queue_area = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        queue_area.set_vexpand(True)

        q_header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        q_header.add_css_class("sft-queue-header")

        q_title = Gtk.Label(label=_("Transfers"))
        q_title.add_css_class("session-section-title")
        q_title.set_xalign(0.0)
        q_title.set_hexpand(True)
        q_header.append(q_title)

        self._queue_summary_lbl = Gtk.Label(label="")
        self._queue_summary_lbl.add_css_class("caption")
        self._queue_summary_lbl.add_css_class("dim-label")
        q_header.append(self._queue_summary_lbl)

        self._clear_done_btn = Gtk.Button(label=_("Clear"))
        self._clear_done_btn.add_css_class("flat")
        self._clear_done_btn.set_visible(False)
        self._clear_done_btn.connect("clicked", lambda _b: self.clear_finished_transfers())
        q_header.append(self._clear_done_btn)

        queue_area.append(q_header)

        self._queue_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self._queue_list.set_margin_start(8)
        self._queue_list.set_margin_end(8)
        self._queue_list.set_margin_top(6)
        self._queue_list.set_margin_bottom(8)

        self._queue_empty_lbl = Gtk.Label(label=_("No active or recent transfers"))
        self._queue_empty_lbl.add_css_class("caption")
        self._queue_empty_lbl.add_css_class("dim-label")
        self._queue_empty_lbl.set_margin_top(10)
        self._queue_empty_lbl.set_margin_bottom(10)
        self._queue_list.append(self._queue_empty_lbl)

        q_scroller = Gtk.ScrolledWindow()
        q_scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        q_scroller.set_vexpand(True)
        q_scroller.set_hexpand(True)
        q_scroller.set_min_content_height(110)
        q_scroller.set_child(self._queue_list)
        queue_area.append(q_scroller)

        # Split between remote browser (top) and transfer queue (bottom)
        self._inner_paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        self._inner_paned.set_wide_handle(False)
        self._inner_paned.set_hexpand(True)
        self._inner_paned.set_vexpand(True)
        self._inner_paned.set_shrink_start_child(False)
        self._inner_paned.set_shrink_end_child(False)
        self._inner_paned.set_start_child(browser_area)
        self._inner_paned.set_end_child(queue_area)
        self.append(self._inner_paned)

    def _install_drag_and_drop(self) -> None:
        """Accept local files and folders dropped onto the File Transfer panel."""
        try:
            drop_target = Gtk.DropTarget.new(GObject.TYPE_INVALID, Gdk.DragAction.COPY)
            drop_target.set_gtypes([Gdk.FileList, Gio.File])
            drop_target.connect("enter", self._on_drop_enter)
            drop_target.connect("leave", self._on_drop_leave)
            drop_target.connect("drop", self._on_file_drop)
            self.add_controller(drop_target)
        except Exception:
            logger.debug("Could not install drag-and-drop on File Transfer panel", exc_info=True)

    def _on_drop_enter(self, _target, _x, _y):
        self.add_css_class("sft-drop-highlight")
        return Gdk.DragAction.COPY

    def _on_drop_leave(self, _target) -> None:
        self.remove_css_class("sft-drop-highlight")

    def _on_file_drop(self, _target, value, _x, _y) -> bool:
        self.remove_css_class("sft-drop-highlight")
        paths = _extract_dropped_local_paths(value)
        if not paths:
            return False
        self.start_upload_paths(paths, explicit_remote_dir=self._current_remote_dir)
        return True

    # -- SFTP backend lifecycle ----------------------------------------------

    def _main_window(self) -> Optional[Gtk.Window]:
        if callable(self._main_window_provider):
            win = self._main_window_provider()
            if isinstance(win, Gtk.Window):
                return win
        root = self.get_root()
        return root if isinstance(root, Gtk.Window) else None

    def _notify_toast(self, message: str) -> None:
        if message and callable(self._on_toast):
            try:
                self._on_toast(message)
            except Exception:
                pass

    def _is_sftp_backend_ready(self) -> bool:
        manager = self._sftp_manager
        if not self._sftp_connected or manager is None:
            return False
        is_connected = getattr(manager, "is_connected", None)
        if callable(is_connected):
            try:
                return bool(is_connected())
            except Exception:
                return False
        return True

    def ensure_connected(self, *, force: bool = False) -> None:
        """Open (or reuse) the daemon SFTP service for this SSH session."""
        if self._cleaned_up:
            return
        if self._is_sftp_backend_ready() and not force:
            return
        if self._sftp_connecting and not force:
            return

        # Close any previous (non-ready or force-replaced) manager so its late
        # signals cannot race with the newly opened SFTP service.
        if self._sftp_manager is not None:
            old_manager = self._sftp_manager
            self._sftp_manager = None
            self._sftp_connected = False
            try:
                old_manager.close()
            except Exception:
                pass
        else:
            self._sftp_connected = False

        # Mark connecting BEFORE any asynchronous secret-unlock check so
        # back-to-back calls (e.g. opening the File Transfer panel and
        # submitting the first upload in the same tick) coalesce into a single
        # SFTP connection instead of spawning two competing services.
        self._sftp_connecting = True
        self._connect_generation += 1
        generation = self._connect_generation
        self._browser_stack.set_visible_child_name("loading")

        win = self._main_window()
        terminal_manager = getattr(win, "terminal_manager", None) if win else None
        if (
            terminal_manager is not None
            and hasattr(terminal_manager, "_maybe_unlock_secrets_then")
        ):
            try:
                deferred = bool(
                    terminal_manager._maybe_unlock_secrets_then(
                        lambda gen=generation: self._connect_sftp_backend(gen)
                    )
                )
            except Exception:
                deferred = False
            if deferred:
                return

        self._connect_sftp_backend(generation)

    def _connect_sftp_backend(self, generation: Optional[int] = None) -> None:
        if self._cleaned_up:
            return
        if generation is not None and generation != self._connect_generation:
            return
        self._sftp_connecting = True
        self._browser_stack.set_visible_child_name("loading")

        try:
            manager = self._create_sftp_manager()
        except Exception as exc:
            self._sftp_connecting = False
            self._sftp_connected = False
            self._fail_pending_queued_transfers(
                _("Unable to start SFTP: {error}").format(error=exc)
            )
            self._browser_error_lbl.set_text(
                _("Unable to start SFTP: {error}").format(error=exc)
            )
            self._browser_stack.set_visible_child_name("error")
            return

        self._sftp_manager = manager
        manager.connect("connected", self._on_sftp_connected)
        manager.connect("connection-error", self._on_sftp_connection_error)
        manager.connect("directory-loaded", self._on_sftp_directory_loaded)
        manager.connect("operation-error", self._on_sftp_operation_error)
        manager.connect("progress-bytes", self._on_sftp_progress_bytes)
        manager.connect("progress-items", self._on_sftp_progress_items)

        try:
            manager.connect_to_server()
        except Exception as exc:
            self._sftp_connecting = False
            self._sftp_connected = False
            self._fail_pending_queued_transfers(str(exc) or _("SFTP connection failed"))
            self._browser_error_lbl.set_text(str(exc))
            self._browser_stack.set_visible_child_name("error")

    def _create_sftp_manager(self):
        if callable(self._sftp_manager_factory):
            return self._sftp_manager_factory()

        from .connection_display import get_connection_alias, get_connection_host
        from .daemon_sftp_backend import DaemonSftpManager

        win = self._main_window()
        client = getattr(win, "client", None) if win else None
        bridge = getattr(win, "client_bridge", None) if win else None
        conn_mgr = getattr(win, "connection_manager", None) if win else None
        if client is None or bridge is None:
            raise RuntimeError("Background daemon SFTP service is not ready.")

        conn = self._connection
        host = get_connection_host(conn) or get_connection_alias(conn) or ""
        username = getattr(conn, "username", "") or ""
        port = int(getattr(conn, "port", 22) or 22)
        conn_id = file_manager_connection_id(conn)

        return DaemonSftpManager(
            host=str(host),
            username=str(username),
            port=port,
            connection=conn,
            connection_manager=conn_mgr,
            connection_id=conn_id,
            daemon_client=client,
            bridge=bridge,
            parent_widget=win or self,
        )

    def _fail_pending_queued_transfers(self, error_message: str) -> None:
        self._pending_after_connect.clear()
        changed = False
        for tid in list(self._transfer_order):
            rec = self._transfers.get(tid)
            if rec is not None and rec.status is SessionTransferStatus.QUEUED:
                self._transfers[tid] = rec.with_updates(
                    status=SessionTransferStatus.FAILED,
                    speed_bps=0.0,
                    eta_seconds=None,
                    error_message=error_message or _("SFTP connection failed"),
                )
                changed = True
        if changed:
            self._render_transfer_queue()

    def _on_sftp_connected(self, manager) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        self._sftp_connecting = False
        self._sftp_connected = True

        # Start in the terminal's reliable CWD if available, otherwise last selected or "~".
        reliable_cwd = self._get_reliable_terminal_cwd()
        initial_dir = (
            self._last_selected_remote_dir
            or reliable_cwd
            or self._current_remote_dir
            or "~"
        )
        self.navigate_to(initial_dir, remember=False)

        pending = list(self._pending_after_connect)
        self._pending_after_connect.clear()
        for callback in pending:
            try:
                callback()
            except Exception:
                logger.debug("Deferred SFTP action failed", exc_info=True)

    def _on_sftp_connection_error(self, manager, message: str) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        self._sftp_connecting = False
        self._sftp_connected = False
        err = message or _("SFTP connection failed")
        self._browser_error_lbl.set_text(err)
        self._browser_stack.set_visible_child_name("error")
        self._fail_pending_queued_transfers(err)

    def _on_sftp_operation_error(self, manager, message: str) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        if message:
            self._notify_toast(message)

    def _on_sftp_directory_loaded(self, manager, path: str, entries: list) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        if path:
            self._current_remote_dir = path
            self._path_entry.set_text(path)
        self._remote_entries = list(entries or [])
        self._render_remote_entries()
        self._browser_stack.set_visible_child_name("entries")

    def _render_remote_entries(self) -> None:
        child = self._entry_listbox.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._entry_listbox.remove(child)
            child = nxt

        sorted_entries = sorted(
            self._remote_entries,
            key=lambda e: (not e.is_dir, (e.name or "").lower()),
        )
        for entry in sorted_entries:
            if entry.name in (".", ".."):
                continue
            full_path = join_remote_path(self._current_remote_dir, entry.name)
            self._entry_listbox.append(_RemoteEntryRow(entry, full_path))
        self._on_entry_selection_changed()

    # -- Navigation & remote file operations ---------------------------------

    def _get_reliable_terminal_cwd(self) -> Optional[str]:
        getter = getattr(self._terminal, "get_reliable_remote_directory", None)
        if callable(getter):
            try:
                return getter()
            except Exception:
                return None
        return None

    @property
    def current_remote_directory(self) -> str:
        return self._current_remote_dir

    @property
    def last_selected_remote_directory(self) -> Optional[str]:
        return self._last_selected_remote_dir

    def navigate_to(self, remote_path: str, *, remember: bool = True) -> None:
        target = (remote_path or "~").strip() or "~"
        self._current_remote_dir = target
        self._path_entry.set_text(target)
        if remember and is_valid_remote_directory(target):
            self._last_selected_remote_dir = target
        if self._is_sftp_backend_ready():
            self._sftp_manager.listdir(target)
        else:
            self.ensure_connected()

    def refresh_directory(self) -> None:
        if self._is_sftp_backend_ready():
            self._sftp_manager.listdir(self._current_remote_dir)
        else:
            self.ensure_connected()

    def _on_parent_dir_clicked(self, _btn) -> None:
        self.navigate_to(parent_remote_path(self._current_remote_dir), remember=True)

    def _on_path_entry_activated(self, entry: Gtk.Entry) -> None:
        path = entry.get_text().strip()
        if path:
            self.navigate_to(path, remember=True)

    def _on_sync_terminal_cwd_clicked(self, _btn) -> None:
        cwd = self._get_reliable_terminal_cwd()
        if cwd:
            self.navigate_to(cwd, remember=True)
        else:
            self._notify_toast(
                _("Remote shell working directory is not reported by this session.")
            )

    def _on_open_full_file_manager(self, _btn) -> None:
        win = self._main_window()
        if win is not None and hasattr(win, "_open_manage_files_for_connection"):
            try:
                win._open_manage_files_for_connection(self._connection)
            except Exception:
                logger.debug("Could not open full file manager", exc_info=True)

    def _selected_entry_rows(self) -> List[_RemoteEntryRow]:
        return [
            row
            for row in self._entry_listbox.get_selected_rows()
            if isinstance(row, _RemoteEntryRow)
        ]

    def _on_entry_selection_changed(self, *_args) -> None:
        rows = self._selected_entry_rows()
        has_any = bool(rows)
        self._download_btn.set_sensitive(has_any)
        self._delete_btn.set_sensitive(has_any)
        self._rename_btn.set_sensitive(len(rows) == 1)

    def _on_entry_row_activated(self, _listbox, row) -> None:
        if not isinstance(row, _RemoteEntryRow):
            return
        if row.entry.is_dir:
            self.navigate_to(row.full_path, remember=True)
        else:
            self._prompt_download_entries([(row.full_path, False)])

    def _on_mkdir_clicked(self, _btn) -> None:
        if not self._is_sftp_backend_ready():
            self.ensure_connected()
            return
        _show_text_input_dialog(
            parent=self._main_window(),
            title=_("Create Remote Folder"),
            subtitle=_("Create inside {path}").format(path=self._current_remote_dir),
            field_label=_("Folder Name"),
            initial_text="",
            confirm_label=_("Create"),
            on_confirm=self._create_remote_directory,
        )

    def _create_remote_directory(self, folder_name: str) -> None:
        if self._sftp_manager is None:
            return
        target = join_remote_path(self._current_remote_dir, folder_name)
        fut = self._sftp_manager.mkdir(target)

        def _done(f) -> None:
            try:
                f.result()
            except Exception as exc:
                GLib.idle_add(self._notify_toast, str(exc))
                return
            GLib.idle_add(self.refresh_directory)

        fut.add_done_callback(_done)

    def _on_rename_selected_clicked(self, _btn) -> None:
        rows = self._selected_entry_rows()
        if len(rows) != 1 or self._sftp_manager is None:
            return
        row = rows[0]
        _show_text_input_dialog(
            parent=self._main_window(),
            title=_("Rename Remote Item"),
            subtitle=_("Rename {name}").format(name=row.entry.name),
            field_label=_("New Name"),
            initial_text=row.entry.name,
            confirm_label=_("Rename"),
            on_confirm=lambda new_name, src=row.full_path: self._rename_remote_item(
                src, new_name
            ),
        )

    def _rename_remote_item(self, source_path: str, new_name: str) -> None:
        if self._sftp_manager is None:
            return
        dest_path = join_remote_path(parent_remote_path(source_path), new_name)
        fut = self._sftp_manager.rename(source_path, dest_path)

        def _done(f) -> None:
            try:
                f.result()
            except Exception as exc:
                GLib.idle_add(self._notify_toast, str(exc))
                return
            GLib.idle_add(self.refresh_directory)

        fut.add_done_callback(_done)

    def _on_delete_selected_clicked(self, _btn) -> None:
        rows = self._selected_entry_rows()
        if not rows or self._sftp_manager is None:
            return
        if len(rows) == 1:
            row = rows[0]
            kind = _("folder (and all of its contents)") if row.entry.is_dir else _("file")
            heading = _("Delete Remote Item?")
            body = _("Permanently delete {kind} “{name}” on the remote server?").format(
                kind=kind, name=row.entry.name
            )
        else:
            heading = _("Delete {count} Remote Items?").format(count=len(rows))
            body = _(
                "Permanently delete the {count} selected files and folders on "
                "the remote server? This cannot be undone."
            ).format(count=len(rows))

        targets = [(r.full_path, bool(r.entry.is_dir)) for r in rows]
        _show_confirm_delete_dialog(
            parent=self._main_window(),
            heading=heading,
            body=body,
            on_confirmed=lambda: self._delete_remote_items(targets),
        )

    def _delete_remote_items(self, targets: Sequence[Tuple[str, bool]]) -> None:
        if self._sftp_manager is None or not targets:
            return
        if len(targets) == 1:
            path, is_dir = targets[0]
            fut = self._sftp_manager.remove(path, recursive=is_dir)
        else:
            fut = self._sftp_manager.remove_many(list(targets))

        def _done(f) -> None:
            try:
                f.result()
            except Exception as exc:
                GLib.idle_add(self._notify_toast, str(exc))
                return
            GLib.idle_add(self.refresh_directory)

        fut.add_done_callback(_done)

    # -- Upload / Download entry points --------------------------------------

    def prompt_upload_files(self) -> None:
        """Open native multi-file chooser directly and upload to destination."""
        _open_native_files_chooser(
            self._main_window(),
            _("Upload Files"),
            lambda paths: self.start_upload_paths(paths),
        )

    def prompt_upload_folder(self) -> None:
        """Open native folder chooser directly and upload folder recursively."""
        _open_native_folder_chooser(
            self._main_window(),
            _("Upload Folder"),
            _("Upload"),
            lambda folder: self.start_upload_paths([folder]),
        )

    def _on_download_selected_clicked(self, _btn) -> None:
        rows = self._selected_entry_rows()
        if not rows:
            return
        entries = [(r.full_path, bool(r.entry.is_dir)) for r in rows]
        self._prompt_download_entries(entries)

    def _prompt_download_entries(self, entries: Sequence[Tuple[str, bool]]) -> None:
        if not entries:
            return
        _open_native_folder_chooser(
            self._main_window(),
            _("Choose Local Download Folder"),
            _("Download Here"),
            lambda local_dir: self.start_download_entries(entries, local_dir),
        )

    def start_upload_paths(
        self,
        local_paths: Sequence[str],
        *,
        explicit_remote_dir: Optional[str] = None,
    ) -> None:
        """Upload one or more local files/folders asynchronously."""
        cleaned = [str(p) for p in local_paths if p]
        if not cleaned:
            return

        if explicit_remote_dir and is_valid_remote_directory(explicit_remote_dir):
            self._last_selected_remote_dir = explicit_remote_dir.strip()
            self._enqueue_upload(cleaned, explicit_remote_dir.strip())
            return

        dest, needs_prompt = resolve_upload_destination(
            reliable_terminal_cwd=self._get_reliable_terminal_cwd(),
            last_selected_remote_dir=self._last_selected_remote_dir,
        )
        if not needs_prompt and dest is not None:
            self._enqueue_upload(cleaned, dest)
            return

        # Neither reliable remote CWD nor prior selected directory is known:
        # request destination explicitly without assuming shell CWD.
        suggested = self._current_remote_dir if self._sftp_connected else "~"
        _show_text_input_dialog(
            parent=self._main_window(),
            title=_("Choose Remote Destination"),
            subtitle=_(
                "The remote shell working directory could not be reliably "
                "determined. Enter the destination remote directory."
            ),
            field_label=_("Remote Destination Directory"),
            initial_text=suggested,
            confirm_label=_("Upload"),
            on_confirm=lambda chosen: self.start_upload_paths(
                cleaned, explicit_remote_dir=chosen
            ),
        )

    def _enqueue_upload(self, local_paths: Sequence[str], remote_dir: str) -> None:
        items = build_upload_items(local_paths, remote_dir)
        if not items:
            return
        # Ensure Section B is visible so progress is immediately observable.
        opener = getattr(self._terminal, "open_session_file_transfer_panel", None)
        if callable(opener):
            try:
                opener()
            except Exception:
                pass
        self._submit_transfer_job(
            direction=SessionTransferDirection.UPLOAD,
            items=items,
            destination_label=_("To remote: {path}").format(path=remote_dir),
        )

    def start_download_entries(
        self,
        remote_entries: Sequence[Tuple[str, bool]],
        local_dir: str,
    ) -> None:
        items = build_download_items(remote_entries, local_dir)
        if not items:
            return
        self._submit_transfer_job(
            direction=SessionTransferDirection.DOWNLOAD,
            items=items,
            destination_label=_("To local: {path}").format(path=local_dir),
        )

    # -- Transfer Queue management -------------------------------------------

    def list_transfers(self) -> List[SessionTransferRecord]:
        return [
            self._transfers[tid]
            for tid in self._transfer_order
            if tid in self._transfers
        ]

    def active_transfer_count(self) -> int:
        return sum(1 for rec in self._transfers.values() if rec.is_active)

    def _submit_transfer_job(
        self,
        *,
        direction: SessionTransferDirection,
        items: Tuple[TransferSpecItem, ...],
        destination_label: str,
        reuse_transfer_id: Optional[str] = None,
    ) -> str:
        tid = reuse_transfer_id or new_session_transfer_id()
        record = SessionTransferRecord(
            transfer_id=tid,
            direction=direction,
            items=items,
            title=describe_transfer_items(items),
            destination_label=destination_label,
            status=SessionTransferStatus.QUEUED,
            items_total=len(items),
        )
        self._transfers[tid] = record
        if tid not in self._transfer_order:
            self._transfer_order.insert(0, tid)
        tracker = TransferRateTracker()
        tracker.reset(time.monotonic())
        self._transfer_trackers[tid] = tracker
        self._render_transfer_queue()
        self._ensure_tick_timer()

        def _launch() -> None:
            self._launch_transfer_on_sftp(tid)

        if self._is_sftp_backend_ready():
            _launch()
        else:
            self._pending_after_connect.append(_launch)
            self.ensure_connected()

        return tid

    def _launch_transfer_on_sftp(self, tid: str) -> None:
        record = self._transfers.get(tid)
        if record is None or record.status is SessionTransferStatus.CANCELLED:
            return
        if not self._is_sftp_backend_ready():
            # Wait for the SFTP service to reach READY instead of invoking
            # transfer_batch while opening or reconnecting.
            self._pending_after_connect.append(
                lambda transfer_id=tid: self._launch_transfer_on_sftp(transfer_id)
            )
            self.ensure_connected()
            return

        api_direction = (
            TransferDirection.UPLOAD
            if record.direction is SessionTransferDirection.UPLOAD
            else TransferDirection.DOWNLOAD
        )
        batch_args = [
            (item.local_path, item.remote_path, item.is_dir) for item in record.items
        ]
        self._transfers[tid] = record.with_updates(
            status=SessionTransferStatus.RUNNING,
            error_message="",
        )
        tracker = self._transfer_trackers.get(tid)
        if tracker is not None:
            tracker.reset(time.monotonic())

        future = self._sftp_manager.transfer_batch(api_direction, batch_args)
        pkey = progress_key_for_future(future)
        self._transfer_futures[tid] = future
        self._progress_key_to_tid[pkey] = tid
        self._render_transfer_queue()

        def _on_done(fut) -> None:
            GLib.idle_add(self._handle_transfer_finished, tid, pkey, fut)

        future.add_done_callback(_on_done)

    def _on_sftp_progress_bytes(
        self, manager, bytes_done, bytes_total, progress_key
    ) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        tid = self._progress_key_to_tid.get(str(progress_key))
        if not tid:
            return
        record = self._transfers.get(tid)
        if record is None or not record.is_active:
            return
        now = time.monotonic()
        done_n = max(0, int(bytes_done or 0))
        total_n = int(bytes_total) if bytes_total is not None and int(bytes_total) > 0 else record.bytes_total
        tracker = self._transfer_trackers.get(tid)
        if tracker is not None:
            tracker.record(now, done_n)
            speed = tracker.rate_bps(now)
            eta = tracker.eta_seconds(now, done_n, total_n)
            stalled = tracker.is_stalled(now)
        else:
            speed, eta, stalled = 0.0, None, False
        self._transfers[tid] = record.with_updates(
            status=SessionTransferStatus.RUNNING,
            bytes_done=done_n,
            bytes_total=total_n,
            speed_bps=speed,
            eta_seconds=eta,
            stalled=stalled,
        )

    def _on_sftp_progress_items(
        self, manager, items_done, items_total, progress_key
    ) -> None:
        if self._cleaned_up or manager is not self._sftp_manager:
            return
        tid = self._progress_key_to_tid.get(str(progress_key))
        if not tid:
            return
        record = self._transfers.get(tid)
        if record is None or not record.is_active:
            return
        self._transfers[tid] = record.with_updates(
            items_done=max(0, int(items_done or 0)),
            items_total=max(1, int(items_total or 1)),
        )

    def _handle_transfer_finished(self, tid: str, pkey: str, fut) -> bool:
        self._progress_key_to_tid.pop(pkey, None)
        self._transfer_futures.pop(tid, None)
        record = self._transfers.get(tid)
        if record is None:
            return False

        if fut.cancelled():
            self._transfers[tid] = record.with_updates(
                status=SessionTransferStatus.CANCELLED,
                speed_bps=0.0,
                eta_seconds=None,
            )
            self._render_transfer_queue()
            return False

        try:
            result = fut.result()
        except Exception as exc:
            self._transfers[tid] = record.with_updates(
                status=SessionTransferStatus.FAILED,
                speed_bps=0.0,
                eta_seconds=None,
                error_message=str(exc) or _("Transfer failed."),
            )
            self._render_transfer_queue()
            return False

        # DaemonSftpManager.transfer_batch resolves with TransferBatchResult.
        cancelled = bool(getattr(result, "cancelled", False))
        batch_error = getattr(result, "error", None)
        item_failures = getattr(result, "failures", None) or {}

        if cancelled:
            self._transfers[tid] = record.with_updates(
                status=SessionTransferStatus.CANCELLED,
                speed_bps=0.0,
                eta_seconds=None,
            )
        elif batch_error or item_failures:
            if batch_error:
                msg = str(batch_error)
            else:
                first_reason = next(iter(item_failures.values()))
                msg = (
                    f"{first_reason} ({len(item_failures)} failed)"
                    if len(item_failures) > 1
                    else str(first_reason)
                )
            self._transfers[tid] = record.with_updates(
                status=SessionTransferStatus.FAILED,
                speed_bps=0.0,
                eta_seconds=None,
                error_message=msg,
            )
        else:
            final_done = record.bytes_total or record.bytes_done
            self._transfers[tid] = record.with_updates(
                status=SessionTransferStatus.COMPLETED,
                bytes_done=final_done,
                speed_bps=0.0,
                eta_seconds=0.0,
                stalled=False,
                error_message="",
            )
            if record.direction is SessionTransferDirection.UPLOAD:
                self.refresh_directory()

        self._render_transfer_queue()
        return False

    def cancel_transfer(self, transfer_id: str) -> None:
        record = self._transfers.get(transfer_id)
        if record is None or not record.is_active:
            return
        fut = self._transfer_futures.get(transfer_id)
        if fut is not None:
            try:
                fut.cancel()
            except Exception:
                logger.debug("Cancel transfer future failed", exc_info=True)
        self._transfers[transfer_id] = record.with_updates(
            status=SessionTransferStatus.CANCELLED,
            speed_bps=0.0,
            eta_seconds=None,
        )
        self._render_transfer_queue()

    def retry_transfer(self, transfer_id: str) -> None:
        record = self._transfers.get(transfer_id)
        if record is None or record.status is not SessionTransferStatus.FAILED:
            return
        self._submit_transfer_job(
            direction=record.direction,
            items=record.items,
            destination_label=record.destination_label,
            reuse_transfer_id=transfer_id,
        )

    def remove_transfer(self, transfer_id: str) -> None:
        record = self._transfers.get(transfer_id)
        if record is None or record.is_active:
            return
        self._transfers.pop(transfer_id, None)
        self._transfer_trackers.pop(transfer_id, None)
        try:
            self._transfer_order.remove(transfer_id)
        except ValueError:
            pass
        self._render_transfer_queue()

    def clear_finished_transfers(self) -> None:
        for tid in list(self._transfer_order):
            rec = self._transfers.get(tid)
            if rec is not None and rec.is_terminal:
                self._transfers.pop(tid, None)
                self._transfer_trackers.pop(tid, None)
                try:
                    self._transfer_order.remove(tid)
                except ValueError:
                    pass
        self._render_transfer_queue()

    def _ensure_tick_timer(self) -> None:
        if self._tick_source_id is not None:
            return
        self._tick_source_id = GLib.timeout_add(250, self._on_transfer_tick)

    def _on_transfer_tick(self) -> bool:
        if self._cleaned_up:
            self._tick_source_id = None
            return False
        active = self.active_transfer_count()
        if active <= 0:
            self._tick_source_id = None
            return False
        now = time.monotonic()
        for tid in list(self._transfer_order):
            rec = self._transfers.get(tid)
            if rec is None or rec.status is not SessionTransferStatus.RUNNING:
                continue
            tracker = self._transfer_trackers.get(tid)
            if tracker is not None:
                speed = tracker.rate_bps(now)
                eta = tracker.eta_seconds(now, rec.bytes_done, rec.bytes_total)
                stalled = tracker.is_stalled(now)
                self._transfers[tid] = rec.with_updates(
                    speed_bps=speed,
                    eta_seconds=eta,
                    stalled=stalled,
                )
        self._render_transfer_queue()
        return True

    def _render_transfer_queue(self) -> None:
        child = self._queue_list.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._queue_list.remove(child)
            child = nxt

        records = self.list_transfers()
        active = self.active_transfer_count()
        finished = sum(1 for r in records if r.is_terminal)

        self._active_badge.set_text(str(active))
        self._active_badge.set_visible(active > 0)
        if callable(self._on_active_count_changed):
            try:
                self._on_active_count_changed(active)
            except Exception:
                pass

        self._clear_done_btn.set_visible(finished > 0)
        if active and finished:
            self._queue_summary_lbl.set_text(
                _("{active} active · {done} finished").format(
                    active=active, done=finished
                )
            )
        elif active:
            self._queue_summary_lbl.set_text(_("{active} active").format(active=active))
        elif finished:
            self._queue_summary_lbl.set_text(_("{done} finished").format(done=finished))
        else:
            self._queue_summary_lbl.set_text("")

        if not records:
            self._queue_list.append(self._queue_empty_lbl)
            return

        for rec in records:
            row = _TransferQueueRow(
                rec,
                on_cancel=self.cancel_transfer,
                on_retry=self.retry_transfer,
                on_remove=self.remove_transfer,
            )
            self._queue_list.append(row)

    # -- Cleanup -------------------------------------------------------------

    def reset_for_reconnect(self) -> None:
        """Allow this panel to reconnect cleanly after its terminal reconnects."""
        self._connect_generation += 1
        self._cleaned_up = False
        self._sftp_connected = False
        self._sftp_connecting = False
        manager = self._sftp_manager
        self._sftp_manager = None
        if manager is not None:
            try:
                manager.close()
            except Exception:
                pass

    def cleanup(self) -> None:
        """Cancel active transfers and cleanly close/detach the SFTP backend."""
        if self._cleaned_up:
            return
        self._cleaned_up = True
        self._connect_generation += 1

        if self._tick_source_id is not None:
            try:
                GLib.source_remove(self._tick_source_id)
            except Exception:
                pass
            self._tick_source_id = None

        self._pending_after_connect.clear()
        for tid, fut in list(self._transfer_futures.items()):
            try:
                fut.cancel()
            except Exception:
                pass
        self._transfer_futures.clear()
        self._progress_key_to_tid.clear()

        manager = self._sftp_manager
        self._sftp_manager = None
        self._sftp_connected = False
        self._sftp_connecting = False
        if manager is not None:
            try:
                manager.close()
            except Exception:
                logger.debug("Session SFTP backend close failed", exc_info=True)
