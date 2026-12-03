"""Section C: Dedicated per-session Runtime Port Forwarding UI & Dialog.

Completely separate from Edit Connection -> Port Forwarding (persistent SSH
config rules). Manages temporary, session-owned Local (-L), Remote (-R), and
Dynamic (-D) tunnels without modifying ~/.ssh/config or reconnecting SSH.
"""

from __future__ import annotations

import logging
from gettext import gettext as _
from typing import Callable, Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("Gdk", "4.0")
from gi.repository import Adw, Gdk, Gtk, Pango

from . import icon_utils
from .accessibility import label_icon_button
from .core.forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    DEFAULT_REMOTE_DEST_HOST,
    RuntimeForwardRule,
    RuntimeForwardStatus,
    RuntimeForwardType,
    format_forward_visualization,
    is_exposed_bind_host,
)
from .session_forwards import SessionForwardManager
from .session_tools_panel import ensure_session_tools_panel_css

logger = logging.getLogger(__name__)

_FORWARD_PANEL_CSS = """
.rtfwd-card {
    padding: 10px 12px;
    border-radius: 10px;
    background-color: alpha(currentColor, 0.04);
    border: 1px solid alpha(currentColor, 0.08);
}
.rtfwd-type-title {
    font-weight: 700;
    font-size: 0.90em;
}
.rtfwd-endpoint {
    font-family: monospace;
    font-weight: 600;
    font-size: 0.92em;
}
.rtfwd-flag-pill {
    font-family: monospace;
    font-size: 0.78em;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 6px;
    background-color: alpha(currentColor, 0.09);
}
.rtfwd-flag-local {
    color: @blue_3;
}
.rtfwd-flag-remote {
    color: @orange_4;
}
.rtfwd-flag-dynamic {
    color: @green_5;
}
.rtfwd-status-pill {
    font-size: 0.78em;
    font-weight: 700;
    padding: 1px 7px;
    border-radius: 999px;
}
.rtfwd-status-active {
    background-color: alpha(@success_color, 0.16);
    color: @success_color;
}
.rtfwd-status-starting {
    background-color: alpha(@warning_color, 0.16);
    color: @warning_color;
}
.rtfwd-status-stopped {
    background-color: alpha(currentColor, 0.09);
}
.rtfwd-status-failed {
    background-color: alpha(@error_color, 0.16);
    color: @error_color;
}
.rtfwd-error-box {
    padding: 6px 8px;
    border-radius: 6px;
    background-color: alpha(@error_color, 0.10);
    color: @error_color;
    font-size: 0.84em;
}
.rtfwd-warning-note {
    color: @warning_color;
    font-size: 0.82em;
}
"""

_css_installed_displays: set = set()


def _ensure_forward_panel_css() -> None:
    ensure_session_tools_panel_css()
    display = Gdk.Display.get_default()
    if display is None:
        return
    key = id(display)
    if key in _css_installed_displays:
        return
    try:
        provider = Gtk.CssProvider()
        provider.load_from_data(_FORWARD_PANEL_CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        _css_installed_displays.add(key)
    except Exception:
        logger.debug("Could not install runtime forward panel CSS", exc_info=True)


_TYPE_OPTIONS = (
    (RuntimeForwardType.LOCAL, _("Local Forwarding (-L)")),
    (RuntimeForwardType.REMOTE, _("Remote Forwarding (-R)")),
    (RuntimeForwardType.DYNAMIC, _("Dynamic SOCKS5 (-D)")),
)


class RuntimeForwardDialog(Adw.Window):
    """Graphical dialog to add or edit a temporary session port forward."""

    __gtype_name__ = "SshPilotRuntimeForwardDialog"

    def __init__(
        self,
        *,
        manager: SessionForwardManager,
        parent: Optional[Gtk.Window] = None,
        existing_rule: Optional[RuntimeForwardRule] = None,
        on_submitted: Optional[Callable[[RuntimeForwardRule], None]] = None,
    ) -> None:
        super().__init__(
            title=(
                _("Edit Temporary Port Forward")
                if existing_rule is not None
                else _("Add Temporary Port Forward")
            ),
            modal=True,
            default_width=460,
            resizable=False,
        )
        _ensure_forward_panel_css()
        if parent is not None and isinstance(parent, Gtk.Window):
            self.set_transient_for(parent)

        self._manager = manager
        self._existing_rule = existing_rule
        self._on_submitted = on_submitted

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)

        header = Adw.HeaderBar()
        header.set_show_end_title_buttons(False)
        header.set_show_start_title_buttons(False)

        cancel_btn = Gtk.Button(label=_("Cancel"))
        cancel_btn.connect("clicked", lambda _b: self.close())
        header.pack_start(cancel_btn)

        self._submit_btn = Gtk.Button(
            label=_("Save") if existing_rule is not None else _("Start")
        )
        self._submit_btn.add_css_class("suggested-action")
        self._submit_btn.connect("clicked", self._on_submit_clicked)
        header.pack_end(self._submit_btn)

        outer.append(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        content.set_margin_top(14)
        content.set_margin_bottom(16)
        content.set_margin_start(16)
        content.set_margin_end(16)

        # Lifetime guarantee banner
        note_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        note_icon = icon_utils.new_image_from_icon_name("dialog-information-symbolic")
        note_icon.set_pixel_size(16)
        note_box.append(note_icon)
        note_label = Gtk.Label(
            label=_(
                "Lifetime: Current session only. Activates immediately without "
                "reconnecting or modifying SSH config."
            )
        )
        note_label.set_wrap(True)
        note_label.set_xalign(0.0)
        note_label.add_css_class("dim-label")
        note_label.add_css_class("caption")
        note_box.append(note_label)
        content.append(note_box)

        # Inline validation / conflict error label
        self._error_label = Gtk.Label()
        self._error_label.set_wrap(True)
        self._error_label.set_xalign(0.0)
        self._error_label.add_css_class("rtfwd-error-box")
        self._error_label.set_visible(False)
        content.append(self._error_label)

        form_group = Adw.PreferencesGroup()

        # 1. Forwarding type
        type_model = Gtk.StringList.new([label for _ft, label in _TYPE_OPTIONS])
        self._type_row = Adw.ComboRow(title=_("Forwarding Type"))
        self._type_row.set_model(type_model)
        self._type_row.connect("notify::selected", self._on_type_changed)
        form_group.add(self._type_row)

        # 2. Local / Listen bind address
        self._bind_host_row = Adw.EntryRow(title=_("Local Bind Address"))
        self._bind_host_row.set_text(
            existing_rule.bind_host if existing_rule else DEFAULT_LOCAL_BIND_HOST
        )
        self._bind_host_row.connect("changed", self._on_bind_host_changed)
        form_group.add(self._bind_host_row)

        # 3. Local / Listen port
        self._bind_port_row = Adw.EntryRow(title=_("Local Port"))
        self._bind_port_row.set_input_purpose(Gtk.InputPurpose.DIGITS)
        if existing_rule is not None:
            self._bind_port_row.set_text(str(existing_rule.bind_port))
        self._bind_port_row.connect("entry-activated", self._on_submit_clicked)
        form_group.add(self._bind_port_row)

        # 4. Remote destination host
        self._dest_host_row = Adw.EntryRow(title=_("Remote Destination Host"))
        self._dest_host_row.set_text(
            (existing_rule.destination_host or DEFAULT_REMOTE_DEST_HOST)
            if existing_rule
            else DEFAULT_REMOTE_DEST_HOST
        )
        self._dest_host_row.connect("entry-activated", self._on_submit_clicked)
        form_group.add(self._dest_host_row)

        # 5. Remote destination port
        self._dest_port_row = Adw.EntryRow(title=_("Remote Destination Port"))
        self._dest_port_row.set_input_purpose(Gtk.InputPurpose.DIGITS)
        if existing_rule is not None and existing_rule.destination_port is not None:
            self._dest_port_row.set_text(str(existing_rule.destination_port))
        self._dest_port_row.connect("entry-activated", self._on_submit_clicked)
        form_group.add(self._dest_port_row)

        # 6. Optional description
        self._description_row = Adw.EntryRow(title=_("Description (optional)"))
        if existing_rule is not None and existing_rule.description:
            self._description_row.set_text(existing_rule.description)
        self._description_row.connect("entry-activated", self._on_submit_clicked)
        form_group.add(self._description_row)

        content.append(form_group)

        # Exposure warning when binding 0.0.0.0 / * / ::
        self._exposure_warning = Gtk.Label(
            label=_(
                "Binding to all interfaces exposes this forwarded port on your "
                "network. Use 127.0.0.1 for local-only access."
            )
        )
        self._exposure_warning.set_wrap(True)
        self._exposure_warning.set_xalign(0.0)
        self._exposure_warning.add_css_class("rtfwd-warning-note")
        self._exposure_warning.set_visible(False)
        content.append(self._exposure_warning)

        outer.append(content)
        self.set_content(outer)

        # Initialize type selection & dependent labels
        if existing_rule is not None:
            for idx, (ft, _lbl) in enumerate(_TYPE_OPTIONS):
                if ft is existing_rule.forward_type:
                    self._type_row.set_selected(idx)
                    break
        self._update_field_labels()
        self._on_bind_host_changed()

    def _selected_forward_type(self) -> RuntimeForwardType:
        idx = int(self._type_row.get_selected())
        if 0 <= idx < len(_TYPE_OPTIONS):
            return _TYPE_OPTIONS[idx][0]
        return RuntimeForwardType.LOCAL

    def _on_type_changed(self, *_args) -> None:
        self._update_field_labels()
        self._clear_error()

    def _update_field_labels(self) -> None:
        ftype = self._selected_forward_type()
        if ftype is RuntimeForwardType.LOCAL:
            self._bind_host_row.set_title(_("Local Bind Address"))
            self._bind_port_row.set_title(_("Local Port"))
            self._dest_host_row.set_title(_("Remote Destination Host"))
            self._dest_port_row.set_title(_("Remote Destination Port"))
            self._dest_host_row.set_visible(True)
            self._dest_port_row.set_visible(True)
        elif ftype is RuntimeForwardType.REMOTE:
            self._bind_host_row.set_title(_("Remote Bind Address"))
            self._bind_port_row.set_title(_("Remote Listen Port"))
            self._dest_host_row.set_title(_("Local Destination Host"))
            self._dest_port_row.set_title(_("Local Destination Port"))
            self._dest_host_row.set_visible(True)
            self._dest_port_row.set_visible(True)
        else:
            self._bind_host_row.set_title(_("Local SOCKS5 Bind Address"))
            self._bind_port_row.set_title(_("Local SOCKS5 Port"))
            self._dest_host_row.set_visible(False)
            self._dest_port_row.set_visible(False)

    def _on_bind_host_changed(self, *_args) -> None:
        exposed = is_exposed_bind_host(self._bind_host_row.get_text())
        self._exposure_warning.set_visible(exposed)
        self._clear_error()

    def _show_error(self, message: str) -> None:
        self._error_label.set_text(message)
        self._error_label.set_visible(True)

    def _clear_error(self) -> None:
        self._error_label.set_visible(False)

    def _on_submit_clicked(self, *_args) -> None:
        ftype = self._selected_forward_type()
        bind_host = self._bind_host_row.get_text().strip() or DEFAULT_LOCAL_BIND_HOST
        bind_port = self._bind_port_row.get_text().strip()
        dest_host = (
            None
            if ftype is RuntimeForwardType.DYNAMIC
            else self._dest_host_row.get_text().strip()
        )
        dest_port = (
            None
            if ftype is RuntimeForwardType.DYNAMIC
            else self._dest_port_row.get_text().strip()
        )
        description = self._description_row.get_text().strip()

        if self._existing_rule is not None:
            rule, err = self._manager.edit_rule(
                self._existing_rule.rule_id,
                forward_type=ftype,
                bind_host=bind_host,
                bind_port=bind_port,
                destination_host=dest_host,
                destination_port=dest_port,
                description=description,
                restart_if_active=True,
            )
        else:
            rule, err = self._manager.add_rule(
                forward_type=ftype,
                bind_host=bind_host,
                bind_port=bind_port,
                destination_host=dest_host,
                destination_port=dest_port,
                description=description,
                auto_start=True,
            )

        if err is not None:
            self._show_error(err)
            return

        if rule is not None and callable(self._on_submitted):
            try:
                self._on_submitted(rule)
            except Exception:
                logger.debug("Forward dialog callback failed", exc_info=True)
        self.close()


class _RuntimeForwardCard(Gtk.Box):
    """Readable card representing one session-owned temporary port forward."""

    def __init__(
        self,
        rule: RuntimeForwardRule,
        *,
        on_toggle: Callable[[RuntimeForwardRule], None],
        on_edit: Callable[[RuntimeForwardRule], None],
        on_delete: Callable[[RuntimeForwardRule], None],
        on_copy: Callable[[RuntimeForwardRule, str], None],
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add_css_class("rtfwd-card")
        self.set_hexpand(True)

        type_title, flag_badge, endpoint_text, copyable = format_forward_visualization(
            rule
        )

        # Row 1: Type title + flag pill + status badge
        top_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        top_row.set_hexpand(True)

        flag_lbl = Gtk.Label(label=flag_badge)
        flag_lbl.add_css_class("rtfwd-flag-pill")
        flag_lbl.add_css_class(f"rtfwd-flag-{rule.forward_type.value}")
        top_row.append(flag_lbl)

        title_lbl = Gtk.Label(label=_(type_title))
        title_lbl.add_css_class("rtfwd-type-title")
        title_lbl.set_xalign(0.0)
        title_lbl.set_hexpand(True)
        title_lbl.set_ellipsize(Pango.EllipsizeMode.END)
        top_row.append(title_lbl)

        status_text, status_css = self._status_display(rule.status)
        status_pill = Gtk.Label(label=status_text)
        status_pill.add_css_class("rtfwd-status-pill")
        status_pill.add_css_class(status_css)
        top_row.append(status_pill)

        self.append(top_row)

        # Optional description
        if rule.description:
            desc_lbl = Gtk.Label(label=rule.description)
            desc_lbl.add_css_class("caption")
            desc_lbl.add_css_class("dim-label")
            desc_lbl.set_xalign(0.0)
            desc_lbl.set_wrap(True)
            self.append(desc_lbl)

        # Row 2: Readable endpoint visualization (e.g. 127.0.0.1:5900 → localhost:5905)
        ep_lbl = Gtk.Label(label=endpoint_text)
        ep_lbl.add_css_class("rtfwd-endpoint")
        ep_lbl.set_xalign(0.0)
        ep_lbl.set_selectable(True)
        ep_lbl.set_wrap(True)
        self.append(ep_lbl)

        # Row 3: Metadata (Owner + Lifetime)
        meta_text = _("Owner: {owner} · Lifetime: {lifetime}").format(
            owner=rule.session_label or rule.session_id,
            lifetime=_(rule.lifetime),
        )
        meta_lbl = Gtk.Label(label=meta_text)
        meta_lbl.add_css_class("caption")
        meta_lbl.add_css_class("dim-label")
        meta_lbl.set_xalign(0.0)
        meta_lbl.set_wrap(True)
        self.append(meta_lbl)

        # Optional error banner
        if rule.status is RuntimeForwardStatus.FAILED and rule.error_message:
            err_lbl = Gtk.Label(label=rule.error_message)
            err_lbl.add_css_class("rtfwd-error-box")
            err_lbl.set_xalign(0.0)
            err_lbl.set_wrap(True)
            err_lbl.set_selectable(True)
            self.append(err_lbl)

        # Row 4: Actions (Start/Stop, Copy Endpoint, Edit, Delete)
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        actions.set_margin_top(2)

        toggle_btn = Gtk.Button()
        toggle_btn.add_css_class("flat")
        if rule.is_live:
            icon_utils.set_button_icon(toggle_btn, "media-playback-stop-symbolic")
            label_icon_button(toggle_btn, _("Stop Tunnel"))
        else:
            icon_utils.set_button_icon(toggle_btn, "media-playback-start-symbolic")
            label_icon_button(toggle_btn, _("Start Tunnel"))
        toggle_btn.connect("clicked", lambda _b, r=rule: on_toggle(r))
        actions.append(toggle_btn)

        copy_btn = Gtk.Button()
        icon_utils.set_button_icon(copy_btn, "edit-copy-symbolic")
        copy_btn.add_css_class("flat")
        label_icon_button(copy_btn, _("Copy Endpoint ({ep})").format(ep=copyable))
        copy_btn.connect("clicked", lambda _b, r=rule, c=copyable: on_copy(r, c))
        actions.append(copy_btn)

        edit_btn = Gtk.Button()
        icon_utils.set_button_icon(edit_btn, "document-edit-symbolic")
        edit_btn.add_css_class("flat")
        label_icon_button(edit_btn, _("Edit Forwarding Rule"))
        edit_btn.connect("clicked", lambda _b, r=rule: on_edit(r))
        actions.append(edit_btn)

        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        actions.append(spacer)

        delete_btn = Gtk.Button()
        icon_utils.set_button_icon(delete_btn, "user-trash-symbolic")
        delete_btn.add_css_class("flat")
        label_icon_button(delete_btn, _("Delete Forwarding Rule"))
        delete_btn.connect("clicked", lambda _b, r=rule: on_delete(r))
        actions.append(delete_btn)

        self.append(actions)

    @staticmethod
    def _status_display(status: RuntimeForwardStatus):
        if status is RuntimeForwardStatus.ACTIVE:
            return _("Active"), "rtfwd-status-active"
        if status is RuntimeForwardStatus.STARTING:
            return _("Starting…"), "rtfwd-status-starting"
        if status is RuntimeForwardStatus.FAILED:
            return _("Failed"), "rtfwd-status-failed"
        return _("Stopped"), "rtfwd-status-stopped"


class SessionPortForwardingPanel(Gtk.Box):
    """Collapsible Section C panel showing session-owned temporary tunnels."""

    __gtype_name__ = "SshPilotSessionPortForwardingPanel"

    def __init__(
        self,
        *,
        manager: SessionForwardManager,
        parent_window_provider: Optional[Callable[[], Optional[Gtk.Window]]] = None,
        on_collapse: Optional[Callable[[], None]] = None,
        on_active_count_changed: Optional[Callable[[int], None]] = None,
        on_toast: Optional[Callable[[str], None]] = None,
    ) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        _ensure_forward_panel_css()
        self.add_css_class("card")
        self.add_css_class("session-section-card")
        self.set_overflow(Gtk.Overflow.HIDDEN)
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_margin_start(4)
        self.set_margin_end(6)
        self.set_margin_top(6)
        self.set_margin_bottom(6)

        self._manager = manager
        self._parent_window_provider = parent_window_provider
        self._on_collapse = on_collapse
        self._on_active_count_changed = on_active_count_changed
        self._on_toast = on_toast

        # Section header
        header = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        header.add_css_class("session-section-header")

        hdr_icon = icon_utils.new_image_from_icon_name(
            "network-transmit-receive-symbolic"
        )
        hdr_icon.set_pixel_size(16)
        header.append(hdr_icon)

        title = Gtk.Label(label=_("Port Forwarding"))
        title.add_css_class("session-section-title")
        title.set_xalign(0.0)
        title.set_hexpand(True)
        header.append(title)

        self._count_badge = Gtk.Label(label="0")
        self._count_badge.add_css_class("session-tools-badge")
        self._count_badge.set_valign(Gtk.Align.CENTER)
        self._count_badge.set_visible(False)
        header.append(self._count_badge)

        add_btn = Gtk.Button()
        icon_utils.set_button_icon(add_btn, "list-add-symbolic")
        add_btn.add_css_class("flat")
        label_icon_button(add_btn, _("Add Temporary Port Forward"))
        add_btn.connect("clicked", lambda _b: self.open_add_dialog())
        header.append(add_btn)

        close_btn = Gtk.Button()
        icon_utils.set_button_icon(close_btn, "window-close-symbolic")
        close_btn.add_css_class("flat")
        label_icon_button(close_btn, _("Collapse Port Forwarding Panel"))
        close_btn.connect(
            "clicked", lambda _b: self._on_collapse() if self._on_collapse else None
        )
        header.append(close_btn)

        self.append(header)

        # Subtle subtitle clarifying temporary lifetime vs persistent config
        subtitle = Gtk.Label(
            label=_("Temporary session tunnels · SSH config is never modified")
        )
        subtitle.add_css_class("caption")
        subtitle.add_css_class("dim-label")
        subtitle.set_xalign(0.0)
        subtitle.set_wrap(True)
        subtitle.set_margin_start(10)
        subtitle.set_margin_end(10)
        subtitle.set_margin_top(6)
        subtitle.set_margin_bottom(4)
        self.append(subtitle)

        # Stack switching between empty state and scrollable rule list
        self._stack = Gtk.Stack()
        self._stack.set_vexpand(True)
        self._stack.set_hexpand(True)

        empty_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        empty_box.set_valign(Gtk.Align.CENTER)
        empty_box.set_halign(Gtk.Align.CENTER)
        empty_box.set_margin_start(16)
        empty_box.set_margin_end(16)
        empty_box.set_margin_top(16)
        empty_box.set_margin_bottom(16)

        empty_icon = icon_utils.new_image_from_icon_name(
            "network-transmit-receive-symbolic"
        )
        empty_icon.set_pixel_size(32)
        empty_icon.add_css_class("dim-label")
        empty_box.append(empty_icon)

        empty_title = Gtk.Label(label=_("No Active Temporary Tunnels"))
        empty_title.add_css_class("heading")
        empty_box.append(empty_title)

        empty_desc = Gtk.Label(
            label=_(
                "Add a Local (-L), Remote (-R), or Dynamic (-D) tunnel live "
                "without reconnecting this session."
            )
        )
        empty_desc.add_css_class("dim-label")
        empty_desc.add_css_class("caption")
        empty_desc.set_justify(Gtk.Justification.CENTER)
        empty_desc.set_wrap(True)
        empty_box.append(empty_desc)

        empty_add_btn = Gtk.Button(label=_("Add Tunnel"))
        empty_add_btn.add_css_class("suggested-action")
        empty_add_btn.add_css_class("pill")
        empty_add_btn.set_halign(Gtk.Align.CENTER)
        empty_add_btn.connect("clicked", lambda _b: self.open_add_dialog())
        empty_box.append(empty_add_btn)

        self._stack.add_named(empty_box, "empty")

        self._list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self._list_box.set_margin_start(10)
        self._list_box.set_margin_end(10)
        self._list_box.set_margin_top(6)
        self._list_box.set_margin_bottom(10)

        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_vexpand(True)
        scroller.set_hexpand(True)
        scroller.set_child(self._list_box)

        self._stack.add_named(scroller, "list")
        self.append(self._stack)

        self._manager.add_listener(self.refresh)
        self.refresh()

    @property
    def manager(self) -> SessionForwardManager:
        return self._manager

    def _parent_window(self) -> Optional[Gtk.Window]:
        if callable(self._parent_window_provider):
            win = self._parent_window_provider()
            if isinstance(win, Gtk.Window):
                return win
        root = self.get_root()
        return root if isinstance(root, Gtk.Window) else None

    def open_add_dialog(self) -> RuntimeForwardDialog:
        dialog = RuntimeForwardDialog(
            manager=self._manager,
            parent=self._parent_window(),
        )
        dialog.present()
        return dialog

    def open_edit_dialog(self, rule: RuntimeForwardRule) -> RuntimeForwardDialog:
        dialog = RuntimeForwardDialog(
            manager=self._manager,
            parent=self._parent_window(),
            existing_rule=rule,
        )
        dialog.present()
        return dialog

    def _on_toggle_rule(self, rule: RuntimeForwardRule) -> None:
        if rule.is_live:
            self._manager.stop_rule(rule.rule_id)
        else:
            err = self._manager.start_rule(rule.rule_id)
            if err and self._on_toast:
                self._on_toast(err)

    def _on_delete_rule(self, rule: RuntimeForwardRule) -> None:
        self._manager.delete_rule(rule.rule_id)

    def _on_copy_endpoint(self, _rule: RuntimeForwardRule, endpoint: str) -> None:
        try:
            display = Gdk.Display.get_default()
            if display is not None:
                display.get_clipboard().set(endpoint)
            if self._on_toast:
                self._on_toast(_("Copied {endpoint}").format(endpoint=endpoint))
        except Exception:
            logger.debug("Could not copy endpoint to clipboard", exc_info=True)

    def refresh(self) -> None:
        """Rebuild tunnel cards from the owning SessionForwardManager."""
        child = self._list_box.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._list_box.remove(child)
            child = nxt

        rules = self._manager.list_rules()
        active = self._manager.active_count()
        self._count_badge.set_text(str(active))
        self._count_badge.set_visible(active > 0)
        if callable(self._on_active_count_changed):
            try:
                self._on_active_count_changed(active)
            except Exception:
                pass

        if not rules:
            self._stack.set_visible_child_name("empty")
            return

        self._stack.set_visible_child_name("list")
        for rule in rules:
            card = _RuntimeForwardCard(
                rule,
                on_toggle=self._on_toggle_rule,
                on_edit=self.open_edit_dialog,
                on_delete=self._on_delete_rule,
                on_copy=self._on_copy_endpoint,
            )
            self._list_box.append(card)
