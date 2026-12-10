"""Per-session quick-action toolbar for active SSH terminal sessions.

Provides Tabby-style quick access directly inside each SSH session:
- Upload File
- Upload Folder
- Download / File Manager (toggles Section B: File Transfer)
- Port Forwarding (toggles Section C: Port Forwarding)
- Connection Settings

Uses native GTK4/Libadwaita symbolic icons via :mod:`sshpilot.icon_utils` and
automatically disables connection-dependent actions when the session is
disconnected.
"""

from __future__ import annotations

import logging
from gettext import gettext as _
from typing import Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GObject, Gtk, Pango

from . import icon_utils
from .accessibility import label_icon_button

logger = logging.getLogger(__name__)

_SESSION_TOOLBAR_CSS = """
.session-tools-bar {
    padding: 3px 8px;
    border-bottom: 1px solid alpha(currentColor, 0.10);
    background-color: alpha(currentColor, 0.03);
    min-height: 34px;
}
.session-tools-bar button {
    min-height: 26px;
    min-width: 26px;
    padding: 2px 6px;
}
.session-tools-host-label {
    font-size: 0.85em;
    font-weight: 600;
    opacity: 0.85;
}
.session-tools-status-dot {
    min-width: 7px;
    min-height: 7px;
    border-radius: 999px;
    background-color: alpha(currentColor, 0.35);
}
.session-tools-status-dot.connected {
    background-color: @success_color;
}
.session-tools-status-dot.connecting {
    background-color: @warning_color;
}
.session-tools-status-dot.disconnected {
    background-color: @error_color;
}
.session-tools-badge {
    font-size: 0.72em;
    font-weight: 700;
    padding: 0 5px;
    border-radius: 999px;
    background-color: @accent_bg_color;
    color: @accent_fg_color;
    min-height: 15px;
}
.session-tools-vnc-active {
    color: @success_color;
}
.session-tools-vnc-busy {
    color: @warning_color;
}
"""

_css_installed_displays: set = set()


def _ensure_session_toolbar_css() -> None:
    display = Gdk.Display.get_default()
    if display is None:
        return
    key = id(display)
    if key in _css_installed_displays:
        return
    try:
        provider = Gtk.CssProvider()
        provider.load_from_data(_SESSION_TOOLBAR_CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        _css_installed_displays.add(key)
    except Exception:
        logger.debug("Could not install session toolbar CSS", exc_info=True)


def _button_content_with_badge(icon_name: str, badge_label: Gtk.Label) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
    box.set_valign(Gtk.Align.CENTER)
    img = icon_utils.new_image_from_icon_name(icon_name)
    img.set_pixel_size(16)
    box.append(img)
    badge_label.add_css_class("session-tools-badge")
    badge_label.set_valign(Gtk.Align.CENTER)
    badge_label.set_visible(False)
    box.append(badge_label)
    return box


class SessionToolbar(Gtk.Box):
    """Compact per-session toolbar placed at the top of an SSH terminal card."""

    __gtype_name__ = "SshPilotSessionToolbar"

    __gsignals__ = {
        "upload-file-requested": (GObject.SignalFlags.RUN_FIRST, None, ()),
        "upload-folder-requested": (GObject.SignalFlags.RUN_FIRST, None, ()),
        "file-transfer-toggled": (GObject.SignalFlags.RUN_FIRST, None, (bool,)),
        "port-forwarding-toggled": (GObject.SignalFlags.RUN_FIRST, None, (bool,)),
        "quick-vnc-requested": (GObject.SignalFlags.RUN_FIRST, None, ()),
        "connection-settings-requested": (GObject.SignalFlags.RUN_FIRST, None, ()),
    }

    def __init__(self, session_label: str = "") -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        _ensure_session_toolbar_css()
        self.add_css_class("session-tools-bar")
        self.set_hexpand(True)
        self.set_vexpand(False)

        self._syncing_toggles = False
        self._connected = False

        # Left side: session connection status indicator & host label
        status_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        status_box.set_valign(Gtk.Align.CENTER)
        status_box.set_hexpand(True)

        self._status_dot = Gtk.Box()
        self._status_dot.add_css_class("session-tools-status-dot")
        self._status_dot.set_valign(Gtk.Align.CENTER)
        status_box.append(self._status_dot)

        self._host_label = Gtk.Label(label=session_label or "")
        self._host_label.add_css_class("session-tools-host-label")
        self._host_label.set_xalign(0.0)
        self._host_label.set_ellipsize(Pango.EllipsizeMode.END)
        self._host_label.set_hexpand(True)
        status_box.append(self._host_label)

        self._state_caption = Gtk.Label(label=_("Connecting…"))
        self._state_caption.add_css_class("dim-label")
        self._state_caption.add_css_class("caption")
        self._state_caption.set_valign(Gtk.Align.CENTER)
        self._state_caption.set_margin_end(4)
        status_box.append(self._state_caption)

        self.append(status_box)

        # Right side: Tabby-style quick action buttons
        actions_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=2)
        actions_box.set_valign(Gtk.Align.CENTER)

        # 1. Upload File
        self.upload_file_button = Gtk.Button()
        icon_utils.set_button_icon(self.upload_file_button, "document-send-symbolic")
        self.upload_file_button.add_css_class("flat")
        label_icon_button(self.upload_file_button, _("Upload File"))
        self.upload_file_button.set_focus_on_click(False)
        self.upload_file_button.connect(
            "clicked", lambda _btn: self.emit("upload-file-requested")
        )
        actions_box.append(self.upload_file_button)

        # 2. Upload Folder
        self.upload_folder_button = Gtk.Button()
        icon_utils.set_button_icon(
            self.upload_folder_button, "arrow-pointing-away-from-line-up-symbolic"
        )
        self.upload_folder_button.add_css_class("flat")
        label_icon_button(self.upload_folder_button, _("Upload Folder"))
        self.upload_folder_button.set_focus_on_click(False)
        self.upload_folder_button.connect(
            "clicked", lambda _btn: self.emit("upload-folder-requested")
        )
        actions_box.append(self.upload_folder_button)

        # 3. Download / File Manager (File Transfer section toggle)
        self._transfer_badge = Gtk.Label()
        self.file_transfer_button = Gtk.ToggleButton()
        self.file_transfer_button.set_child(
            _button_content_with_badge("folder-download-symbolic", self._transfer_badge)
        )
        self.file_transfer_button.add_css_class("flat")
        label_icon_button(self.file_transfer_button, _("Download / File Manager"))
        self.file_transfer_button.set_focus_on_click(False)
        self.file_transfer_button.connect("toggled", self._on_file_transfer_toggled)
        actions_box.append(self.file_transfer_button)

        # 4. Port Forwarding (Runtime Port Forwarding section toggle)
        self._forward_badge = Gtk.Label()
        self.port_forwarding_button = Gtk.ToggleButton()
        self.port_forwarding_button.set_child(
            _button_content_with_badge(
                "network-transmit-receive-symbolic", self._forward_badge
            )
        )
        self.port_forwarding_button.add_css_class("flat")
        label_icon_button(self.port_forwarding_button, _("Port Forwarding"))
        self.port_forwarding_button.set_focus_on_click(False)
        self.port_forwarding_button.connect("toggled", self._on_port_forwarding_toggled)
        actions_box.append(self.port_forwarding_button)

        # 5. Quick VNC (Start remote x11vnc, forward port, and launch local VNC viewer)
        self.quick_vnc_button = Gtk.Button()
        icon_utils.set_button_icon(self.quick_vnc_button, "computer-symbolic")
        self.quick_vnc_button.add_css_class("flat")
        label_icon_button(
            self.quick_vnc_button,
            _("Quick VNC (Start x11vnc, Forward & Open Viewer)"),
        )
        self.quick_vnc_button.set_focus_on_click(False)
        self.quick_vnc_button.connect(
            "clicked", lambda _btn: self.emit("quick-vnc-requested")
        )
        actions_box.append(self.quick_vnc_button)

        sep = Gtk.Separator(orientation=Gtk.Orientation.VERTICAL)
        sep.set_margin_start(2)
        sep.set_margin_end(2)
        sep.set_margin_top(4)
        sep.set_margin_bottom(4)
        actions_box.append(sep)

        # 5. Connection Settings
        self.connection_settings_button = Gtk.Button()
        icon_utils.set_button_icon(
            self.connection_settings_button, "preferences-system-symbolic"
        )
        self.connection_settings_button.add_css_class("flat")
        label_icon_button(self.connection_settings_button, _("Connection Settings"))
        self.connection_settings_button.set_focus_on_click(False)
        self.connection_settings_button.connect(
            "clicked", lambda _btn: self.emit("connection-settings-requested")
        )
        actions_box.append(self.connection_settings_button)

        self.append(actions_box)

        # Start disabled until the SSH session becomes connected.
        self._connection_required_widgets = (
            self.upload_file_button,
            self.upload_folder_button,
            self.file_transfer_button,
            self.port_forwarding_button,
            self.quick_vnc_button,
        )
        self.set_connected(False, state_name="connecting")

    def _on_file_transfer_toggled(self, button: Gtk.ToggleButton) -> None:
        if self._syncing_toggles:
            return
        self.emit("file-transfer-toggled", bool(button.get_active()))

    def _on_port_forwarding_toggled(self, button: Gtk.ToggleButton) -> None:
        if self._syncing_toggles:
            return
        self.emit("port-forwarding-toggled", bool(button.get_active()))

    def set_session_label(self, label: str) -> None:
        self._host_label.set_text(label or "")

    def set_connected(
        self,
        connected: bool,
        *,
        state_name: Optional[str] = None,
    ) -> None:
        """Update toolbar sensitivity and status indicator for session state."""
        self._connected = bool(connected)
        for widget in self._connection_required_widgets:
            widget.set_sensitive(self._connected)

        for css in ("connected", "connecting", "disconnected"):
            self._status_dot.remove_css_class(css)

        if self._connected:
            self._status_dot.add_css_class("connected")
            self._state_caption.set_text(_("Connected"))
        elif state_name == "connecting":
            self._status_dot.add_css_class("connecting")
            self._state_caption.set_text(_("Connecting…"))
        else:
            self._status_dot.add_css_class("disconnected")
            self._state_caption.set_text(_("Disconnected"))

    def is_connected(self) -> bool:
        return self._connected

    def set_can_edit_connection(self, editable: bool) -> None:
        self.connection_settings_button.set_sensitive(bool(editable))

    def set_file_transfer_open(self, is_open: bool) -> None:
        self._syncing_toggles = True
        try:
            self.file_transfer_button.set_active(bool(is_open))
        finally:
            self._syncing_toggles = False

    def set_port_forwarding_open(self, is_open: bool) -> None:
        self._syncing_toggles = True
        try:
            self.port_forwarding_button.set_active(bool(is_open))
        finally:
            self._syncing_toggles = False

    def set_active_transfer_count(self, count: int) -> None:
        n = max(0, int(count or 0))
        self._transfer_badge.set_text(str(n))
        self._transfer_badge.set_visible(n > 0)

    def set_active_forward_count(self, count: int) -> None:
        n = max(0, int(count or 0))
        self._forward_badge.set_text(str(n))
        self._forward_badge.set_visible(n > 0)

    def set_quick_vnc_state(self, *, busy: bool = False, active: bool = False) -> None:
        self.quick_vnc_button.remove_css_class("session-tools-vnc-busy")
        self.quick_vnc_button.remove_css_class("session-tools-vnc-active")
        if busy:
            self.quick_vnc_button.add_css_class("session-tools-vnc-busy")
            self.quick_vnc_button.set_tooltip_text(_("Starting Quick VNC…"))
        elif active:
            self.quick_vnc_button.add_css_class("session-tools-vnc-active")
            self.quick_vnc_button.set_tooltip_text(
                _("Quick VNC active — click to open VNC Viewer")
            )
        else:
            self.quick_vnc_button.set_tooltip_text(
                _("Quick VNC (Start x11vnc, Forward & Open Viewer)")
            )
