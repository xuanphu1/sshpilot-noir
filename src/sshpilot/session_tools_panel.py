"""Collapsible side-panel container for per-session File Transfer & Port Forwarding.

Hosts two independently collapsible sections for a single SSH session:
- Section B: File Transfer (``file_transfer``)
- Section C: Port Forwarding (``port_forwarding``)

When only one section is open it occupies the full panel height. When both are
open, they share a vertical resizable :class:`Gtk.Paned`. When both are
collapsed, the container reports ``has_visible_section() == False`` so the
hosting :class:`TerminalWidget` collapses the outer horizontal split cleanly.
"""

from __future__ import annotations

import logging
from typing import Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, GObject, Gtk

logger = logging.getLogger(__name__)

_TOOLS_PANEL_CSS = """
.session-tools-side-panel {
    min-width: 310px;
}
.session-section-card {
    border-radius: 12px;
}
.session-section-header {
    padding: 6px 10px;
    border-bottom: 1px solid alpha(currentColor, 0.10);
    background-color: alpha(currentColor, 0.03);
}
.session-section-title {
    font-weight: 700;
    font-size: 0.92em;
}
"""

_css_installed_displays: set = set()


def ensure_session_tools_panel_css() -> None:
    display = Gdk.Display.get_default()
    if display is None:
        return
    key = id(display)
    if key in _css_installed_displays:
        return
    try:
        provider = Gtk.CssProvider()
        provider.load_from_data(_TOOLS_PANEL_CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
        )
        _css_installed_displays.add(key)
    except Exception:
        logger.debug("Could not install session tools panel CSS", exc_info=True)


class SessionToolsContainer(Gtk.Box):
    """Per-session container holding independently collapsible Sections B and C."""

    __gtype_name__ = "SshPilotSessionToolsContainer"

    __gsignals__ = {
        # Emitted with True when at least one section is visible, False when both hidden.
        "visibility-changed": (GObject.SignalFlags.RUN_FIRST, None, (bool,)),
        # Emitted with (section_name, is_visible) when either section opens/closes.
        "section-toggled": (GObject.SignalFlags.RUN_FIRST, None, (str, bool)),
    }

    SECTION_FILE_TRANSFER = "file_transfer"
    SECTION_PORT_FORWARDING = "port_forwarding"

    def __init__(self) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        ensure_session_tools_panel_css()
        self.add_css_class("session-tools-side-panel")
        self.set_hexpand(False)
        self.set_vexpand(True)
        self.set_size_request(320, -1)

        self._file_transfer_widget: Optional[Gtk.Widget] = None
        self._port_forwarding_widget: Optional[Gtk.Widget] = None
        self._file_transfer_visible = False
        self._port_forwarding_visible = False
        self._split_paned: Optional[Gtk.Paned] = None
        self._split_position: Optional[int] = None
        self._was_visible = False

    def set_file_transfer_widget(self, widget: Optional[Gtk.Widget]) -> None:
        if self._file_transfer_widget is widget:
            return
        self._detach_children()
        self._file_transfer_widget = widget
        self._rebuild_layout()

    def set_port_forwarding_widget(self, widget: Optional[Gtk.Widget]) -> None:
        if self._port_forwarding_widget is widget:
            return
        self._detach_children()
        self._port_forwarding_widget = widget
        self._rebuild_layout()

    def is_file_transfer_visible(self) -> bool:
        return bool(self._file_transfer_visible and self._file_transfer_widget is not None)

    def is_port_forwarding_visible(self) -> bool:
        return bool(
            self._port_forwarding_visible and self._port_forwarding_widget is not None
        )

    def has_visible_section(self) -> bool:
        return self.is_file_transfer_visible() or self.is_port_forwarding_visible()

    def set_file_transfer_visible(self, visible: bool) -> None:
        target = bool(visible)
        if target == self._file_transfer_visible:
            return
        self._file_transfer_visible = target
        self._rebuild_layout()
        self.emit("section-toggled", self.SECTION_FILE_TRANSFER, self.is_file_transfer_visible())
        self._emit_visibility_if_changed()

    def set_port_forwarding_visible(self, visible: bool) -> None:
        target = bool(visible)
        if target == self._port_forwarding_visible:
            return
        self._port_forwarding_visible = target
        self._rebuild_layout()
        self.emit(
            "section-toggled",
            self.SECTION_PORT_FORWARDING,
            self.is_port_forwarding_visible(),
        )
        self._emit_visibility_if_changed()

    def _emit_visibility_if_changed(self) -> None:
        now_visible = self.has_visible_section()
        if now_visible != self._was_visible:
            self._was_visible = now_visible
            self.emit("visibility-changed", now_visible)

    def _detach_children(self) -> None:
        if self._split_paned is not None:
            try:
                pos = self._split_paned.get_position()
                if pos > 0:
                    self._split_position = pos
            except Exception:
                pass
            try:
                self._split_paned.set_start_child(None)
                self._split_paned.set_end_child(None)
            except Exception:
                pass
            self._split_paned = None

        child = self.get_first_child()
        while child is not None:
            next_child = child.get_next_sibling()
            try:
                self.remove(child)
            except Exception:
                pass
            child = next_child

        for widget in (self._file_transfer_widget, self._port_forwarding_widget):
            if widget is not None and widget.get_parent() is not None:
                try:
                    widget.unparent()
                except Exception:
                    pass

    def _rebuild_layout(self) -> None:
        self._detach_children()

        show_ft = self.is_file_transfer_visible()
        show_pf = self.is_port_forwarding_visible()

        if show_ft and show_pf:
            paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
            paned.set_wide_handle(False)
            paned.set_hexpand(True)
            paned.set_vexpand(True)
            paned.set_shrink_start_child(False)
            paned.set_shrink_end_child(False)
            paned.set_start_child(self._file_transfer_widget)
            paned.set_end_child(self._port_forwarding_widget)
            self.append(paned)
            self._split_paned = paned

            def _apply_pos() -> bool:
                if self._split_paned is not paned:
                    return False
                height = self.get_height()
                if height <= 0:
                    return True
                target = (
                    self._split_position
                    if self._split_position is not None and 120 < self._split_position < height - 120
                    else int(height * 0.52)
                )
                paned.set_position(target)
                return False

            if _apply_pos():
                GLib.idle_add(_apply_pos)
        elif show_ft and self._file_transfer_widget is not None:
            self.append(self._file_transfer_widget)
        elif show_pf and self._port_forwarding_widget is not None:
            self.append(self._port_forwarding_widget)
