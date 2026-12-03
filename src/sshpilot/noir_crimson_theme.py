"""Noir Crimson custom application theme inspired by Obsidian Suit, Crisp White
Shirt, and Silk Crimson Tie aesthetics.

Provides an installable/removable GTK4/Libadwaita stylesheet overlay
(``PRIORITY_APPLICATION + 1``) so users can switch cleanly between Follow
System, Light, Dark, and Noir Crimson at runtime without affecting default
Adwaita themes.
"""

from __future__ import annotations

import base64
import logging
import os
from functools import lru_cache
from pathlib import Path
from typing import Optional

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gtk

logger = logging.getLogger(__name__)

NOIR_CRIMSON_THEME_ID = "noir-crimson"
NOIR_CRIMSON_TERMINAL_THEME = "noir_crimson"

NOIR_CRIMSON_CSS = """
/* === Noir Crimson Palette (Obsidian Black · Crisp White · Silk Crimson) === */
@define-color accent_color #E01E37;
@define-color accent_bg_color #C8102E;
@define-color accent_fg_color #FFFFFF;
@define-color theme_selected_bg_color #C8102E;
@define-color theme_selected_fg_color #FFFFFF;
@define-color theme_unfocused_selected_bg_color #8F0A20;
@define-color theme_unfocused_selected_fg_color #FFFFFF;

@define-color window_bg_color #07080B;
@define-color window_fg_color #F2F4F8;
@define-color view_bg_color #0B0D11;
@define-color view_fg_color #F2F4F8;
@define-color headerbar_bg_color #090A0E;
@define-color headerbar_fg_color #F2F4F8;
@define-color headerbar_border_color rgba(255, 255, 255, 0.08);
@define-color headerbar_backdrop_color #07080B;
@define-color card_bg_color #111318;
@define-color card_fg_color #F2F4F8;
@define-color card_shade_color rgba(0, 0, 0, 0.55);
@define-color dialog_bg_color #101217;
@define-color dialog_fg_color #F2F4F8;
@define-color popover_bg_color #12151B;
@define-color popover_fg_color #F2F4F8;
@define-color sidebar_bg_color #0A0C10;
@define-color sidebar_fg_color #E6EAF0;
@define-color sidebar_backdrop_color #08090C;
@define-color sidebar_shade_color rgba(0, 0, 0, 0.50);

/* === Main Chrome & Surfaces === */
window,
.background {
    background-color: #07080B;
    color: #F2F4F8;
}

.content-titlebar,
headerbar {
    background-color: #090A0E;
    border-bottom: 1px solid rgba(255, 255, 255, 0.07);
    box-shadow: none;
}

.content-pane {
    background-color: #07080B;
}

/* === Tabs: crisp white active label + silk crimson tie accent bar === */
tabbar .box {
    background-color: transparent;
}

tabbar tab {
    color: #8E97A6;
    border-radius: 8px;
    transition: background-color 150ms ease, color 150ms ease;
}

tabbar tab:hover {
    background-color: rgba(255, 255, 255, 0.05);
    color: #F2F4F8;
}

tabbar tab:selected {
    background-color: #14171F;
    color: #FFFFFF;
    box-shadow: inset 0 -2px 0 0 #C8102E;
}

/* === Sidebar & Host List: tailored dark suit with crimson lapel highlight === */
.navigation-sidebar {
    background-color: #0A0C10;
}

.navigation-sidebar row {
    border-radius: 8px;
    transition: background-color 120ms ease;
}

.navigation-sidebar row:hover {
    background-color: rgba(255, 255, 255, 0.05);
}

.navigation-sidebar row:selected,
.navigation-sidebar row:selected:focus {
    background-color: rgba(200, 16, 46, 0.16);
    box-shadow: inset 3px 0 0 0 #C8102E;
    color: #FFFFFF;
}

.navigation-sidebar row:selected:hover {
    background-color: rgba(200, 16, 46, 0.24);
    box-shadow: inset 3px 0 0 0 #E01E37;
    color: #FFFFFF;
}

/* === Cards & Terminal Framing === */
.card,
.terminal-card,
.session-section-card {
    background-color: #101218;
    border: 1px solid rgba(255, 255, 255, 0.08);
    box-shadow: 0 2px 10px rgba(0, 0, 0, 0.45);
}

.terminal-bg {
    background-color: #07080B;
}

/* === Buttons & Controls === */
button.suggested-action {
    background-image: linear-gradient(to bottom, #D61434, #A90D26);
    background-color: #C8102E;
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 0.10);
}

button.suggested-action:hover {
    background-image: linear-gradient(to bottom, #E81F40, #C0102C);
    background-color: #E01E37;
}

button.suggested-action:active {
    background-image: none;
    background-color: #8F0A20;
}

button.flat:checked,
togglebutton.flat:checked {
    background-color: rgba(200, 16, 46, 0.22);
    color: #FFFFFF;
    box-shadow: inset 0 0 0 1px rgba(224, 30, 55, 0.45);
}

entry:focus-within,
row.entry:focus-within {
    outline-color: rgba(224, 30, 55, 0.70);
}

/* === Session Toolbar & Panels (Sections A / B / C) === */
.session-tools-bar {
    background-color: #0D0F14;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}

.session-tools-host-label {
    color: #F4F6FA;
    letter-spacing: 0.2px;
}

.session-tools-badge {
    background-image: linear-gradient(to bottom, #DC1636, #A40C24);
    background-color: #C8102E;
    color: #FFFFFF;
}

.session-section-header {
    background-color: #0D0F14;
    border-bottom: 1px solid rgba(255, 255, 255, 0.08);
    box-shadow: inset 2px 0 0 0 #C8102E;
}

.session-section-title {
    color: #F4F6FA;
}

.rtfwd-card,
.sft-xfer-card {
    background-color: #14171F;
    border: 1px solid rgba(255, 255, 255, 0.08);
}

.rtfwd-card:hover,
.sft-xfer-card:hover {
    border-color: rgba(200, 16, 46, 0.38);
}

.rtfwd-endpoint {
    color: #FFFFFF;
}

.sft-toolbar,
.sft-queue-header,
.sft-selection-bar {
    background-color: #0D0F14;
    border-color: rgba(255, 255, 255, 0.08);
}

.sft-path-entry {
    background-color: #080A0E;
    color: #F2F4F8;
    border: 1px solid rgba(255, 255, 255, 0.10);
}

progressbar trough {
    background-color: rgba(255, 255, 255, 0.08);
    min-height: 5px;
    border-radius: 999px;
}

progressbar progress {
    background-image: linear-gradient(to right, #9E0B22, #E01E37);
    background-color: #C8102E;
    min-height: 5px;
    border-radius: 999px;
}

/* === Welcome / Start Page === */
.startpage {
    background-color: #07080B;
}

.noir-crimson-emblem {
    border-radius: 999px;
    border: 1.5px solid rgba(200, 16, 46, 0.65);
    box-shadow: 0 0 28px rgba(200, 16, 46, 0.28), 0 8px 24px rgba(0, 0, 0, 0.85);
}

/* === Paned dividers === */
paned > separator {
    background-color: rgba(255, 255, 255, 0.07);
}

paned > separator:hover {
    background-color: rgba(200, 16, 46, 0.55);
}
"""

_active_providers: dict = {}


def noir_crimson_emblem_path() -> Optional[str]:
    """Return absolute path to the bundled Noir Crimson emblem artwork if present."""
    candidate = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "resources",
        "noir-crimson-emblem.jpg",
    )
    return candidate if os.path.isfile(candidate) else None


def noir_crimson_wallpaper_path() -> Optional[str]:
    """Return absolute path to the pre-blurred Noir Crimson wallpaper if present."""
    candidate = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "resources",
        "noir-crimson-wallpaper.jpg",
    )
    return candidate if os.path.isfile(candidate) else None


@lru_cache(maxsize=1)
def noir_crimson_wallpaper_data_uri() -> Optional[str]:
    """Return a compact base64 data URI for the blurred wallpaper (WebKit-safe)."""
    path = noir_crimson_wallpaper_path()
    if not path:
        return None
    try:
        raw = Path(path).read_bytes()
        encoded = base64.b64encode(raw).decode("ascii")
        return f"data:image/jpeg;base64,{encoded}"
    except Exception:
        logger.debug("Could not read Noir Crimson wallpaper asset", exc_info=True)
        return None


def _build_noir_crimson_css() -> str:
    wallpaper = noir_crimson_wallpaper_path()
    if not wallpaper:
        return NOIR_CRIMSON_CSS
    uri = Path(wallpaper).resolve().as_uri()
    wallpaper_css = f"""
/* === Blurred Atmospheric Suit & Crimson Tie Backdrop === */
.startpage {{
    background-color: #07080B;
    background-image: url("{uri}");
    background-size: cover;
    background-position: center;
    background-repeat: no-repeat;
}}

.content-pane,
.terminal-bg {{
    background-color: #07080B;
    background-image: url("{uri}");
    background-size: cover;
    background-position: center;
    background-repeat: no-repeat;
}}

.terminal-card {{
    background-color: rgba(8, 9, 13, 0.72);
    background-image: url("{uri}");
    background-size: cover;
    background-position: center;
    background-repeat: no-repeat;
}}

.session-section-card {{
    background-color: rgba(14, 16, 22, 0.86);
}}

.rtfwd-card,
.sft-xfer-card {{
    background-color: rgba(20, 23, 31, 0.88);
}}
"""
    return NOIR_CRIMSON_CSS + "\n" + wallpaper_css


def is_noir_crimson_theme(theme_key: Optional[str]) -> bool:
    return str(theme_key or "").strip().lower() == NOIR_CRIMSON_THEME_ID


def apply_noir_crimson_theme(enabled: bool) -> bool:
    """Install or remove the Noir Crimson CSS provider on the default display."""
    display = Gdk.Display.get_default()
    if display is None:
        return False

    key = id(display)
    existing = _active_providers.get(key)
    if not enabled:
        if existing is not None:
            try:
                Gtk.StyleContext.remove_provider_for_display(display, existing)
            except Exception:
                logger.debug("Could not remove Noir Crimson CSS provider", exc_info=True)
            _active_providers.pop(key, None)
        return False

    if existing is not None:
        return True

    try:
        provider = Gtk.CssProvider()
        provider.load_from_data(_build_noir_crimson_css().encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display,
            provider,
            Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION + 1,
        )
        _active_providers[key] = provider
        return True
    except Exception:
        logger.debug("Could not install Noir Crimson CSS provider", exc_info=True)
        return False
