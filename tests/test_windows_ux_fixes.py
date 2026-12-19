"""Regression tests for Windows UX fixes:
1. Never call Gtk.Window.unminimize() when maximized or not minimized on win32
   (prevents Win32 SW_RESTORE from shrinking maximized windows when opening a
   modal SSH prompt).
2. Daemon password/challenge prompts clearly identify the target user@host.
3. Built-in terminal caches opaque wallpaper surface & Pango fonts/layout.
"""

from __future__ import annotations

import types

from sshpilot.window_dialogs import (
    present_for_modal_dialog,
    safe_unminimize_window,
)


class _FakeSurface:
    def __init__(self, state: int) -> None:
        self._state = state

    def get_state(self) -> int:
        return self._state


class _FakeWindow:
    def __init__(self, *, maximized: bool = False, minimized: bool = False, active: bool = False) -> None:
        self._maximized = maximized
        self._minimized = minimized
        self._active = active
        self.unminimize_calls = 0
        self.present_calls = 0

    def is_maximized(self) -> bool:
        return self._maximized

    def is_active(self) -> bool:
        return self._active

    def get_surface(self):
        from gi.repository import Gdk

        flag = int(Gdk.ToplevelState.MINIMIZED) if self._minimized else 0
        return _FakeSurface(flag)

    def unminimize(self) -> None:
        self.unminimize_calls += 1

    def present(self) -> None:
        self.present_calls += 1


def test_win32_present_for_modal_dialog_never_unmaximizes_window(monkeypatch) -> None:
    monkeypatch.setattr("sshpilot.window_dialogs.sys.platform", "win32")
    monkeypatch.setattr(
        "sshpilot.window_dialogs.Gdk.ToplevelState",
        types.SimpleNamespace(MINIMIZED=1),
        raising=False,
    )

    maximized_win = _FakeWindow(maximized=True, minimized=False, active=True)
    present_for_modal_dialog(maximized_win)
    assert maximized_win.unminimize_calls == 0
    assert maximized_win.present_calls == 0

    normal_inactive = _FakeWindow(maximized=False, minimized=False, active=False)
    present_for_modal_dialog(normal_inactive)
    assert normal_inactive.unminimize_calls == 0
    assert normal_inactive.present_calls == 1

    minimized_win = _FakeWindow(maximized=False, minimized=True, active=False)
    minimized_win.get_surface = lambda: _FakeSurface(1)
    safe_unminimize_window(minimized_win)
    assert minimized_win.unminimize_calls == 1


def test_linux_present_for_modal_dialog_preserves_maximized_and_presents(monkeypatch) -> None:
    monkeypatch.setattr("sshpilot.window_dialogs.sys.platform", "linux")

    maximized_win = _FakeWindow(maximized=True, minimized=False, active=True)
    present_for_modal_dialog(maximized_win)
    assert maximized_win.unminimize_calls == 0
    assert maximized_win.present_calls == 1

    normal_win = _FakeWindow(maximized=False, minimized=False, active=False)
    present_for_modal_dialog(normal_win)
    assert normal_win.unminimize_calls == 1
    assert normal_win.present_calls == 1


def test_noir_crimson_css_avoids_stacked_terminal_wallpapers() -> None:
    from sshpilot.noir_crimson_theme import _build_noir_crimson_css

    css = _build_noir_crimson_css()
    assert ".startpage" in css
    assert ".noir-vte-backdrop" in css
    assert "box-shadow: none;" in css
    # Terminal card/pane must not stack redundant CSS cover images over DrawingArea.
    assert ".terminal-card {" not in css
    assert css.count("background-image: url(") == 1


def test_upstream_github_updates_are_disabled(monkeypatch) -> None:
    from sshpilot import update_checker

    def _forbid_network(*_args, **_kwargs):
        raise AssertionError("Upstream GitHub network request must never run")

    monkeypatch.setattr(update_checker, "urlopen", _forbid_network)

    assert update_checker.UPSTREAM_UPDATES_DISABLED is True
    assert "mfat/sshpilot" not in update_checker.GITHUB_API_URL
    assert "mfat/sshpilot" not in update_checker.get_update_url()
    assert update_checker.get_latest_version() is None
    assert update_checker.check_for_updates() is None

    results = []
    update_checker.check_for_updates_async(results.append)
    assert results == [None]
