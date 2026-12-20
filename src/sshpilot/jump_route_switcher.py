"""HeaderBar Jump Route & Failover Switcher widget (GTK4 / Libadwaita).

Provides a 1-click toggle and configuration popover to switch between a
Primary and Backup ProxyJump gateway (e.g. ``vq-50`` <-> ``qcvq1m``) or enable
Automatic Failover (prefer Primary, fall back to Backup if unreachable).

Saves configuration to ``ssh.jump_route`` in ``config.json``; the daemon's
:class:`~sshpilot.daemon.jump_route_runtime.JumpRouteRuntime` applies it at
launch time via a temporary ``-F`` overlay without ever modifying
``~/.ssh/config``.
"""

from __future__ import annotations

import logging
import re
import socket
import threading
import time
from gettext import gettext as _
from typing import Any, Callable, Iterable, List, Optional, Tuple

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk

from . import icon_utils
from .accessibility import label_icon_button
from .core.ssh.jump_route import (
    JUMP_ROUTE_SETTING_KEY,
    JumpRouteConfig,
    JumpRouteMode,
    format_jump_route_badge,
    validate_jump_alias,
)

logger = logging.getLogger(__name__)

_CSS_INSTALLED = False

_JUMP_ROUTE_CSS = """
.jump-route-pill {
    padding: 2px 8px;
    border-radius: 8px;
    font-size: 12px;
    font-weight: 600;
    border: 1px solid alpha(currentColor, 0.22);
}

.jump-route-pill.jump-route-active {
    background-color: rgba(200, 16, 46, 0.20);
    border: 1px solid rgba(224, 30, 55, 0.48);
}

.jump-route-pill.jump-route-backup {
    background-color: rgba(245, 166, 35, 0.18);
    border: 1px solid rgba(245, 166, 35, 0.50);
}

.jump-route-dot {
    min-width: 8px;
    min-height: 8px;
    border-radius: 999px;
    background-color: alpha(currentColor, 0.35);
}

.jump-route-dot.ok {
    background-color: #2EC27E;
}

.jump-route-dot.fail {
    background-color: #E01E37;
}
"""


def _ensure_css() -> None:
    global _CSS_INSTALLED
    if _CSS_INSTALLED:
        return
    try:
        display = Gdk.Display.get_default()
        if display is None:
            return
        provider = Gtk.CssProvider()
        provider.load_from_data(_JUMP_ROUTE_CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        _CSS_INSTALLED = True
    except Exception:
        logger.debug("Could not install Jump Route switcher CSS", exc_info=True)


def _extract_first_jump_token(conn: Any) -> str:
    data = getattr(conn, "data", None)
    raw = None
    if isinstance(data, dict):
        raw = data.get("proxy_jump") or data.get("proxyjump")
    if not raw:
        raw = getattr(conn, "proxy_jump", None)
    if not raw:
        return ""
    if isinstance(raw, (list, tuple)):
        tokens = [str(v or "").strip() for v in raw]
    else:
        tokens = [t.strip() for t in re.split(r"[\s,]+", str(raw)) if t.strip()]
    for tok in tokens:
        if not tok or tok.lower() == "none":
            continue
        if tok.lower().startswith("ssh://"):
            tok = tok[6:]
        tok = tok.split("/", 1)[0]
        if "@" in tok:
            tok = tok.rsplit("@", 1)[1]
        if tok.startswith("[") and "]" in tok:
            tok = tok[1 : tok.index("]")]
        elif tok.count(":") == 1:
            host_part, port_part = tok.rsplit(":", 1)
            if port_part.isdigit():
                tok = host_part
        if tok:
            return tok
    return ""


def resolve_frontend_entry_endpoint(
    alias: str,
    connections: Iterable[Any],
) -> Tuple[str, int, List[str]]:
    """Walk *alias*'s ProxyJump chain using loaded frontend connection objects
    to locate the outermost TCP ``(hostname, port)`` and hop path."""
    by_key: dict[str, Any] = {}
    for conn in connections or ():
        for attr in ("id", "nickname", "host"):
            val = str(getattr(conn, attr, "") or "").strip().lower()
            if val and val not in by_key:
                by_key[val] = conn

    current = str(alias or "").strip()
    seen: set[str] = set()
    chain: List[str] = []
    last_host = current
    last_port = 22
    for _ in range(8):
        if not current or current.lower() in seen:
            break
        seen.add(current.lower())
        chain.append(current)
        conn = by_key.get(current.lower())
        if conn is None:
            last_host = current
            break
        host = str(
            getattr(conn, "hostname", "")
            or getattr(conn, "host", "")
            or getattr(conn, "nickname", "")
            or current
        ).strip()
        try:
            port = int(getattr(conn, "port", 22) or 22)
        except (TypeError, ValueError):
            port = 22
        last_host, last_port = host, port
        nxt = _extract_first_jump_token(conn)
        if not nxt:
            break
        current = nxt
    return last_host, last_port, chain


class JumpRouteSwitcherButton(Gtk.MenuButton):
    """Compact HeaderBar menu button for Jump Route Failover & Quick Switching."""

    def __init__(
        self,
        *,
        config: Any,
        connections_provider: Callable[[], Iterable[Any]],
        on_toast: Optional[Callable[[str], None]] = None,
    ) -> None:
        super().__init__()
        _ensure_css()
        self._config = config
        self._connections_provider = connections_provider
        self._on_toast = on_toast
        self._route_config = self._load_config()
        self._syncing = False
        self._last_probe_active: Optional[str] = None
        self._host_aliases: List[str] = []

        self.set_can_focus(False)
        self.add_css_class("flat")
        self.add_css_class("jump-route-pill")

        btn_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
        btn_box.set_valign(Gtk.Align.CENTER)
        icon = icon_utils.new_image_from_icon_name("network-transmit-receive-symbolic")
        icon.set_pixel_size(14)
        self._button_label = Gtk.Label(label=_("Route"))
        btn_box.append(icon)
        btn_box.append(self._button_label)
        self.set_child(btn_box)

        label_icon_button(
            self,
            _("Jump Route"),
            tooltip=_("Switch ProxyJump gateway or enable automatic failover"),
        )

        self._popover = Gtk.Popover()
        self._popover.set_has_arrow(True)
        self._popover.set_autohide(True)
        self._popover.connect("show", self._on_popover_shown)
        self._build_popover_ui()
        self.set_popover(self._popover)

        self._refresh_button_appearance()

    # -- Persistence ---------------------------------------------------------

    def _load_config(self) -> JumpRouteConfig:
        if self._config is None:
            return JumpRouteConfig()
        try:
            raw = self._config.get_setting(JUMP_ROUTE_SETTING_KEY, None)
            return JumpRouteConfig.from_dict(raw)
        except Exception:
            return JumpRouteConfig()

    def _save_config(self, cfg: JumpRouteConfig, *, toast: Optional[str] = None) -> None:
        self._route_config = cfg
        if self._config is not None:
            try:
                self._config.set_setting(JUMP_ROUTE_SETTING_KEY, cfg.to_dict())
            except Exception:
                logger.warning("Could not persist ssh.jump_route setting", exc_info=True)
        self._refresh_button_appearance()
        self._sync_popover_from_config()
        if toast and callable(self._on_toast):
            try:
                self._on_toast(toast)
            except Exception:
                pass

    @property
    def route_config(self) -> JumpRouteConfig:
        return self._route_config

    # -- Popover UI ----------------------------------------------------------

    def _build_popover_ui(self) -> None:
        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        root.set_size_request(330, -1)
        root.set_margin_top(12)
        root.set_margin_bottom(12)
        root.set_margin_start(14)
        root.set_margin_end(14)

        # Header row with title + quick Swap button
        hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = Gtk.Label(label=_("Jump Route & Failover"))
        title.add_css_class("heading")
        title.set_xalign(0.0)
        title.set_hexpand(True)
        hdr.append(title)

        self._swap_btn = Gtk.Button(label=_("Switch ⇄"))
        self._swap_btn.add_css_class("flat")
        self._swap_btn.set_tooltip_text(
            _("Quick-switch active route between Primary and Backup")
        )
        self._swap_btn.connect("clicked", self._on_quick_swap_clicked)
        hdr.append(self._swap_btn)
        root.append(hdr)

        # Gateway host entries
        hosts_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)

        self._primary_entry, self._primary_dot, self._primary_status = (
            self._build_gateway_row(_("Primary Jump Host"), _("e.g. vq-50"))
        )
        self._backup_entry, self._backup_dot, self._backup_status = (
            self._build_gateway_row(_("Backup Jump Host"), _("e.g. qcvq1m"))
        )
        self._primary_entry.connect("changed", self._on_entries_changed)
        self._backup_entry.connect("changed", self._on_entries_changed)
        hosts_box.append(self._primary_entry._row_box)
        hosts_box.append(self._backup_entry._row_box)
        root.append(hosts_box)

        root.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))

        # Mode selector (radio buttons)
        modes_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        mode_lbl = Gtk.Label(label=_("Routing Mode"))
        mode_lbl.add_css_class("caption-heading")
        mode_lbl.set_xalign(0.0)
        modes_box.append(mode_lbl)

        self._mode_buttons: dict[JumpRouteMode, Gtk.CheckButton] = {}
        group_anchor: Optional[Gtk.CheckButton] = None
        for mode, label_text in (
            (JumpRouteMode.OFF, _("Off (use ~/.ssh/config as-is)")),
            (JumpRouteMode.AUTO, _("Auto Failover (Primary → Backup)")),
            (JumpRouteMode.PRIMARY, _("Force Primary")),
            (JumpRouteMode.BACKUP, _("Force Backup")),
        ):
            btn = Gtk.CheckButton(label=label_text)
            if group_anchor is not None:
                btn.set_group(group_anchor)
            else:
                group_anchor = btn
            btn.connect("toggled", self._on_mode_toggled, mode)
            self._mode_buttons[mode] = btn
            modes_box.append(btn)
        root.append(modes_box)

        self._error_label = Gtk.Label(label="")
        self._error_label.add_css_class("error")
        self._error_label.add_css_class("caption")
        self._error_label.set_xalign(0.0)
        self._error_label.set_wrap(True)
        self._error_label.set_visible(False)
        root.append(self._error_label)

        # Action row: Test Routes + Apply
        actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._test_btn = Gtk.Button(label=_("Test Routes"))
        self._test_btn.connect("clicked", self._on_test_routes_clicked)
        actions.append(self._test_btn)

        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        actions.append(spacer)

        self._apply_btn = Gtk.Button(label=_("Apply"))
        self._apply_btn.add_css_class("suggested-action")
        self._apply_btn.connect("clicked", self._on_apply_clicked)
        actions.append(self._apply_btn)
        root.append(actions)

        hint = Gtk.Label(
            label=_(
                "Applies to new SSH, SFTP and Port Forwarding sessions "
                "(including nested ProxyJump). Never modifies ~/.ssh/config."
            )
        )
        hint.add_css_class("caption")
        hint.add_css_class("dim-label")
        hint.set_xalign(0.0)
        hint.set_wrap(True)
        hint.set_max_width_chars(44)
        root.append(hint)

        self._popover.set_child(root)
        self._sync_popover_from_config()

    def _build_gateway_row(
        self, title: str, placeholder: str
    ) -> Tuple[Gtk.Entry, Gtk.Box, Gtk.Label]:
        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)

        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        dot = Gtk.Box()
        dot.add_css_class("jump-route-dot")
        dot.set_valign(Gtk.Align.CENTER)
        top.append(dot)

        lbl = Gtk.Label(label=title)
        lbl.add_css_class("caption-heading")
        lbl.set_xalign(0.0)
        lbl.set_hexpand(True)
        top.append(lbl)

        status_lbl = Gtk.Label(label="")
        status_lbl.add_css_class("caption")
        status_lbl.add_css_class("dim-label")
        top.append(status_lbl)
        outer.append(top)

        input_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
        entry = Gtk.Entry()
        entry.set_placeholder_text(placeholder)
        entry.set_hexpand(True)
        entry.connect("activate", lambda _e: self._on_apply_clicked(None))
        input_row.append(entry)

        pick_btn = Gtk.MenuButton()
        pick_btn.add_css_class("flat")
        icon_utils.set_button_icon(pick_btn, "pan-down-symbolic")
        pick_btn.set_tooltip_text(_("Choose from SSH config hosts"))
        pick_popover = Gtk.Popover()
        pick_popover.set_has_arrow(True)
        pick_popover.connect("show", lambda p, e=entry: self._populate_host_picker(p, e))
        pick_btn.set_popover(pick_popover)
        input_row.append(pick_btn)

        outer.append(input_row)
        entry._row_box = outer  # type: ignore[attr-defined]
        return entry, dot, status_lbl

    def _collect_ssh_host_aliases(self) -> List[str]:
        aliases: List[str] = []
        seen: set[str] = set()
        try:
            conns = list(self._connections_provider() or ())
        except Exception:
            conns = []
        # Prioritize hosts that are referenced as ProxyJump targets first.
        jump_targets: List[str] = []
        others: List[str] = []
        jump_set: set[str] = set()
        for c in conns:
            jt = _extract_first_jump_token(c)
            if jt:
                jump_set.add(jt.lower())
        for c in conns:
            proto = str(getattr(c, "protocol", "ssh") or "ssh").lower()
            if proto != "ssh":
                continue
            alias = str(
                getattr(c, "nickname", "")
                or getattr(c, "host", "")
                or getattr(c, "id", "")
            ).strip()
            if not alias or alias.lower() in seen:
                continue
            seen.add(alias.lower())
            if alias.lower() in jump_set:
                jump_targets.append(alias)
            else:
                others.append(alias)
        aliases.extend(sorted(jump_targets, key=str.lower))
        aliases.extend(sorted(others, key=str.lower))
        return aliases

    def _populate_host_picker(self, popover: Gtk.Popover, target_entry: Gtk.Entry) -> None:
        aliases = self._collect_ssh_host_aliases()
        scroller = Gtk.ScrolledWindow()
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroller.set_max_content_height(240)
        scroller.set_propagate_natural_height(True)
        scroller.set_min_content_width(210)

        listbox = Gtk.ListBox()
        listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        listbox.add_css_class("boxed-list")

        if not aliases:
            empty = Gtk.Label(label=_("No SSH hosts found"))
            empty.add_css_class("dim-label")
            empty.set_margin_top(8)
            empty.set_margin_bottom(8)
            listbox.append(empty)
        else:
            for alias in aliases:
                btn = Gtk.Button(label=alias)
                btn.add_css_class("flat")
                child = btn.get_child()
                if isinstance(child, Gtk.Label):
                    child.set_xalign(0.0)

                def _choose(_b, chosen=alias) -> None:
                    target_entry.set_text(chosen)
                    popover.popdown()

                btn.connect("clicked", _choose)
                listbox.append(btn)

        scroller.set_child(listbox)
        popover.set_child(scroller)

    # -- Sync & Actions ------------------------------------------------------

    def _on_popover_shown(self, _popover) -> None:
        self._route_config = self._load_config()
        self._sync_popover_from_config()
        # On a fresh install where no route has been saved yet, pre-fill
        # known gateway pairs if both exist in ~/.ssh/config so the user can
        # toggle immediately without typing.
        if not self._route_config.primary and not self._route_config.backup:
            aliases_by_lower = {a.lower(): a for a in self._collect_ssh_host_aliases()}
            if "vq-50" in aliases_by_lower and "qcvq1m" in aliases_by_lower:
                self._syncing = True
                try:
                    self._primary_entry.set_text(aliases_by_lower["vq-50"])
                    self._backup_entry.set_text(aliases_by_lower["qcvq1m"])
                finally:
                    self._syncing = False
                self._update_entry_dependent_ui()

    def _on_entries_changed(self, _entry) -> None:
        if self._syncing:
            return
        self._error_label.set_visible(False)
        self._update_entry_dependent_ui()

    def _update_entry_dependent_ui(self) -> None:
        p_raw = self._primary_entry.get_text().strip()
        b_raw = self._backup_entry.get_text().strip()
        p_label = p_raw or _("Primary")
        b_label = b_raw or _("Backup")
        self._mode_buttons[JumpRouteMode.AUTO].set_label(
            _("Auto Failover ({primary} → {backup})").format(
                primary=p_label, backup=b_label
            )
        )
        self._mode_buttons[JumpRouteMode.PRIMARY].set_label(
            _("Force Primary ({primary})").format(primary=p_label)
        )
        self._mode_buttons[JumpRouteMode.BACKUP].set_label(
            _("Force Backup ({backup})").format(backup=b_label)
        )
        can_swap = bool(p_raw and b_raw and p_raw.lower() != b_raw.lower())
        self._swap_btn.set_sensitive(can_swap)

    def _sync_popover_from_config(self, *, preserve_error: bool = False) -> None:
        self._syncing = True
        try:
            cfg = self._route_config
            if not preserve_error:
                if self._primary_entry.get_text().strip() != cfg.primary:
                    self._primary_entry.set_text(cfg.primary)
                if self._backup_entry.get_text().strip() != cfg.backup:
                    self._backup_entry.set_text(cfg.backup)
            self._update_entry_dependent_ui()
            btn = self._mode_buttons.get(cfg.mode)
            if btn is not None:
                btn.set_active(True)
            if not preserve_error:
                self._error_label.set_visible(False)
        finally:
            self._syncing = False

    def _refresh_button_appearance(self) -> None:
        cfg = self._route_config
        self._button_label.set_text(
            format_jump_route_badge(cfg, resolved_active=self._last_probe_active)
        )
        self.remove_css_class("jump-route-active")
        self.remove_css_class("jump-route-backup")
        if cfg.is_active:
            if cfg.mode is JumpRouteMode.BACKUP or (
                cfg.mode is JumpRouteMode.AUTO
                and self._last_probe_active
                and self._last_probe_active.lower() == cfg.backup.lower()
            ):
                self.add_css_class("jump-route-backup")
            else:
                self.add_css_class("jump-route-active")

    def _read_entries(self) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        try:
            primary = validate_jump_alias(self._primary_entry.get_text())
        except ValueError as exc:
            return None, None, str(exc)
        try:
            backup = validate_jump_alias(self._backup_entry.get_text())
        except ValueError as exc:
            return None, None, str(exc)
        return primary, backup, None

    def _selected_mode(self) -> JumpRouteMode:
        for mode, btn in self._mode_buttons.items():
            if btn.get_active():
                return mode
        return JumpRouteMode.OFF

    def _apply_from_ui(self, mode: JumpRouteMode, *, close_popover: bool = False) -> bool:
        primary, backup, err = self._read_entries()
        if err:
            self._error_label.set_text(err)
            self._error_label.set_visible(True)
            return False
        if mode is not JumpRouteMode.OFF:
            if not primary or not backup:
                self._error_label.set_text(
                    _("Enter both Primary and Backup jump host aliases first.")
                )
                self._error_label.set_visible(True)
                return False
            if primary.lower() == backup.lower():
                self._error_label.set_text(
                    _("Primary and Backup jump hosts must be different.")
                )
                self._error_label.set_visible(True)
                return False
            known = {a.lower() for a in self._collect_ssh_host_aliases()}
            if known:
                missing = [h for h in (primary, backup) if h.lower() not in known]
                if missing:
                    self._error_label.set_text(
                        _("Host not found in SSH config: {hosts}").format(
                            hosts=", ".join(missing)
                        )
                    )
                    self._error_label.set_visible(True)
                    return False

        self._error_label.set_visible(False)
        new_cfg = JumpRouteConfig(
            mode=mode,
            primary=primary or "",
            backup=backup or "",
            probe_timeout=self._route_config.probe_timeout,
        )
        self._last_probe_active = None
        if mode is JumpRouteMode.OFF:
            msg = _("Jump Route override disabled (using ~/.ssh/config default)")
        elif mode is JumpRouteMode.AUTO:
            msg = _("Auto Failover enabled: {primary} → {backup}").format(
                primary=primary, backup=backup
            )
        elif mode is JumpRouteMode.PRIMARY:
            msg = _("Jump Route switched to Primary: {primary}").format(primary=primary)
        else:
            msg = _("Jump Route switched to Backup: {backup}").format(backup=backup)

        self._save_config(new_cfg, toast=msg)
        if close_popover:
            self._popover.popdown()
        return True

    def _on_mode_toggled(self, button: Gtk.CheckButton, mode: JumpRouteMode) -> None:
        if self._syncing or not button.get_active():
            return
        if not self._apply_from_ui(mode, close_popover=False):
            # Revert radio selection while keeping the validation error visible.
            self._sync_popover_from_config(preserve_error=True)

    def _on_apply_clicked(self, _btn) -> None:
        mode = self._selected_mode()
        primary, backup, _err = self._read_entries()
        # If the user typed both gateways and clicked Apply while Off was still
        # selected, activate Auto Failover so Apply does what they expect.
        if mode is JumpRouteMode.OFF and primary and backup and self._route_config.mode is JumpRouteMode.OFF:
            mode = JumpRouteMode.AUTO
        self._apply_from_ui(mode, close_popover=True)

    def _on_quick_swap_clicked(self, _btn) -> None:
        primary, backup, err = self._read_entries()
        if err or not primary or not backup or primary.lower() == backup.lower():
            return
        cur = self._route_config.mode
        next_mode = (
            JumpRouteMode.PRIMARY
            if cur is JumpRouteMode.BACKUP
            else JumpRouteMode.BACKUP
        )
        self._apply_from_ui(next_mode, close_popover=False)

    # -- Non-blocking Route Health Test (pure TCP entry-hop check) -----------

    def _set_dot_state(
        self,
        dot: Gtk.Box,
        label: Gtk.Label,
        state: Optional[bool],
        text: str,
    ) -> None:
        dot.remove_css_class("ok")
        dot.remove_css_class("fail")
        if state is True:
            dot.add_css_class("ok")
        elif state is False:
            dot.add_css_class("fail")
        label.set_text(text)

    def _on_test_routes_clicked(self, _btn) -> None:
        primary, backup, err = self._read_entries()
        if err:
            self._error_label.set_text(err)
            self._error_label.set_visible(True)
            return
        if not primary and not backup:
            self._error_label.set_text(_("Enter a jump host alias to test."))
            self._error_label.set_visible(True)
            return

        self._error_label.set_visible(False)
        self._test_btn.set_sensitive(False)
        if primary:
            self._set_dot_state(self._primary_dot, self._primary_status, None, _("Testing…"))
        if backup:
            self._set_dot_state(self._backup_dot, self._backup_status, None, _("Testing…"))

        try:
            conns = list(self._connections_provider() or ())
        except Exception:
            conns = []
        timeout = self._route_config.probe_timeout

        def _probe_one(alias: str) -> Tuple[bool, str]:
            host, port, chain = resolve_frontend_entry_endpoint(alias, conns)
            t0 = time.monotonic()
            try:
                with socket.create_connection((host, int(port)), timeout=timeout):
                    ms = int(round((time.monotonic() - t0) * 1000))
                    entry_note = f" via {chain[-1]}" if len(chain) > 1 else ""
                    return True, f"OK ({ms} ms{entry_note})"
            except OSError:
                return False, _("Unreachable ({host}:{port})").format(host=host, port=port)

        def _worker() -> None:
            p_res = _probe_one(primary) if primary else None
            b_res = _probe_one(backup) if backup else None
            GLib.idle_add(self._on_test_routes_done, primary, p_res, backup, b_res)

        threading.Thread(target=_worker, name="sshpilot-jump-probe", daemon=True).start()

    def _on_test_routes_done(
        self,
        primary: str,
        p_res: Optional[Tuple[bool, str]],
        backup: str,
        b_res: Optional[Tuple[bool, str]],
    ) -> bool:
        self._test_btn.set_sensitive(True)
        if p_res is not None:
            self._set_dot_state(self._primary_dot, self._primary_status, p_res[0], p_res[1])
        if b_res is not None:
            self._set_dot_state(self._backup_dot, self._backup_status, b_res[0], b_res[1])
        if self._route_config.mode is JumpRouteMode.AUTO and p_res is not None:
            self._last_probe_active = primary if p_res[0] else (backup or None)
            self._refresh_button_appearance()
        return False
