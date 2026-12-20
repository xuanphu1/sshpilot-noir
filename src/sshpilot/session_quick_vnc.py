"""Per-session One-Click Quick VNC orchestrator.

Automates the full VNC workflow in a single toolbar click without modifying
``~/.ssh/config`` or interrupting the active SSH terminal:
1. Starts (or reuses) remote ``x11vnc`` (automatically preferring
   ``~/vnc32/x11vnc`` for portable bundles such as vrsVQ1, then ``x11vnc`` in
   ``PATH``).
2. Allocates a free loopback port (5900..5999) and opens a temporary,
   session-owned Local Port Forward via :class:`SessionForwardManager`.
3. Automatically routes the forward through the connection's ``ProxyJump`` hop
   (e.g. ``hl-t43 -> 192.168.100.68:5900``) when the target SSH server disables
   TCP forwarding (``AllowTcpForwarding no`` / ``administratively prohibited``).
4. Launches the local VNC viewer (``vncviewer``, ``xtigervncviewer``,
   ``gvncviewer``, ``remmina``, macOS Screen Sharing, or Windows VNC viewer;
   bridged via ``flatpak-spawn --host`` when running inside Flatpak).
"""

from __future__ import annotations

import inspect
import logging
import os
import shlex
import shutil
import sys
import threading
import time
from gettext import gettext as _
from typing import Callable, Optional, Sequence, Tuple

from .api.connection_identity import connection_id_for
from .api.models.broadcast import (
    BroadcastCommandRequest,
    BroadcastExecutionPolicy,
    HostCommandState,
)
from .api.models.common import ConnectionId, SessionId
from .api.models.interactions import ExecutionInteractionMode
from .core.forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    RuntimeForwardRule,
    RuntimeForwardStatus,
    RuntimeForwardType,
)
from .core.vnc.quick_vnc import (
    DEFAULT_VNC_PORT_END,
    DEFAULT_VNC_PORT_START,
    QuickVncRemoteResult,
    build_x11vnc_launch_command,
    build_x11vnc_script,
    detect_local_vnc_viewer,
    host_which_via_flatpak,
    parse_x11vnc_launch_output,
    pick_available_local_port,
    probe_vnc_rfb_banner,
    resolve_jump_fallback_target,
    spawn_local_vnc_viewer,
)
from .platform.detect import is_flatpak

logger = logging.getLogger(__name__)

_REMOTE_CMD_TIMEOUT_SECONDS = 60.0
_FORWARD_READY_TIMEOUT_SECONDS = 45.0


def _default_main_runner(fn: Callable[[], object]) -> object:
    """Invoke *fn* on the GTK/GLib main loop and return its result."""
    if threading.current_thread() is threading.main_thread():
        return fn()
    from gi.repository import GLib

    done = threading.Event()
    box: dict = {}

    def _trampoline() -> bool:
        try:
            box["value"] = fn()
        except BaseException as exc:  # pragma: no cover - propagated to caller
            box["error"] = exc
        finally:
            done.set()
        return False

    GLib.idle_add(_trampoline)
    done.wait(timeout=30.0)
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _default_post_main(fn: Callable[[], None]) -> None:
    if threading.current_thread() is threading.main_thread():
        fn()
        return
    try:
        from gi.repository import GLib

        GLib.idle_add(lambda: (fn(), False)[1])
    except Exception:
        fn()


def _resolve_connection_id(connection) -> Optional[ConnectionId]:
    if connection is None:
        return None
    try:
        cid = connection_id_for(connection)
        if cid:
            return ConnectionId(str(cid))
    except Exception:
        pass
    for attr in ("id", "nickname", "host", "hostname"):
        val = getattr(connection, attr, None)
        if val:
            return ConnectionId(str(val))
    return None


class SessionQuickVncController:
    """Coordinates one-click remote x11vnc + tunnel + local VNC viewer for a tab."""

    def __init__(
        self,
        *,
        connection,
        session_label: str,
        client_provider: Callable[[], object],
        forward_manager_provider: Callable[[], object],
        config_provider: Optional[Callable[[], object]] = None,
        window_provider: Optional[Callable[[], object]] = None,
        on_toast: Optional[Callable[[str], None]] = None,
        on_state_changed: Optional[Callable[[bool, bool], None]] = None,
        on_open_forward_panel: Optional[Callable[[], None]] = None,
        main_runner: Callable[[Callable[[], object]], object] = _default_main_runner,
        post_main: Callable[[Callable[[], None]], None] = _default_post_main,
        viewer_launcher: Callable[[Sequence[str]], None] = spawn_local_vnc_viewer,
        rfb_prober: Callable[..., Tuple[bool, str]] = probe_vnc_rfb_banner,
        flatpak_detector: Callable[[], bool] = is_flatpak,
        host_which_fn: Callable[[str], Optional[str]] = host_which_via_flatpak,
    ) -> None:
        self.connection = connection
        self.session_label = session_label or getattr(connection, "nickname", "") or ""
        self._client_provider = client_provider
        self._forward_manager_provider = forward_manager_provider
        self._config_provider = config_provider
        self._window_provider = window_provider
        self._on_toast = on_toast
        self._on_state_changed = on_state_changed
        self._on_open_forward_panel = on_open_forward_panel
        self._main_runner = main_runner
        self._post_main = post_main
        self._viewer_launcher = viewer_launcher
        self._rfb_prober = rfb_prober
        self._flatpak_detector = flatpak_detector
        self._host_which_fn = host_which_fn

        self._lock = threading.Lock()
        self._busy = False
        self._disposed = False
        self._active_rule_id: Optional[str] = None
        self._managed_forever = False
        self._attached_manager = None

    def _notify_state(self, busy: bool, active: bool) -> None:
        cb = self._on_state_changed
        if cb is not None:
            self._post_main(lambda: cb(bool(busy), bool(active)))

    def _toast(self, message: str) -> None:
        cb = self._on_toast
        if cb is not None and message:
            self._post_main(lambda: cb(message))

    def _attach_manager_listener(self, manager) -> None:
        if manager is None or manager is self._attached_manager:
            return
        self._attached_manager = manager
        try:
            manager.add_listener(self._on_forward_rules_changed)
        except Exception:
            logger.debug("Could not attach Quick VNC forward listener", exc_info=True)

    def _on_forward_rules_changed(self) -> None:
        with self._lock:
            rule_id = self._active_rule_id
            busy = self._busy
        if not rule_id or self._attached_manager is None:
            return
        rule = self._attached_manager.get_rule(rule_id)
        if rule is None or rule.status in {
            RuntimeForwardStatus.STOPPED,
            RuntimeForwardStatus.FAILED,
        }:
            with self._lock:
                self._active_rule_id = None
            if not busy:
                self._notify_state(False, False)
        elif rule.status is RuntimeForwardStatus.ACTIVE and not busy:
            self._notify_state(False, True)

    def cleanup(self) -> None:
        with self._lock:
            self._disposed = True
            self._busy = False
            self._active_rule_id = None
        if self._attached_manager is not None:
            try:
                self._attached_manager.remove_listener(self._on_forward_rules_changed)
            except Exception:
                pass
            self._attached_manager = None

    def _get_setting(self, key: str, default: str = "") -> str:
        if not callable(self._config_provider):
            return default
        try:
            cfg = self._config_provider()
            if cfg is not None and hasattr(cfg, "get_setting"):
                val = cfg.get_setting(key, default)
                return str(val or default).strip()
        except Exception:
            pass
        return default

    def launch(self) -> None:
        """Start Quick VNC asynchronously (or reopen viewer if already active)."""
        with self._lock:
            if self._disposed:
                return
            if self._busy:
                self._toast(_("Quick VNC is already starting…"))
                return
            self._busy = True

        self._notify_state(True, bool(self._active_rule_id))
        worker = threading.Thread(
            target=self._run_workflow,
            name="sshpilot-quick-vnc",
            daemon=True,
        )
        worker.start()

    # -- worker implementation -----------------------------------------------

    def _run_workflow(self) -> None:
        active_now = False
        try:
            manager = self._main_runner(self._forward_manager_provider)
            if manager is None:
                self._toast(_("Port forwarding service is not ready yet."))
                return
            self._main_runner(lambda: self._attach_manager_listener(manager))

            # Fast path: reuse our active Quick VNC tunnel if it is still healthy.
            existing_rule = self._get_active_tracked_rule(manager)
            if existing_rule is not None:
                local_port = int(existing_rule.bind_port)
                if not self._managed_forever:
                    active_now = True
                    self._launch_local_viewer(
                        DEFAULT_LOCAL_BIND_HOST,
                        local_port,
                        via_host=existing_rule.via_connection_id,
                    )
                    return
                ok_rfb, _banner = self._rfb_prober(
                    DEFAULT_LOCAL_BIND_HOST, local_port, timeout=1.5
                )
                if ok_rfb:
                    active_now = True
                    self._launch_local_viewer(
                        DEFAULT_LOCAL_BIND_HOST,
                        local_port,
                        via_host=existing_rule.via_connection_id,
                    )
                    return
                # Tunnel stale; tear it down and restart cleanly.
                self._main_runner(lambda: manager.delete_rule(existing_rule.rule_id))
                with self._lock:
                    self._active_rule_id = None

            client = self._main_runner(self._client_provider)
            if client is None:
                self._toast(_("Background SSH daemon is not connected."))
                return

            conn_id = _resolve_connection_id(self.connection)
            if conn_id is None:
                self._toast(_("Cannot launch Quick VNC: missing connection identity."))
                return

            # 1. Start or reuse remote x11vnc
            host_label = self.session_label or str(conn_id)
            self._toast(_("Starting x11vnc on {host}…").format(host=host_label))
            remote_res = self._start_remote_x11vnc(client, conn_id)
            if not remote_res.ok or remote_res.remote_port is None:
                self._toast(
                    _("Quick VNC failed on {host}: {error}").format(
                        host=host_label,
                        error=remote_res.error or _("Unable to start x11vnc"),
                    )
                )
                return

            remote_port = int(remote_res.remote_port)
            self._managed_forever = remote_res.is_managed_forever

            # 2. Resolve optional ProxyJump fallback target (e.g. hl-t43 -> 192.168.100.68)
            jump_fallback = self._resolve_jump_fallback(client, conn_id)

            # 3. Pick a free local loopback port (5900..5999)
            local_port = self._pick_free_local_port(manager)
            if local_port is None:
                self._toast(_("No free local TCP port available in 5900-5999 for VNC."))
                return

            # 4. Open Local Forward (prefer jump host directly if sshd_config already shows AllowTcpForwarding no)
            rule: Optional[RuntimeForwardRule] = None
            via_host: Optional[str] = None

            if remote_res.tcp_forwarding_disabled and jump_fallback is not None:
                jump_alias, target_host = jump_fallback
                self._toast(
                    _("Forwarding VNC via jump host {jump} ({target}:{port})…").format(
                        jump=jump_alias, target=target_host, port=remote_port
                    )
                )
                rule, fwd_err = self._open_and_wait_forward(
                    manager,
                    local_port=local_port,
                    dest_host=target_host,
                    dest_port=remote_port,
                    description=f"Quick VNC (via {jump_alias})",
                    via_connection_id=jump_alias,
                )
                if rule is None:
                    self._toast(
                        _("Quick VNC tunnel via {jump} failed: {error}").format(
                            jump=jump_alias, error=fwd_err
                        )
                    )
                    return
                via_host = jump_alias
            else:
                rule, fwd_err = self._open_and_wait_forward(
                    manager,
                    local_port=local_port,
                    dest_host="127.0.0.1",
                    dest_port=remote_port,
                    description="Quick VNC",
                    via_connection_id=None,
                )
                if rule is None:
                    self._toast(
                        _("Quick VNC port forward failed: {error}").format(error=fwd_err)
                    )
                    return

                # Verify VNC RFB banner on managed (-forever) instances; auto-fallback to jump host if blocked
                if remote_res.is_managed_forever:
                    ok_rfb, reason = self._rfb_prober(
                        DEFAULT_LOCAL_BIND_HOST, local_port, timeout=2.5
                    )
                    if not ok_rfb and reason == "closed_by_remote" and jump_fallback is not None:
                        jump_alias, target_host = jump_fallback
                        logger.info(
                            "Quick VNC direct forward rejected on %s; switching to jump host %s -> %s:%s",
                            conn_id,
                            jump_alias,
                            target_host,
                            remote_port,
                        )
                        old_id = rule.rule_id
                        self._main_runner(lambda: manager.delete_rule(old_id))
                        # Re-pick a free port in case the old socket is still draining.
                        fallback_port = self._pick_free_local_port(manager) or local_port
                        self._toast(
                            _(
                                "Direct forwarding blocked on {host}; routing VNC via {jump}…"
                            ).format(host=host_label, jump=jump_alias)
                        )
                        rule, fwd_err = self._open_and_wait_forward(
                            manager,
                            local_port=fallback_port,
                            dest_host=target_host,
                            dest_port=remote_port,
                            description=f"Quick VNC (via {jump_alias})",
                            via_connection_id=jump_alias,
                        )
                        if rule is None:
                            self._toast(
                                _("Quick VNC fallback via {jump} failed: {error}").format(
                                    jump=jump_alias, error=fwd_err
                                )
                            )
                            return
                        local_port = int(rule.bind_port)
                        via_host = jump_alias
                    elif not ok_rfb and reason == "closed_by_remote":
                        self._toast(
                            _(
                                "Remote SSH server ({host}) rejected port forwarding "
                                "(AllowTcpForwarding may be disabled)."
                            ).format(host=host_label)
                        )
                        return

            with self._lock:
                self._active_rule_id = rule.rule_id
            active_now = True

            # 5. Launch local VNC viewer
            self._launch_local_viewer(
                DEFAULT_LOCAL_BIND_HOST,
                local_port,
                via_host=via_host,
            )
        except Exception as exc:
            logger.error("Quick VNC workflow failed", exc_info=True)
            self._toast(_("Quick VNC failed: {error}").format(error=str(exc)))
        finally:
            with self._lock:
                self._busy = False
                still_active = bool(self._active_rule_id) or active_now
            self._notify_state(False, still_active)

    def _get_active_tracked_rule(self, manager) -> Optional[RuntimeForwardRule]:
        with self._lock:
            rule_id = self._active_rule_id
        if not rule_id:
            return None
        rule = self._main_runner(lambda: manager.get_rule(rule_id))
        if rule is not None and rule.status is RuntimeForwardStatus.ACTIVE:
            return rule
        return None

    def _bind_operation_interactions(self, client, op_id) -> Optional[object]:
        """Attach DaemonInteractionDialogs so Windows/no-ControlMaster auth prompts show."""
        if not callable(self._window_provider):
            return None

        def _attach():
            try:
                win = self._window_provider()
                bridge = getattr(win, "client_bridge", None) if win is not None else None
                if win is None or bridge is None:
                    return None
                from .daemon_interaction_dialogs import DaemonInteractionDialogs

                dialogs = DaemonInteractionDialogs(client, bridge, win)
                dialogs.set_session(SessionId(str(op_id)))
                return dialogs
            except Exception:
                logger.debug("Quick VNC interaction presenter unavailable", exc_info=True)
                return None

        return self._main_runner(_attach)

    def _close_operation_interactions(self, dialogs: Optional[object]) -> None:
        if dialogs is None:
            return
        self._post_main(lambda: getattr(dialogs, "close", lambda: None)())

    @staticmethod
    def _client_supports_broadcast_input(client) -> bool:
        fn = getattr(client, "start_broadcast_command", None)
        if not callable(fn):
            return False
        try:
            sig = inspect.signature(fn)
            return "input" in sig.parameters or any(
                p.kind is inspect.Parameter.VAR_KEYWORD
                for p in sig.parameters.values()
            )
        except Exception:
            return False

    def _build_vnc_desktop_title(self, conn_id: ConnectionId) -> str:
        """Build a descriptive VNC window title identifying the SSH session."""
        label = (self.session_label or str(conn_id) or "").strip()
        user = str(getattr(self.connection, "username", "") or "").strip()
        hostname = str(getattr(self.connection, "hostname", "") or "").strip()
        endpoint = f"{user}@{hostname}" if (user and hostname) else (hostname or user)
        if label and endpoint and endpoint.lower() != label.lower():
            return f"{label} ({endpoint})"
        return label or endpoint

    def _start_remote_x11vnc(
        self, client, conn_id: ConnectionId
    ) -> QuickVncRemoteResult:
        custom_cmd = self._get_setting("vnc.remote_command", "")
        display = self._get_setting("vnc.display", "auto") or "auto"
        desktop_title = self._build_vnc_desktop_title(conn_id)
        policy = BroadcastExecutionPolicy(
            concurrency_limit=1,
            timeout_seconds=_REMOTE_CMD_TIMEOUT_SECONDS,
            interaction_mode=ExecutionInteractionMode.INTERACTIVE,
        )
        # Prefer passing the POSIX script over stdin (`sh -s`) so argv stays 5
        # characters long and avoids Win32 CreateProcessW command-line limits
        # and quoting issues on Windows OpenSSH.
        if self._client_supports_broadcast_input(client):
            script = build_x11vnc_script(
                custom_command=custom_cmd,
                display=display,
                desktop_name=desktop_title,
            )
            request = BroadcastCommandRequest((conn_id,), "sh -s", policy)
            summary = client.start_broadcast_command(request, input=script)
        else:
            remote_cmd = build_x11vnc_launch_command(
                custom_command=custom_cmd,
                display=display,
                desktop_name=desktop_title,
            )
            request = BroadcastCommandRequest((conn_id,), remote_cmd, policy)
            summary = client.start_broadcast_command(request)

        op_id = summary.operation.operation_id
        interaction_dialogs = self._bind_operation_interactions(client, op_id)
        deadline = time.monotonic() + _REMOTE_CMD_TIMEOUT_SECONDS + 5.0
        terminal_states = {"succeeded", "failed", "cancelled"}
        try:
            while summary.operation.state.value not in terminal_states:
                if time.monotonic() >= deadline or self._disposed:
                    try:
                        client.cancel_broadcast_command(op_id)
                    except Exception:
                        pass
                    return QuickVncRemoteResult(
                        ok=False,
                        status="ERROR",
                        error="Timed out waiting for remote x11vnc to start.",
                    )
                time.sleep(0.15)
                summary = client.get_broadcast_command(op_id)
        finally:
            self._close_operation_interactions(interaction_dialogs)

        if not summary.targets:
            return QuickVncRemoteResult(
                ok=False,
                status="ERROR",
                error="No remote command result returned.",
            )
        target = summary.targets[0]
        if target.state is HostCommandState.FAILED and not (target.stdout or "").strip() and not (target.stderr or "").strip():
            logger.warning(
                "Quick VNC remote command failed on %s rc=%s failure=%r",
                conn_id,
                target.exit_code,
                getattr(target.failure, "message", None),
            )
            return QuickVncRemoteResult(
                ok=False,
                status="ERROR",
                error=(
                    target.failure.message
                    if target.failure is not None and target.failure.message
                    else f"Remote x11vnc execution failed (exit code {target.exit_code})."
                ),
            )
        parsed = parse_x11vnc_launch_output(
            target.stdout,
            target.stderr,
            target.exit_code,
        )
        if not parsed.ok:
            logger.warning(
                "Quick VNC remote x11vnc failed on %s rc=%s stdout=%r stderr=%r",
                conn_id,
                target.exit_code,
                (target.stdout or "")[:300],
                (target.stderr or "")[:300],
            )
        return parsed

    def _resolve_jump_fallback(
        self, client, conn_id: ConnectionId
    ) -> Optional[Tuple[str, str]]:
        proxy_jump = None
        hostname = ""
        try:
            details = client.get_connection(conn_id)
            proxy_jump = getattr(details, "proxy_jump", None)
            hostname = str(getattr(details, "hostname", "") or "")
        except Exception:
            logger.debug("Could not query connection details for %s", conn_id, exc_info=True)

        if not proxy_jump and self.connection is not None:
            data = getattr(self.connection, "data", None)
            if isinstance(data, dict):
                proxy_jump = data.get("proxy_jump") or data.get("proxyjump")
        if not hostname and self.connection is not None:
            hostname = str(
                getattr(self.connection, "hostname", "")
                or (
                    self.connection.get_effective_host()
                    if hasattr(self.connection, "get_effective_host")
                    else ""
                )
            )
        return resolve_jump_fallback_target(proxy_jump, hostname)

    def _pick_free_local_port(self, manager) -> Optional[int]:
        def _reserved() -> Tuple[int, ...]:
            all_rules = (
                manager._all_known_rules()
                if hasattr(manager, "_all_known_rules")
                else manager.list_rules()
            )
            return tuple(
                int(r.bind_port)
                for r in all_rules
                if r.is_live
                and r.forward_type
                in {RuntimeForwardType.LOCAL, RuntimeForwardType.DYNAMIC}
            )

        reserved = self._main_runner(_reserved) or ()
        return pick_available_local_port(
            bind_host=DEFAULT_LOCAL_BIND_HOST,
            start_port=DEFAULT_VNC_PORT_START,
            end_port=DEFAULT_VNC_PORT_END,
            reserved_ports=reserved,
        )

    def _open_and_wait_forward(
        self,
        manager,
        *,
        local_port: int,
        dest_host: str,
        dest_port: int,
        description: str,
        via_connection_id: Optional[str],
    ) -> Tuple[Optional[RuntimeForwardRule], str]:
        done = threading.Event()
        result_box: dict = {}

        def _add_and_watch():
            rule, err = manager.add_rule(
                forward_type=RuntimeForwardType.LOCAL,
                bind_host=DEFAULT_LOCAL_BIND_HOST,
                bind_port=local_port,
                destination_host=dest_host,
                destination_port=dest_port,
                description=description,
                auto_start=True,
                via_connection_id=via_connection_id,
            )
            if err is not None or rule is None:
                result_box["error"] = err or "Could not create forwarding rule."
                done.set()
                return None

            rid = rule.rule_id
            result_box["rule_id"] = rid

            def _check():
                cur = manager.get_rule(rid)
                if cur is None:
                    result_box["error"] = "Forwarding rule was removed."
                    done.set()
                    return
                if cur.status is RuntimeForwardStatus.ACTIVE:
                    result_box["rule"] = cur
                    done.set()
                elif cur.status in {
                    RuntimeForwardStatus.FAILED,
                    RuntimeForwardStatus.STOPPED,
                }:
                    result_box["error"] = cur.error_message or "Port forwarding failed."
                    done.set()

            manager.add_listener(_check)
            result_box["listener"] = _check
            _check()
            return rid

        self._main_runner(_add_and_watch)
        done.wait(timeout=_FORWARD_READY_TIMEOUT_SECONDS)

        listener = result_box.get("listener")
        if listener is not None:
            self._main_runner(lambda: manager.remove_listener(listener))

        rule = result_box.get("rule")
        if rule is not None:
            return rule, ""

        rid = result_box.get("rule_id")
        if rid and "error" not in result_box:
            # Timed out while still starting — clean up the stuck rule.
            self._main_runner(lambda: manager.delete_rule(rid))
            return None, "Timed out waiting for port forward to become active."

        return None, str(result_box.get("error") or "Port forwarding failed.")

    def _launch_local_viewer(
        self,
        host: str,
        port: int,
        *,
        via_host: Optional[str] = None,
    ) -> None:
        endpoint = f"{host}:{int(port)}"
        custom_viewer = self._get_setting("vnc.viewer_command", "")
        in_flatpak = bool(self._flatpak_detector())

        viewer_name = ""
        argv: Optional[Tuple[str, ...]] = None

        if custom_viewer:
            tokens = shlex.split(custom_viewer)
            if tokens:
                formatted = [
                    tok.replace("{endpoint}", endpoint)
                    .replace("{host}", host)
                    .replace("{port}", str(port))
                    for tok in tokens
                ]
                if not any(endpoint in tok or str(port) in tok for tok in formatted):
                    formatted.append(endpoint)
                viewer_name = os.path.basename(formatted[0])
                if in_flatpak and sys.platform != "win32":
                    spawn = shutil.which("flatpak-spawn")
                    if spawn:
                        formatted = [spawn, "--host", *formatted]
                argv = tuple(formatted)

        if argv is None:
            detected = detect_local_vnc_viewer(
                host,
                port,
                is_flatpak=in_flatpak,
                host_which_fn=self._host_which_fn if in_flatpak else None,
            )
            if detected is not None:
                viewer_name, argv = detected

        if argv is not None:
            try:
                self._viewer_launcher(argv)
                if via_host:
                    self._toast(
                        _(
                            "VNC ready at {endpoint} (via {jump}) — opened {viewer}"
                        ).format(endpoint=endpoint, jump=via_host, viewer=viewer_name)
                    )
                else:
                    self._toast(
                        _("VNC ready at {endpoint} — opened {viewer}").format(
                            endpoint=endpoint, viewer=viewer_name
                        )
                    )
                return
            except Exception as exc:
                logger.warning("Failed to launch local VNC viewer %s: %s", argv, exc)

        # Windows URI fallback if no viewer binary was found
        if sys.platform == "win32" and hasattr(os, "startfile"):
            try:
                os.startfile(f"vnc://{endpoint}")  # type: ignore[attr-defined]
                self._toast(_("VNC ready at {endpoint}").format(endpoint=endpoint))
                return
            except Exception:
                pass

        # Fallback: copy endpoint and show actionable toast
        self._copy_endpoint_to_clipboard(endpoint)
        self._toast(
            _(
                "VNC tunnel ready at {endpoint} (copied to clipboard; install vncviewer to auto-open)"
            ).format(endpoint=endpoint)
        )

    def _copy_endpoint_to_clipboard(self, endpoint: str) -> None:
        def _copy() -> None:
            try:
                from gi.repository import Gdk

                display = Gdk.Display.get_default()
                if display is not None:
                    display.get_clipboard().set(endpoint)
            except Exception:
                pass

        self._post_main(_copy)
