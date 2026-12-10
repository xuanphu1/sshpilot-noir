"""Per-session temporary port-forwarding orchestration backed by ForwardServiceController.

Each active SSH terminal session owns its own :class:`SessionForwardManager`.
A window-level :class:`SessionForwardRegistry` coordinates cross-session
duplicate/port-conflict detection while strictly isolating ownership so closing
one tab cancels only that tab's temporary forwards without touching other tabs,
persistent SSH config rules, or shared OpenSSH ControlMasters.
"""

from __future__ import annotations

import logging
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from .api.connection_identity import connection_id_for
from .api.models.common import ConnectionId, ForwardId
from .api.models.operations import (
    ForwardState,
    ForwardSummary,
    ForwardType,
    OpenForwardRequest,
)
from .core.forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    RuntimeForwardRule,
    RuntimeForwardStatus,
    RuntimeForwardType,
    find_duplicate_or_conflict,
    new_runtime_rule_id,
    probe_local_port_available,
    validate_runtime_forward_input,
)

logger = logging.getLogger(__name__)


class SessionForwardRegistry:
    """Window-wide registry of all session-owned temporary forwarding rules.

    Used purely for cross-session conflict detection and full shutdown cleanup;
    each session still owns and mutates only its own rules.
    """

    def __init__(self) -> None:
        self._managers: Dict[str, "SessionForwardManager"] = {}

    def register(self, manager: "SessionForwardManager") -> None:
        self._managers[manager.session_id] = manager

    def unregister(self, session_id: str) -> None:
        self._managers.pop(session_id, None)

    def all_rules(self) -> List[RuntimeForwardRule]:
        rules: List[RuntimeForwardRule] = []
        for manager in list(self._managers.values()):
            rules.extend(manager.list_rules())
        return rules

    def cleanup_all(self) -> None:
        for manager in list(self._managers.values()):
            try:
                manager.cleanup_all()
            except Exception:
                logger.debug(
                    "Session forward cleanup failed for session %s",
                    manager.session_id,
                    exc_info=True,
                )
        self._managers.clear()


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


def _to_api_forward_type(ftype: RuntimeForwardType) -> ForwardType:
    if ftype is RuntimeForwardType.LOCAL:
        return ForwardType.LOCAL
    if ftype is RuntimeForwardType.REMOTE:
        return ForwardType.REMOTE
    return ForwardType.DYNAMIC


class SessionForwardManager:
    """Owns temporary runtime port forwarding rules for one SSH session."""

    def __init__(
        self,
        *,
        connection,
        session_id: str,
        session_label: str = "",
        controller=None,
        registry: Optional[SessionForwardRegistry] = None,
        controller_provider: Optional[Callable[[], object]] = None,
        port_probe: Callable[[str, int], Optional[str]] = probe_local_port_available,
    ) -> None:
        self.connection = connection
        self.session_id = str(session_id)
        self.session_label = session_label or getattr(connection, "nickname", "") or ""
        self._controller = controller
        self._controller_provider = controller_provider
        self._registry = registry
        self._port_probe = port_probe

        self._rules: Dict[str, RuntimeForwardRule] = {}
        self._order: List[str] = []
        self._stopping_rules: Set[str] = set()
        self._pending_delete_rules: Set[str] = set()
        self._pending_restart_rules: Set[str] = set()
        self._listeners: List[Callable[[], None]] = []
        self._cleaned_up = False

        if self._registry is not None:
            self._registry.register(self)

    # -- observation ---------------------------------------------------------

    def add_listener(self, callback: Callable[[], None]) -> None:
        if callback not in self._listeners:
            self._listeners.append(callback)

    def remove_listener(self, callback: Callable[[], None]) -> None:
        try:
            self._listeners.remove(callback)
        except ValueError:
            pass

    def _notify(self) -> None:
        for cb in list(self._listeners):
            try:
                cb()
            except Exception:
                logger.debug("Session forward listener failed", exc_info=True)

    def list_rules(self) -> List[RuntimeForwardRule]:
        return [self._rules[rid] for rid in self._order if rid in self._rules]

    def get_rule(self, rule_id: str) -> Optional[RuntimeForwardRule]:
        return self._rules.get(rule_id)

    def active_count(self) -> int:
        return sum(
            1
            for rule in self._rules.values()
            if rule.status is RuntimeForwardStatus.ACTIVE
        )

    def live_count(self) -> int:
        return sum(1 for rule in self._rules.values() if rule.is_live)

    def rebind_controller(self, controller) -> None:
        self._controller = controller

    def _get_controller(self):
        if self._controller is not None:
            return self._controller
        if callable(self._controller_provider):
            try:
                self._controller = self._controller_provider()
            except Exception as exc:
                logger.debug("Could not acquire forward service controller: %s", exc)
                return None
        return self._controller

    def _all_known_rules(self) -> List[RuntimeForwardRule]:
        if self._registry is not None:
            return self._registry.all_rules()
        return self.list_rules()

    # -- validation ----------------------------------------------------------

    def validate_rule_input(
        self,
        *,
        forward_type: RuntimeForwardType | str,
        bind_host: Optional[str],
        bind_port: object,
        destination_host: Optional[str] = None,
        destination_port: object = None,
        description: Optional[str] = None,
        exclude_rule_id: Optional[str] = None,
        check_local_port: bool = True,
    ) -> Tuple[Optional[RuntimeForwardRule], Optional[str]]:
        """Validate form input, check duplicates/conflicts and local port availability."""
        normalized, errors = validate_runtime_forward_input(
            forward_type=forward_type,
            bind_host=bind_host,
            bind_port=bind_port,
            destination_host=destination_host,
            destination_port=destination_port,
            description=description,
        )
        if errors or normalized is None:
            return None, " ".join(errors)

        candidate = RuntimeForwardRule(
            rule_id=exclude_rule_id or new_runtime_rule_id(),
            session_id=self.session_id,
            session_label=self.session_label,
            forward_type=normalized["forward_type"],
            bind_host=normalized["bind_host"],
            bind_port=normalized["bind_port"],
            destination_host=normalized["destination_host"],
            destination_port=normalized["destination_port"],
            description=normalized["description"],
            status=RuntimeForwardStatus.STOPPED,
        )

        conflict = find_duplicate_or_conflict(
            candidate,
            self._all_known_rules(),
            exclude_rule_id=exclude_rule_id,
        )
        if conflict is not None:
            return None, conflict

        if check_local_port and candidate.forward_type in {
            RuntimeForwardType.LOCAL,
            RuntimeForwardType.DYNAMIC,
        }:
            # When editing an already-active rule that keeps the same bind
            # endpoint, skip the socket probe until the old listener is closed.
            same_active_bind = False
            if exclude_rule_id and exclude_rule_id in self._rules:
                prev = self._rules[exclude_rule_id]
                same_active_bind = (
                    prev.is_live
                    and prev.bind_host == candidate.bind_host
                    and prev.bind_port == candidate.bind_port
                )
            if not same_active_bind:
                port_err = self._port_probe(candidate.bind_host, candidate.bind_port)
                if port_err is not None:
                    return None, port_err

        return candidate, None

    # -- CRUD + start/stop ---------------------------------------------------

    def add_rule(
        self,
        *,
        forward_type: RuntimeForwardType | str = RuntimeForwardType.LOCAL,
        bind_host: str = DEFAULT_LOCAL_BIND_HOST,
        bind_port: object = 0,
        destination_host: Optional[str] = None,
        destination_port: object = None,
        description: str = "",
        auto_start: bool = True,
        via_connection_id: Optional[str] = None,
    ) -> Tuple[Optional[RuntimeForwardRule], Optional[str]]:
        """Validate, register, and optionally start a new temporary tunnel."""
        self._cleaned_up = False
        if self._registry is not None:
            self._registry.register(self)

        rule, error = self.validate_rule_input(
            forward_type=forward_type,
            bind_host=bind_host,
            bind_port=bind_port,
            destination_host=destination_host,
            destination_port=destination_port,
            description=description,
            check_local_port=auto_start,
        )
        if error is not None or rule is None:
            return None, error

        if via_connection_id:
            rule = rule.with_updates(via_connection_id=str(via_connection_id).strip())

        self._rules[rule.rule_id] = rule
        self._order.append(rule.rule_id)
        self._notify()

        if auto_start:
            self.start_rule(rule.rule_id)

        return self._rules.get(rule.rule_id), None

    def start_rule(self, rule_id: str) -> Optional[str]:
        """Activate a stopped or failed temporary rule without reconnecting SSH."""
        rule = self._rules.get(rule_id)
        if rule is None:
            return "Forwarding rule not found."
        if rule.is_live:
            return None

        # Re-check conflicts & local port right before activation.
        conflict = find_duplicate_or_conflict(
            rule,
            self._all_known_rules(),
            exclude_rule_id=rule_id,
        )
        if conflict is not None:
            self._set_rule(
                rule.with_updates(
                    status=RuntimeForwardStatus.FAILED,
                    forward_id=None,
                    error_message=conflict,
                )
            )
            return conflict

        if rule.forward_type in {RuntimeForwardType.LOCAL, RuntimeForwardType.DYNAMIC}:
            port_err = self._port_probe(rule.bind_host, rule.bind_port)
            if port_err is not None:
                self._set_rule(
                    rule.with_updates(
                        status=RuntimeForwardStatus.FAILED,
                        forward_id=None,
                        error_message=port_err,
                    )
                )
                return port_err

        controller = self._get_controller()
        if controller is None:
            msg = "Port forwarding service is unavailable (background daemon not ready)."
            self._set_rule(
                rule.with_updates(
                    status=RuntimeForwardStatus.FAILED,
                    forward_id=None,
                    error_message=msg,
                )
            )
            return msg

        conn_id = (
            ConnectionId(str(rule.via_connection_id))
            if getattr(rule, "via_connection_id", None)
            else _resolve_connection_id(self.connection)
        )
        if conn_id is None:
            msg = "Cannot start forwarding: no SSH connection identity available."
            self._set_rule(
                rule.with_updates(
                    status=RuntimeForwardStatus.FAILED,
                    forward_id=None,
                    error_message=msg,
                )
            )
            return msg

        try:
            request = OpenForwardRequest(
                connection_id=conn_id,
                type=_to_api_forward_type(rule.forward_type),
                bind_host=rule.bind_host,
                bind_port=int(rule.bind_port),
                destination_host=rule.destination_host,
                destination_port=(
                    int(rule.destination_port)
                    if rule.destination_port is not None
                    else None
                ),
            )
        except Exception as exc:
            msg = str(exc) or "Invalid port forwarding request."
            self._set_rule(
                rule.with_updates(
                    status=RuntimeForwardStatus.FAILED,
                    forward_id=None,
                    error_message=msg,
                )
            )
            return msg

        self._stopping_rules.discard(rule_id)
        # Never mark ACTIVE until confirmed by ForwardState.ACTIVE.
        self._set_rule(
            rule.with_updates(
                status=RuntimeForwardStatus.STARTING,
                forward_id=None,
                error_message="",
            )
        )

        def _on_state_changed(summary: ForwardSummary) -> None:
            current = self._rules.get(rule_id)
            if current is None:
                # Rule deleted while opening — make sure we close the daemon forward.
                self._close_daemon_forward(summary.id)
                return
            if self._cleaned_up or rule_id in self._stopping_rules:
                self._set_rule(current.with_updates(forward_id=str(summary.id)))
                self._close_daemon_forward(summary.id)
                return
            if summary.state is ForwardState.ACTIVE:
                self._set_rule(
                    current.with_updates(
                        status=RuntimeForwardStatus.ACTIVE,
                        forward_id=str(summary.id),
                        error_message="",
                    )
                )
            else:
                self._set_rule(
                    current.with_updates(
                        status=RuntimeForwardStatus.STARTING,
                        forward_id=str(summary.id),
                    )
                )

        def _on_closed(summary: ForwardSummary) -> None:
            was_stopping = rule_id in self._stopping_rules
            self._stopping_rules.discard(rule_id)
            should_delete = rule_id in self._pending_delete_rules
            self._pending_delete_rules.discard(rule_id)
            should_restart = rule_id in self._pending_restart_rules
            self._pending_restart_rules.discard(rule_id)

            if should_delete:
                self._remove_rule_record(rule_id)
                return

            current = self._rules.get(rule_id)
            if current is None:
                return

            if summary.state is ForwardState.FAILED and not was_stopping:
                err_msg = (
                    summary.failure.message
                    if summary.failure is not None and summary.failure.message
                    else "Port forwarding failed to start."
                )
                self._set_rule(
                    current.with_updates(
                        status=RuntimeForwardStatus.FAILED,
                        forward_id=None,
                        error_message=err_msg,
                    )
                )
            elif was_stopping or summary.state is ForwardState.CLOSED:
                self._set_rule(
                    current.with_updates(
                        status=RuntimeForwardStatus.STOPPED,
                        forward_id=None,
                        error_message="",
                    )
                )
            else:
                self._set_rule(
                    current.with_updates(
                        status=RuntimeForwardStatus.FAILED,
                        forward_id=None,
                        error_message="Port forwarding stopped unexpectedly.",
                    )
                )

            if should_restart and not self._cleaned_up:
                self.start_rule(rule_id)

        def _on_error(exc: BaseException) -> None:
            self._stopping_rules.discard(rule_id)
            self._pending_restart_rules.discard(rule_id)
            if rule_id in self._pending_delete_rules:
                self._pending_delete_rules.discard(rule_id)
                self._remove_rule_record(rule_id)
                return
            current = self._rules.get(rule_id)
            if current is None:
                return
            self._set_rule(
                current.with_updates(
                    status=RuntimeForwardStatus.FAILED,
                    forward_id=None,
                    error_message=str(exc) or "Failed to start port forwarding.",
                )
            )

        controller.open_forward(
            request,
            on_state_changed=_on_state_changed,
            on_closed=_on_closed,
            on_error=_on_error,
        )
        return None

    def stop_rule(self, rule_id: str) -> None:
        """Stop an active/starting tunnel without disconnecting the SSH session."""
        rule = self._rules.get(rule_id)
        if rule is None:
            return
        self._pending_restart_rules.discard(rule_id)
        if not rule.is_live and not rule.forward_id:
            if rule.status is not RuntimeForwardStatus.STOPPED:
                self._set_rule(
                    rule.with_updates(
                        status=RuntimeForwardStatus.STOPPED,
                        forward_id=None,
                        error_message="",
                    )
                )
            return

        self._stopping_rules.add(rule_id)
        fid = rule.forward_id
        if fid:
            self._close_daemon_forward(
                ForwardId(fid),
                on_done=lambda: self._finalize_stopped_if_still_stopping(rule_id),
            )
        else:
            # Waiting for open_forward reply; _on_state_changed will close immediately.
            self._set_rule(
                rule.with_updates(
                    status=RuntimeForwardStatus.STOPPED,
                    forward_id=None,
                    error_message="",
                )
            )

    def _finalize_stopped_if_still_stopping(self, rule_id: str) -> None:
        current = self._rules.get(rule_id)
        if current is None:
            return
        if rule_id in self._pending_delete_rules:
            self._pending_delete_rules.discard(rule_id)
            self._stopping_rules.discard(rule_id)
            self._remove_rule_record(rule_id)
            return
        if rule_id in self._stopping_rules and current.status is not RuntimeForwardStatus.STOPPED:
            self._stopping_rules.discard(rule_id)
            should_restart = rule_id in self._pending_restart_rules
            self._pending_restart_rules.discard(rule_id)
            self._set_rule(
                current.with_updates(
                    status=RuntimeForwardStatus.STOPPED,
                    forward_id=None,
                    error_message="",
                )
            )
            if should_restart and not self._cleaned_up:
                self.start_rule(rule_id)

    def edit_rule(
        self,
        rule_id: str,
        *,
        forward_type: RuntimeForwardType | str,
        bind_host: str,
        bind_port: object,
        destination_host: Optional[str] = None,
        destination_port: object = None,
        description: str = "",
        restart_if_active: bool = True,
    ) -> Tuple[Optional[RuntimeForwardRule], Optional[str]]:
        """Edit an existing temporary rule. Restarts it cleanly if it was live."""
        existing = self._rules.get(rule_id)
        if existing is None:
            return None, "Forwarding rule not found."

        validated, error = self.validate_rule_input(
            forward_type=forward_type,
            bind_host=bind_host,
            bind_port=bind_port,
            destination_host=destination_host,
            destination_port=destination_port,
            description=description,
            exclude_rule_id=rule_id,
            check_local_port=existing.is_live and restart_if_active,
        )
        if error is not None or validated is None:
            return None, error

        was_live = existing.is_live
        old_fid = existing.forward_id

        updated = validated.with_updates(
            rule_id=rule_id,
            status=existing.status,
            forward_id=old_fid,
            error_message="",
        )
        self._set_rule(updated)

        if was_live:
            if restart_if_active:
                self._pending_restart_rules.add(rule_id)
            self._stopping_rules.add(rule_id)
            if old_fid:
                self._close_daemon_forward(
                    ForwardId(old_fid),
                    on_done=lambda: self._finalize_stopped_if_still_stopping(rule_id),
                )
            else:
                self._set_rule(
                    updated.with_updates(
                        status=RuntimeForwardStatus.STOPPED,
                        forward_id=None,
                    )
                )
                if restart_if_active:
                    self._pending_restart_rules.discard(rule_id)
                    self.start_rule(rule_id)

        return self._rules.get(rule_id), None

    def delete_rule(self, rule_id: str) -> None:
        """Stop (if running) and remove a temporary forwarding rule."""
        rule = self._rules.get(rule_id)
        if rule is None:
            return
        self._pending_restart_rules.discard(rule_id)
        fid = rule.forward_id
        if fid:
            self._stopping_rules.add(rule_id)
            self._pending_delete_rules.add(rule_id)
            self._close_daemon_forward(
                ForwardId(fid),
                on_done=lambda: self._finalize_stopped_if_still_stopping(rule_id),
            )
            # Remove immediately from visible list so UI responds instantaneously.
            self._remove_rule_record(rule_id)
        else:
            self._remove_rule_record(rule_id)

    def cleanup_all(self) -> None:
        """Close every live temporary tunnel owned by this session.

        Called when the owning SSH session closes or disconnects. Never touches
        shared ControlMasters or forwards owned by other sessions.
        """
        if self._cleaned_up:
            return
        self._cleaned_up = True
        self._pending_restart_rules.clear()
        self._pending_delete_rules.clear()

        for rule_id, rule in list(self._rules.items()):
            fid = rule.forward_id
            if fid or rule.is_live:
                self._stopping_rules.add(rule_id)
                if fid:
                    self._close_daemon_forward(ForwardId(fid))
                self._rules[rule_id] = rule.with_updates(
                    status=RuntimeForwardStatus.STOPPED,
                    forward_id=None,
                )

        if self._registry is not None:
            self._registry.unregister(self.session_id)
        self._notify()

    # -- internal helpers ----------------------------------------------------

    def _close_daemon_forward(
        self,
        forward_id: ForwardId,
        *,
        on_done: Optional[Callable[[], None]] = None,
    ) -> None:
        controller = self._get_controller()
        if controller is None:
            if on_done is not None:
                on_done()
            return
        try:
            controller.close_forward(
                forward_id,
                on_success=(lambda _v: on_done()) if on_done else None,
                on_error=(lambda _e: on_done()) if on_done else None,
            )
        except Exception:
            logger.debug("close_forward failed for %s", forward_id, exc_info=True)
            if on_done is not None:
                on_done()

    def _set_rule(self, rule: RuntimeForwardRule) -> None:
        self._rules[rule.rule_id] = rule
        if rule.rule_id not in self._order:
            self._order.append(rule.rule_id)
        self._notify()

    def _remove_rule_record(self, rule_id: str) -> None:
        removed = self._rules.pop(rule_id, None)
        try:
            self._order.remove(rule_id)
        except ValueError:
            pass
        if removed is not None:
            self._notify()
