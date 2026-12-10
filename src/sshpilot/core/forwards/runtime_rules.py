"""Pure GTK-free model, validation, formatting, and conflict detection for
runtime (temporary, session-owned) port forwarding rules.

Temporary rules live only in memory for the lifetime of their owning SSH
terminal session and never modify ``~/.ssh/config`` or included files.
"""

from __future__ import annotations

import errno
import socket
import uuid
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Iterable, List, Optional, Sequence, Tuple

DEFAULT_LOCAL_BIND_HOST = "127.0.0.1"
DEFAULT_REMOTE_DEST_HOST = "localhost"
LIFETIME_SESSION_ONLY = "Current session only"

WILDCARD_BIND_HOSTS = frozenset({"", "*", "0.0.0.0", "::", "[::]"})
LOOPBACK_ALIASES = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})


class RuntimeForwardType(str, Enum):
    LOCAL = "local"
    REMOTE = "remote"
    DYNAMIC = "dynamic"


class RuntimeForwardStatus(str, Enum):
    STOPPED = "stopped"
    STARTING = "starting"
    ACTIVE = "active"
    FAILED = "failed"


@dataclass(frozen=True)
class RuntimeForwardRule:
    """One session-owned temporary port forwarding rule."""

    rule_id: str
    session_id: str
    session_label: str
    forward_type: RuntimeForwardType
    bind_host: str
    bind_port: int
    destination_host: Optional[str] = None
    destination_port: Optional[int] = None
    description: str = ""
    status: RuntimeForwardStatus = RuntimeForwardStatus.STOPPED
    forward_id: Optional[str] = None
    error_message: str = ""
    lifetime: str = LIFETIME_SESSION_ONLY
    via_connection_id: Optional[str] = None

    @property
    def is_live(self) -> bool:
        return self.status in {
            RuntimeForwardStatus.STARTING,
            RuntimeForwardStatus.ACTIVE,
        }

    def with_updates(self, **kwargs: Any) -> "RuntimeForwardRule":
        return replace(self, **kwargs)


def new_runtime_rule_id() -> str:
    return f"rtfwd-{uuid.uuid4().hex[:12]}"


def normalize_host_text(host: Optional[str]) -> str:
    text = (host or "").strip()
    if text.startswith("[") and text.endswith("]") and ":" in text:
        return text[1:-1].strip()
    return text


def format_ssh_host(host: str) -> str:
    """Format *host* for OpenSSH forward specs (brackets bare IPv6 literals)."""
    cleaned = normalize_host_text(host)
    if ":" in cleaned:
        return f"[{cleaned}]"
    return cleaned


def format_endpoint(host: str, port: int) -> str:
    cleaned = normalize_host_text(host)
    if not cleaned:
        return str(port)
    return f"{format_ssh_host(cleaned)}:{port}"


def is_exposed_bind_host(host: Optional[str]) -> bool:
    """True if *host* exposes the listener beyond loopback interfaces."""
    cleaned = normalize_host_text(host).lower()
    return cleaned in {"", "*", "0.0.0.0", "::"}


def format_ssh_forward_spec(
    forward_type: RuntimeForwardType | str,
    bind_host: str,
    bind_port: int,
    destination_host: Optional[str] = None,
    destination_port: Optional[int] = None,
) -> Tuple[str, str]:
    """Return ``(flag, spec)`` suitable for OpenSSH ``-L`` / ``-R`` / ``-D``."""
    ftype = (
        forward_type
        if isinstance(forward_type, RuntimeForwardType)
        else RuntimeForwardType(str(forward_type).strip().lower())
    )
    bind_ep = format_endpoint(bind_host, int(bind_port))
    if ftype is RuntimeForwardType.DYNAMIC:
        return "-D", bind_ep
    dest_ep = format_endpoint(str(destination_host or ""), int(destination_port or 0))
    if ftype is RuntimeForwardType.LOCAL:
        return "-L", f"{bind_ep}:{dest_ep}"
    return "-R", f"{bind_ep}:{dest_ep}"


def format_forward_visualization(rule: RuntimeForwardRule) -> Tuple[str, str, str, str]:
    """Return ``(type_title, flag_badge, endpoint_text, copyable_endpoint)``."""
    local_ep = format_endpoint(rule.bind_host, rule.bind_port)
    if rule.forward_type is RuntimeForwardType.LOCAL:
        remote_ep = format_endpoint(
            rule.destination_host or DEFAULT_REMOTE_DEST_HOST,
            int(rule.destination_port or 0),
        )
        return (
            "Local Forwarding",
            "-L",
            f"{local_ep} \u2192 {remote_ep}",
            local_ep,
        )
    if rule.forward_type is RuntimeForwardType.REMOTE:
        target_ep = format_endpoint(
            rule.destination_host or DEFAULT_REMOTE_DEST_HOST,
            int(rule.destination_port or 0),
        )
        return (
            "Remote Forwarding",
            "-R",
            f"Remote {local_ep} \u2192 Local {target_ep}",
            local_ep,
        )
    return (
        "Dynamic Forwarding (SOCKS5)",
        "-D",
        f"SOCKS5 {local_ep} \u2192 Dynamic",
        local_ep,
    )


def validate_runtime_forward_input(
    *,
    forward_type: Any,
    bind_host: Optional[str],
    bind_port: Any,
    destination_host: Optional[str] = None,
    destination_port: Any = None,
    description: Optional[str] = None,
) -> Tuple[Optional[dict], List[str]]:
    """Validate and normalize runtime port forwarding form input.

    Returns ``(normalized_dict, [])`` on success or ``(None, [error, ...])``.
    """
    errors: List[str] = []

    try:
        ftype = (
            forward_type
            if isinstance(forward_type, RuntimeForwardType)
            else RuntimeForwardType(str(forward_type or "").strip().lower())
        )
    except ValueError:
        return None, [f"Unsupported forwarding type: {forward_type!r}."]

    clean_bind_host = normalize_host_text(bind_host)
    if not clean_bind_host:
        clean_bind_host = DEFAULT_LOCAL_BIND_HOST
    if any(ch.isspace() for ch in clean_bind_host) or "\x00" in clean_bind_host:
        errors.append("Bind address must not contain whitespace.")

    parsed_bind_port: Optional[int] = None
    try:
        port_str = str(bind_port).strip()
        if not port_str:
            raise ValueError("empty")
        parsed_bind_port = int(port_str)
    except (TypeError, ValueError):
        errors.append("Listen port must be a whole number between 1 and 65535.")
    else:
        if not (1 <= parsed_bind_port <= 65535):
            errors.append("Listen port must be between 1 and 65535.")

    clean_dest_host: Optional[str] = None
    parsed_dest_port: Optional[int] = None

    if ftype is not RuntimeForwardType.DYNAMIC:
        clean_dest_host = normalize_host_text(destination_host)
        if not clean_dest_host:
            errors.append("Destination host is required.")
        elif any(ch.isspace() for ch in clean_dest_host) or "\x00" in clean_dest_host:
            errors.append("Destination host must not contain whitespace.")

        try:
            dport_str = str(destination_port).strip()
            if not dport_str:
                raise ValueError("empty")
            parsed_dest_port = int(dport_str)
        except (TypeError, ValueError):
            errors.append("Destination port must be a whole number between 1 and 65535.")
        else:
            if not (1 <= parsed_dest_port <= 65535):
                errors.append("Destination port must be between 1 and 65535.")

    if errors:
        return None, errors

    return (
        {
            "forward_type": ftype,
            "bind_host": clean_bind_host,
            "bind_port": parsed_bind_port,
            "destination_host": clean_dest_host,
            "destination_port": parsed_dest_port,
            "description": (description or "").strip(),
        },
        [],
    )


def _bind_hosts_overlap(host_a: str, host_b: str) -> bool:
    a = normalize_host_text(host_a).lower()
    b = normalize_host_text(host_b).lower()
    if a == b:
        return True
    if a in WILDCARD_BIND_HOSTS or b in WILDCARD_BIND_HOSTS:
        return True
    if a in LOOPBACK_ALIASES and b in LOOPBACK_ALIASES:
        # 127.0.0.1 and localhost overlap on IPv4; localhost and ::1 overlap on IPv6.
        if "localhost" in (a, b):
            return True
    return False


def _canonical_rule_tuple(rule: RuntimeForwardRule) -> Tuple[Any, ...]:
    return (
        rule.forward_type,
        normalize_host_text(rule.bind_host).lower(),
        int(rule.bind_port),
        normalize_host_text(rule.destination_host).lower()
        if rule.destination_host is not None
        else None,
        int(rule.destination_port) if rule.destination_port is not None else None,
    )


def find_duplicate_or_conflict(
    candidate: RuntimeForwardRule,
    existing_rules: Iterable[RuntimeForwardRule],
    *,
    exclude_rule_id: Optional[str] = None,
    check_live_only_for_port_conflict: bool = True,
) -> Optional[str]:
    """Detect duplicate forwarding rules and overlapping local port conflicts.

    - Exact duplicate in the same session is always rejected.
    - For Local (`-L`) and Dynamic (`-D`) forwards, any overlapping live
      (starting/active) bind host + port across ANY session is rejected so two
      tunnels never fight over the same local TCP port.
    - For Remote (`-R`) forwards, overlapping live bind host + port within the
      same session is rejected.
    """
    cand_sig = _canonical_rule_tuple(candidate)
    for other in existing_rules:
        if exclude_rule_id and other.rule_id == exclude_rule_id:
            continue

        # 1. Exact duplicate within the same session (even if stopped)
        if (
            other.session_id == candidate.session_id
            and _canonical_rule_tuple(other) == cand_sig
        ):
            return (
                "An identical forwarding rule already exists in this session "
                f"({format_forward_visualization(other)[2]})."
            )

        if check_live_only_for_port_conflict and not other.is_live:
            continue

        # 2. Local / Dynamic bind port conflict across all sessions
        if (
            candidate.forward_type in {RuntimeForwardType.LOCAL, RuntimeForwardType.DYNAMIC}
            and other.forward_type in {RuntimeForwardType.LOCAL, RuntimeForwardType.DYNAMIC}
            and int(other.bind_port) == int(candidate.bind_port)
            and _bind_hosts_overlap(candidate.bind_host, other.bind_host)
        ):
            owner_note = (
                "this session"
                if other.session_id == candidate.session_id
                else f"session '{other.session_label or other.session_id}'"
            )
            return (
                f"Local port {candidate.bind_port} on {candidate.bind_host} "
                f"conflicts with an active tunnel in {owner_note}."
            )

        # 3. Remote bind port conflict within the same session
        if (
            candidate.forward_type is RuntimeForwardType.REMOTE
            and other.forward_type is RuntimeForwardType.REMOTE
            and other.session_id == candidate.session_id
            and int(other.bind_port) == int(candidate.bind_port)
            and _bind_hosts_overlap(candidate.bind_host, other.bind_host)
        ):
            return (
                f"Remote listen port {candidate.bind_port} on {candidate.bind_host} "
                "is already forwarded by another active rule in this session."
            )

    return None


def probe_local_port_available(bind_host: str, bind_port: int) -> Optional[str]:
    """Non-destructively verify whether ``(bind_host, bind_port)`` can be bound.

    Never terminates any existing process. Returns ``None`` if the port appears
    available, or a clear, actionable error message if occupied or invalid.
    """
    host = normalize_host_text(bind_host) or DEFAULT_LOCAL_BIND_HOST
    port = int(bind_port)
    if not (1 <= port <= 65535):
        return f"Local port {port} is outside the valid range (1-65535)."

    # Build probe targets matching OpenSSH's listener families.
    targets: List[Tuple[int, str]] = []
    lower = host.lower()
    if lower in {"", "*", "0.0.0.0"}:
        targets.append((socket.AF_INET, "0.0.0.0"))
    elif lower == "::":
        targets.append((socket.AF_INET6, "::"))
    elif lower == "localhost":
        targets.append((socket.AF_INET, "127.0.0.1"))
    elif ":" in host:
        targets.append((socket.AF_INET6, host))
    else:
        targets.append((socket.AF_INET, host))

    for family, addr in targets:
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((addr, port))
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                return (
                    f"Local port {port} on {host} is already in use by another "
                    "application. Choose a different local port or stop the "
                    "conflicting service."
                )
            if exc.errno == errno.EACCES:
                return (
                    f"Permission denied binding to local port {port} on {host}. "
                    "Ports below 1024 require elevated privileges; use a port >= 1024."
                )
            if exc.errno in {errno.EADDRNOTAVAIL, errno.EAI_NONAME}:
                return f"Local bind address '{host}' is not available on this machine."
            return f"Cannot bind local endpoint {format_endpoint(host, port)}: {exc.strerror or exc}."
        finally:
            try:
                sock.close()
            except OSError:
                pass

    return None
