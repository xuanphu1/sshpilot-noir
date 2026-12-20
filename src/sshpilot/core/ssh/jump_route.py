"""Pure Jump Route failover & quick-switch model and OpenSSH overlay helpers.

Allows users with redundant ProxyJump gateways (for example ``vq-50`` as primary
and ``qcvq1m`` as backup) to either:

* **Auto-failover** (``mode="auto"``): prefer the primary jump gateway and
  automatically route through the backup gateway when primary is unreachable.
* **Force Primary** (``mode="primary"``) or **Force Backup** (``mode="backup"``):
  1-click manual switching between gateways for all new SSH, SFTP, SCP, and
  Port Forwarding sessions — including nested multi-hop ProxyJump chains.
* **Off** (``mode="off"``): use ``~/.ssh/config`` verbatim with zero overrides.

The user's ``~/.ssh/config`` and ``Include``d files are NEVER modified. Overrides
are applied via a small runtime ``-F`` overlay file placed before
``Match all`` + ``Include "<base_config>"`` so OpenSSH's first-value-wins rule
transparently redirects the jump alias across all nested hops.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Optional, Sequence, Tuple

JUMP_ROUTE_SETTING_KEY = "ssh.jump_route"
DEFAULT_PROBE_TIMEOUT = 3.0
MIN_PROBE_TIMEOUT = 1.0
MAX_PROBE_TIMEOUT = 15.0

_UNSAFE_ALIAS_RE = re.compile(r"[\s\x00-\x1f\x7f\"'`$;|&<>\\*?\[\]{}()]")
_UNSAFE_VALUE_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")

# Stderr markers that prove the SSH target WAS reachable at the network layer
# (it responded to the SSH handshake and only rejected non-interactive auth).
_REACHABLE_AUTH_MARKERS = (
    "permission denied",
    "too many authentication failures",
    "host key verification failed",
    "no more authentication methods",
    "authentication failed",
    "access denied",
)

# Stderr markers that prove the jump path could NOT be reached.
_UNREACHABLE_NET_MARKERS = (
    "connection timed out",
    "operation timed out",
    "timed out",
    "connection refused",
    "no route to host",
    "network is unreachable",
    "could not resolve hostname",
    "name or service not known",
    "temporary failure in name resolution",
    "stdio forwarding failed",
    "kex_exchange_identification",
    "connection closed by remote host",
    "connection reset by peer",
    "broken pipe",
    "banner exchange",
    "closed by remote host",
)


class JumpRouteMode(str, Enum):
    """How SSH Pilot routes connections using a configured Jump Route pair."""

    OFF = "off"
    AUTO = "auto"
    PRIMARY = "primary"
    BACKUP = "backup"

    @classmethod
    def coerce(cls, value: Any) -> "JumpRouteMode":
        text = str(value or "off").strip().lower()
        for member in cls:
            if member.value == text:
                return member
        return cls.OFF


def validate_jump_alias(value: Any) -> str:
    """Validate and normalize an SSH Host alias used in a jump-route rule.

    Returns the trimmed alias or raises ``ValueError`` if it contains
    whitespace, wildcards, control characters, or shell metacharacters.
    """
    alias = str(value or "").strip()
    if not alias:
        return ""
    if len(alias) > 128 or _UNSAFE_ALIAS_RE.search(alias):
        raise ValueError(f"Invalid SSH host alias: {alias!r}")
    return alias


def _clean_directive_value(value: Any) -> str:
    text = str(value or "").strip()
    if not text or _UNSAFE_VALUE_RE.search(text):
        return ""
    return text


def _quote_ssh_path(path: str) -> str:
    normalized = str(path or "").strip()
    if os.name == "nt" or re.match(r"^[A-Za-z]:\\", normalized):
        normalized = normalized.replace("\\", "/")
    if any(ch.isspace() for ch in normalized) and not (
        normalized.startswith('"') and normalized.endswith('"')
    ):
        return f'"{normalized}"'
    return normalized


_SSH_W_PROXY_RE = re.compile(
    r"""^\s*(?:"[^"]*ssh(?:\.exe)?"|\S*ssh(?:\.exe)?)\s+(?:.*?\s)?-W\s+\S+\s+(\S+)\s*$""",
    re.IGNORECASE,
)


def extract_ssh_w_proxy_target(proxy_command: Any) -> str:
    """Extract the jump host alias from ``ProxyCommand ssh(.exe) ... -W %h:%p <alias>``.

    Returns ``""`` when *proxy_command* is not a simple OpenSSH ``-W`` forwarder.
    """
    raw = str(proxy_command or "").strip()
    if not raw or raw.lower() == "none":
        return ""
    match = _SSH_W_PROXY_RE.match(raw)
    if not match:
        return ""
    candidate = match.group(1).strip().strip('"').strip("'")
    try:
        return validate_jump_alias(candidate)
    except ValueError:
        return ""


@dataclass(frozen=True)
class JumpRouteConfig:
    """Persisted configuration for primary/backup ProxyJump routing."""

    mode: JumpRouteMode = JumpRouteMode.OFF
    primary: str = ""
    backup: str = ""
    probe_timeout: float = DEFAULT_PROBE_TIMEOUT

    @property
    def is_configured(self) -> bool:
        return bool(
            self.primary
            and self.backup
            and self.primary.lower() != self.backup.lower()
        )

    @property
    def is_active(self) -> bool:
        return self.mode is not JumpRouteMode.OFF and self.is_configured

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "primary": self.primary,
            "backup": self.backup,
            "probe_timeout": round(float(self.probe_timeout), 2),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "JumpRouteConfig":
        if not isinstance(raw, Mapping):
            return cls()
        mode = JumpRouteMode.coerce(raw.get("mode", "off"))
        try:
            primary = validate_jump_alias(raw.get("primary", ""))
        except ValueError:
            primary = ""
        try:
            backup = validate_jump_alias(raw.get("backup", ""))
        except ValueError:
            backup = ""
        try:
            timeout = float(raw.get("probe_timeout", DEFAULT_PROBE_TIMEOUT))
        except (TypeError, ValueError):
            timeout = DEFAULT_PROBE_TIMEOUT
        timeout = max(MIN_PROBE_TIMEOUT, min(MAX_PROBE_TIMEOUT, timeout))
        return cls(
            mode=mode,
            primary=primary,
            backup=backup,
            probe_timeout=timeout,
        )


@dataclass(frozen=True)
class JumpProbeResult:
    """Result of probing whether a jump host route is reachable."""

    host: str
    reachable: bool
    latency_ms: Optional[int] = None
    detail: str = ""


def parse_ssh_probe_outcome(
    returncode: int, stderr_text: str
) -> Tuple[bool, str]:
    """Classify a non-interactive ``ssh -o BatchMode=yes`` probe result.

    Returns ``(reachable, detail)``. A host that responds to SSH and declines
    key-less BatchMode auth with ``Permission denied`` IS reachable over the
    network (it simply requires interactive password authentication); network
    timeouts, refused sockets, DNS errors, and failed proxy forwards are NOT.
    """
    text = (stderr_text or "").strip()
    lowered = text.lower()
    if returncode == 0:
        return True, "SSH reachable"

    for marker in _UNREACHABLE_NET_MARKERS:
        if marker in lowered:
            first_line = next(
                (ln.strip() for ln in text.splitlines() if marker in ln.lower()),
                text.splitlines()[-1].strip() if text else marker,
            )
            return False, first_line

    for marker in _REACHABLE_AUTH_MARKERS:
        if marker in lowered:
            return True, "SSH reachable (auth required)"

    summary = text.splitlines()[-1].strip() if text else f"exit code {returncode}"
    return False, summary


def render_jump_route_overlay(
    overridden_alias: str,
    chosen_alias: str,
    chosen_effective: Mapping[str, Any],
    base_config_path: str,
    *,
    control_path: Optional[str] = None,
    target_proxy_overrides: Optional[Mapping[str, str]] = None,
) -> str:
    """Render an OpenSSH runtime ``-F`` overlay config that aliases
    *overridden_alias* to *chosen_alias*'s resolved connection parameters,
    then includes *base_config_path* unconditionally via ``Match all``.

    Because OpenSSH uses first-obtained-value-wins and forwards ``-F`` to all
    nested ``ProxyJump`` children, redirecting *overridden_alias* once at the
    top transparently redirects both direct (``ProxyJump vq-50``) and nested
    (``hl-t57-TD -> MayTrungGianTramDao -> vq-50``) sessions without modifying
    ``~/.ssh/config``.

    When *target_proxy_overrides* is provided (for Windows configs that write
    ``ProxyCommand ssh.exe -W %h:%p <overridden_alias>`` instead of
    ``ProxyJump``), matching target hosts are explicitly steered to
    ``ProxyJump <chosen_alias>`` with ``ProxyCommand none`` so OpenSSH forwards
    ``-F`` across the entire chain.
    """
    src = validate_jump_alias(overridden_alias)
    dst = validate_jump_alias(chosen_alias)
    if not src or not dst:
        raise ValueError("Both overridden_alias and chosen_alias are required")
    if src.lower() == dst.lower():
        raise ValueError("overridden_alias and chosen_alias must differ")

    hostname = _clean_directive_value(chosen_effective.get("hostname")) or dst
    user = _clean_directive_value(chosen_effective.get("user"))
    port_raw = _clean_directive_value(chosen_effective.get("port"))
    port = port_raw if port_raw.isdigit() else ""

    proxy_jump_raw = chosen_effective.get("proxyjump")
    if isinstance(proxy_jump_raw, (list, tuple)):
        proxy_jump = ",".join(
            _clean_directive_value(h) for h in proxy_jump_raw if _clean_directive_value(h)
        )
    else:
        proxy_jump = _clean_directive_value(proxy_jump_raw)
    if not proxy_jump:
        # Explicitly prevent overridden_alias's original ProxyJump from leaking
        # through when chosen_alias connects directly without a jump host.
        proxy_jump = "none"

    proxy_cmd = _clean_directive_value(chosen_effective.get("proxycommand"))

    lines = [
        "# Generated by SSH Pilot (runtime jump-route override; original ~/.ssh/config untouched)",
        f"# Active route override: {src} -> {dst}",
    ]
    if target_proxy_overrides:
        for target_host, new_jump in target_proxy_overrides.items():
            try:
                safe_target = validate_jump_alias(target_host)
                safe_jump = validate_jump_alias(new_jump)
            except ValueError:
                continue
            if safe_target and safe_jump and safe_target.lower() != src.lower():
                lines.extend(
                    [
                        f"Host {safe_target}",
                        f"    ProxyJump {safe_jump}",
                        "    ProxyCommand none",
                        "",
                    ]
                )
    lines.extend(
        [
            f"Host {src}",
            f"    HostName {hostname}",
        ]
    )
    if user:
        lines.append(f"    User {user}")
    if port:
        lines.append(f"    Port {port}")
    if proxy_cmd and proxy_cmd.lower() != "none":
        lines.append(f"    ProxyCommand {proxy_cmd}")
        lines.append("    ProxyJump none")
    else:
        lines.append(f"    ProxyJump {proxy_jump}")
        lines.append("    ProxyCommand none")

    # Forward explicit non-empty IdentityFile entries from chosen_alias if any.
    identities: Sequence[Any] = chosen_effective.get("identityfile") or ()
    if isinstance(identities, str):
        identities = (identities,)
    for ident in identities:
        cleaned_id = _clean_directive_value(ident)
        if cleaned_id:
            lines.append(f"    IdentityFile {_quote_ssh_path(cleaned_id)}")

    # Optional isolated ControlPath so switched routes never collide with stale
    # ControlMaster sockets opened via the alternate gateway.
    if control_path:
        cleaned_cp = _clean_directive_value(control_path)
        if cleaned_cp:
            lines.append("")
            lines.append("Host *")
            lines.append(f"    ControlPath {_quote_ssh_path(cleaned_cp)}")

    lines.append("")
    lines.append("Match all")
    if base_config_path:
        lines.append(f"Include {_quote_ssh_path(base_config_path)}")
    lines.append("")
    return "\n".join(lines)


def format_jump_route_badge(
    config: JumpRouteConfig,
    *,
    resolved_active: Optional[str] = None,
) -> str:
    """Short, readable label for the HeaderBar Jump Route switcher button."""
    if not config.is_active:
        return "Route"
    if config.mode is JumpRouteMode.PRIMARY:
        return f"Via: {config.primary}"
    if config.mode is JumpRouteMode.BACKUP:
        return f"Via: {config.backup}"
    # AUTO mode
    if resolved_active and resolved_active.lower() == config.backup.lower():
        return f"Auto: {config.backup}"
    if resolved_active and resolved_active.lower() == config.primary.lower():
        return f"Auto: {config.primary}"
    return f"Auto: {config.primary} → {config.backup}"
