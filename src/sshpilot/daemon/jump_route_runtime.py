"""Daemon runtime for Jump Route quick-switching and automatic failover.

Resolves the active primary/backup jump route from ``ssh.jump_route`` in
``config.json``, probes primary reachability when ``mode == "auto"``, and writes
a private runtime ``-F`` OpenSSH overlay file without ever touching
``~/.ssh/config`` or any ``Include``d file.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from ..core.ssh.jump_route import (
    JumpProbeResult,
    JumpRouteConfig,
    JumpRouteMode,
    extract_ssh_w_proxy_target,
    parse_ssh_probe_outcome,
    render_jump_route_overlay,
)
from ..core.ssh_config_effective import get_effective_ssh_config
from ..platform.paths import get_runtime_dir, get_ssh_dir, get_state_dir

logger = logging.getLogger(__name__)

_PROBE_CACHE_TTL_SECONDS = 30.0
_MAX_HOP_DEPTH = 8


@dataclass(frozen=True)
class JumpRouteResolution:
    """Resolved runtime overlay applied to an OpenSSH launch."""

    overlay_path: str
    overridden_alias: str
    chosen_alias: str
    used_failover: bool = False
    probe_detail: str = ""


def _extract_proxy_jump_first_hop(effective: Mapping[str, Any]) -> str:
    raw = effective.get("proxyjump")
    if not raw:
        return ""
    if isinstance(raw, (list, tuple)):
        candidates = [str(v or "").strip() for v in raw]
    else:
        candidates = [part.strip() for part in str(raw).split(",")]
    for cand in candidates:
        if not cand or cand.lower() == "none":
            continue
        # Strip optional ssh://, user@, and :port.
        tok = cand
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


def resolve_entry_hop_endpoint(
    alias: str,
    *,
    base_config_path: Optional[str] = None,
    effective_loader: Optional[Callable[..., Dict[str, Any]]] = None,
) -> Tuple[str, int]:
    """Walk *alias*'s ``ProxyJump`` chain via ``ssh -G`` to find the outermost
    TCP ``(hostname, port)`` that local OpenSSH dials first."""
    loader = effective_loader or get_effective_ssh_config
    current = str(alias or "").strip()
    seen: set[str] = set()
    last_host = current
    last_port = 22
    for _ in range(_MAX_HOP_DEPTH):
        if not current or current.lower() in seen:
            break
        seen.add(current.lower())
        try:
            eff = loader(current, config_file=base_config_path or None) or {}
        except Exception:
            eff = {}
        host = str(eff.get("hostname") or current).strip()
        port_raw = str(eff.get("port") or "22").strip()
        try:
            port = int(port_raw)
        except ValueError:
            port = 22
        last_host, last_port = host, port
        next_hop = _extract_proxy_jump_first_hop(eff)
        if not next_hop:
            break
        current = next_hop
    return last_host, last_port


def probe_tcp_endpoint(host: str, port: int, timeout: float = 3.0) -> Tuple[bool, Optional[int], str]:
    """Quick non-intrusive TCP reachability probe."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=max(0.5, float(timeout))):
            elapsed = int(round((time.monotonic() - start) * 1000))
            return True, elapsed, f"TCP {host}:{port} reachable ({elapsed} ms)"
    except OSError as exc:
        elapsed = int(round((time.monotonic() - start) * 1000))
        return False, elapsed, f"TCP {host}:{port} failed: {exc}"


def probe_jump_host(
    alias: str,
    *,
    base_config_path: Optional[str] = None,
    timeout: float = 3.0,
) -> JumpProbeResult:
    """Probe whether the jump gateway *alias* (including its own upstream hops)
    is currently reachable without prompting for interactive credentials."""
    target = str(alias or "").strip()
    if not target:
        return JumpProbeResult(host="", reachable=False, detail="Empty host alias")

    timeout = max(1.0, min(15.0, float(timeout)))
    start = time.monotonic()

    # 1. Fast TCP reachability on the outermost entry hop.
    entry_host, entry_port = resolve_entry_hop_endpoint(
        target, base_config_path=base_config_path
    )
    if entry_host:
        tcp_ok, tcp_ms, tcp_detail = probe_tcp_endpoint(entry_host, entry_port, timeout=timeout)
        if not tcp_ok:
            return JumpProbeResult(
                host=target,
                reachable=False,
                latency_ms=tcp_ms,
                detail=tcp_detail,
            )

    ssh_bin = shutil.which("ssh")
    if not ssh_bin:
        elapsed = int(round((time.monotonic() - start) * 1000))
        return JumpProbeResult(
            host=target,
            reachable=True,
            latency_ms=elapsed,
            detail=f"Entry hop {entry_host}:{entry_port} reachable",
        )

    run_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
    }
    if sys.platform == "win32":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

    base_args = [ssh_bin]
    if base_config_path:
        base_args.extend(["-F", str(base_config_path)])

    # 2. Fast check for an already-live ControlMaster on POSIX.
    if sys.platform != "win32":
        try:
            cm_res = subprocess.run(
                [*base_args, "-O", "check", target],
                timeout=min(1.5, timeout),
                **run_kwargs,
            )
            if cm_res.returncode == 0:
                elapsed = int(round((time.monotonic() - start) * 1000))
                return JumpProbeResult(
                    host=target,
                    reachable=True,
                    latency_ms=elapsed,
                    detail="Active ControlMaster",
                )
        except Exception:
            pass

    # 3. Non-interactive SSH probe through the full ProxyJump chain.
    connect_timeout = max(1, int(math.ceil(timeout)))
    probe_cmd = [
        *base_args,
        "-o", "BatchMode=yes",
        "-o", f"ConnectTimeout={connect_timeout}",
        "-o", "ConnectionAttempts=1",
        "-o", "NumberOfPasswordPrompts=0",
        "-o", "StrictHostKeyChecking=no",
        "-o", "ControlMaster=no",
        "-o", "ControlPath=none",
        "-T",
        target,
        "exit",
    ]
    try:
        proc = subprocess.run(
            probe_cmd,
            timeout=timeout + 2.5,
            **run_kwargs,
        )
        elapsed = int(round((time.monotonic() - start) * 1000))
        reachable, detail = parse_ssh_probe_outcome(proc.returncode, proc.stderr or "")
        return JumpProbeResult(
            host=target,
            reachable=reachable,
            latency_ms=elapsed,
            detail=detail,
        )
    except subprocess.TimeoutExpired:
        elapsed = int(round((time.monotonic() - start) * 1000))
        return JumpProbeResult(
            host=target,
            reachable=False,
            latency_ms=elapsed,
            detail=f"SSH probe timed out after {timeout:.1f}s",
        )
    except OSError as exc:
        elapsed = int(round((time.monotonic() - start) * 1000))
        return JumpProbeResult(
            host=target,
            reachable=False,
            latency_ms=elapsed,
            detail=str(exc),
        )


def get_jump_route_runtime_dir() -> Path:
    """Per-user private runtime directory for jump-route overlays and state.

    Uses ``$XDG_RUNTIME_DIR/sshpilot/jump-route`` (or ``~/.local/state/sshpilot/jump-route``)
    on POSIX, and ``%LOCALAPPDATA%/sshpilot/run`` on Windows.
    """
    if sys.platform == "win32":
        return get_runtime_dir()
    xdg_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg_runtime:
        base = Path(xdg_runtime)
        if base.is_dir() and os.access(base, os.W_OK | os.X_OK):
            return base / "sshpilot" / "jump-route"
    return get_state_dir() / "jump-route"


def jump_route_state_path() -> Path:
    """Path to the small runtime status JSON updated by the daemon on launch."""
    return get_jump_route_runtime_dir() / "jump-route-state.json"


def read_jump_route_runtime_state() -> Dict[str, Any]:
    """Read the latest daemon-reported auto-failover state (best-effort)."""
    path = jump_route_state_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:
        return {}


class JumpRouteRuntime:
    """Daemon-side coordinator for jump-route failover and runtime overlays."""

    def __init__(
        self,
        *,
        runtime_dir: Optional[Path] = None,
        probe_fn: Optional[Callable[..., JumpProbeResult]] = None,
        effective_loader: Optional[Callable[..., Dict[str, Any]]] = None,
        cache_ttl: float = _PROBE_CACHE_TTL_SECONDS,
    ) -> None:
        self._runtime_dir = (
            Path(runtime_dir) if runtime_dir is not None else get_jump_route_runtime_dir()
        )
        self._probe_fn = probe_fn or probe_jump_host
        self._effective_loader = effective_loader or get_effective_ssh_config
        self._cache_ttl = max(0.0, float(cache_ttl))
        self._lock = threading.Lock()
        self._probe_cache: Dict[Tuple[str, str], Tuple[float, JumpProbeResult]] = {}

    def clear_cache(self) -> None:
        with self._lock:
            self._probe_cache.clear()

    def _probe_cached(
        self,
        alias: str,
        base_config_path: Optional[str],
        timeout: float,
    ) -> JumpProbeResult:
        cache_key = (alias.lower(), str(base_config_path or ""))
        now = time.monotonic()
        with self._lock:
            cached = self._probe_cache.get(cache_key)
            if cached is not None and (now - cached[0]) < self._cache_ttl:
                return cached[1]
        result = self._probe_fn(
            alias,
            base_config_path=base_config_path,
            timeout=timeout,
        )
        with self._lock:
            self._probe_cache[cache_key] = (time.monotonic(), result)
        return result

    def _route_control_path(self, chosen_alias: str) -> Optional[str]:
        if sys.platform == "win32":
            return None
        try:
            from ..ssh_multiplex import MAX_CONTROL_PATH_LENGTH, control_path_too_long, socket_dir

            tag = hashlib.sha256(chosen_alias.lower().encode("utf-8")).hexdigest()[:8]
            candidate = os.path.join(socket_dir(), f"jr-{tag}-%C")
            if control_path_too_long(candidate) or len(candidate) > MAX_CONTROL_PATH_LENGTH:
                return None
            return candidate
        except Exception:
            return None

    def _ensure_runtime_dir(self) -> None:
        self._runtime_dir.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            try:
                os.chmod(self._runtime_dir, 0o700)
            except Exception:
                pass

    def _write_overlay_file(
        self,
        overridden_alias: str,
        chosen_alias: str,
        content: str,
        *,
        scope_key: str = "",
    ) -> str:
        self._ensure_runtime_dir()
        raw_key = f"{overridden_alias.lower()}->{chosen_alias.lower()}"
        if scope_key:
            raw_key = f"{raw_key}|{scope_key.lower()}"
        digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:12]
        overlay_path = self._runtime_dir / f"jump-route-{digest}.conf"
        tmp_path = self._runtime_dir / f".jump-route-{digest}.{os.getpid()}.tmp"
        tmp_path.write_text(content, encoding="utf-8")
        try:
            if sys.platform == "win32":
                from ..platform.windows.acl import restrict_file_to_current_user

                restrict_file_to_current_user(tmp_path)
            else:
                os.chmod(tmp_path, 0o600)
        except Exception:
            logger.debug("Could not tighten permissions on jump-route overlay", exc_info=True)
        os.replace(tmp_path, overlay_path)
        return str(overlay_path)

    def _write_state(
        self,
        config: JumpRouteConfig,
        chosen_alias: str,
        used_failover: bool,
        detail: str,
    ) -> None:
        try:
            self._ensure_runtime_dir()
            state_file = self._runtime_dir / "jump-route-state.json"
            payload = {
                "mode": config.mode.value,
                "primary": config.primary,
                "backup": config.backup,
                "active": chosen_alias,
                "used_failover": bool(used_failover),
                "detail": detail,
                "updated_at": time.time(),
            }
            state_file.write_text(json.dumps(payload), encoding="utf-8")
        except Exception:
            logger.debug("Could not persist jump-route runtime state", exc_info=True)

    def resolve_overlay_for_launch(
        self,
        connection_id: str,
        config: JumpRouteConfig,
        *,
        base_config_path: Optional[str] = None,
    ) -> Optional[JumpRouteResolution]:
        """Determine whether *connection_id* should launch with a jump-route
        runtime ``-F`` overlay, and generate it if needed."""
        if not config.is_active:
            return None

        resolved_base = str(base_config_path or "").strip()
        if not resolved_base:
            default_cfg = get_ssh_dir() / "config"
            if default_cfg.is_file():
                resolved_base = str(default_cfg)

        used_failover = False
        probe_detail = ""
        if config.mode is JumpRouteMode.PRIMARY:
            overridden_alias = config.backup
            chosen_alias = config.primary
        elif config.mode is JumpRouteMode.BACKUP:
            overridden_alias = config.primary
            chosen_alias = config.backup
        elif config.mode is JumpRouteMode.AUTO:
            probe = self._probe_cached(
                config.primary,
                resolved_base or None,
                config.probe_timeout,
            )
            probe_detail = probe.detail
            if probe.reachable:
                overridden_alias = config.backup
                chosen_alias = config.primary
                used_failover = False
            else:
                overridden_alias = config.primary
                chosen_alias = config.backup
                used_failover = True
                logger.info(
                    "Jump route auto-failover: primary=%s unreachable (%s) -> routing via backup=%s",
                    config.primary,
                    probe.detail,
                    config.backup,
                )
        else:
            return None

        self._write_state(config, chosen_alias, used_failover, probe_detail)

        # Allow connecting directly to the overridden jump host itself (e.g.
        # clicking vq-50 in the sidebar to inspect/debug it directly).
        if str(connection_id or "").strip().lower() == overridden_alias.lower():
            return None

        try:
            chosen_effective = (
                self._effective_loader(chosen_alias, config_file=resolved_base or None)
                or {}
            )
        except Exception:
            logger.warning(
                "Could not resolve effective SSH config for jump host %s",
                chosen_alias,
                exc_info=True,
            )
            return None

        if not chosen_effective:
            logger.warning(
                "Jump host %s has no resolvable SSH config; skipping route override",
                chosen_alias,
            )
            return None

        # Also detect Windows-style `ProxyCommand ssh.exe -W %h:%p <overridden_alias>`
        # on the target host (which does not propagate `-F <overlay>` to the
        # child ssh.exe) and promote it to `ProxyJump <chosen_alias>` inside the
        # runtime overlay so route switching works without editing ~/.ssh/config.
        target_proxy_overrides: Dict[str, str] = {}
        target_alias = str(connection_id or "").strip()
        if target_alias:
            try:
                target_eff = (
                    self._effective_loader(target_alias, config_file=resolved_base or None)
                    or {}
                )
                pc_jump = extract_ssh_w_proxy_target(target_eff.get("proxycommand"))
                if pc_jump and pc_jump.lower() == overridden_alias.lower():
                    target_proxy_overrides[target_alias] = chosen_alias
            except Exception:
                logger.debug(
                    "Could not inspect ProxyCommand for %s", target_alias, exc_info=True
                )

        content = render_jump_route_overlay(
            overridden_alias,
            chosen_alias,
            chosen_effective,
            resolved_base,
            control_path=self._route_control_path(chosen_alias),
            target_proxy_overrides=target_proxy_overrides or None,
        )
        overlay_path = self._write_overlay_file(
            overridden_alias,
            chosen_alias,
            content,
            scope_key=target_alias if target_proxy_overrides else "",
        )
        return JumpRouteResolution(
            overlay_path=overlay_path,
            overridden_alias=overridden_alias,
            chosen_alias=chosen_alias,
            used_failover=used_failover,
            probe_detail=probe_detail,
        )
