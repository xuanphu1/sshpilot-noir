"""Pure GTK-free helpers for One-Click Quick VNC.

Handles:
- Building a portable POSIX ``sh`` launcher that detects ``~/vnc32/x11vnc``
  (e.g. vrsVQ1 portable 32-bit bundle) or system ``x11vnc``, reuses an already
  running instance when possible, starts ``x11vnc`` detached with
  ``-forever -shared -nopw``, and prints the listening TCP port.
- Parsing the structured remote output.
- Choosing an available local loopback port (5900..5999).
- Probing the forwarded endpoint for a live VNC ``RFB `` greeting banner so
  SSH servers with ``AllowTcpForwarding no`` can be detected cleanly.
- Resolving a jump-host forwarding fallback (``ProxyJump`` last hop -> target IP).
- Detecting the best local VNC viewer across Linux (native + Flatpak host),
  macOS, and Windows.
"""

from __future__ import annotations

import base64
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence, Tuple

from ..forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    LOOPBACK_ALIASES,
    normalize_host_text,
    probe_local_port_available,
)

DEFAULT_VNC_PORT_START = 5900
DEFAULT_VNC_PORT_END = 5999

_PORT_LINE_RE = re.compile(r"^SSHPILOT_VNC_PORT=(\d+)\s*$")
_PID_LINE_RE = re.compile(r"^SSHPILOT_VNC_PID=(\d+)\s*$")
_BIN_LINE_RE = re.compile(r"^SSHPILOT_VNC_BIN=(.+?)\s*$")
_STATUS_LINE_RE = re.compile(r"^SSHPILOT_VNC_STATUS=([A-Z_]+)\s*$")
_FWD_DISABLED_LINE_RE = re.compile(r"^SSHPILOT_VNC_FWD_DISABLED=([01])\s*$")
_ERR_LINE_RE = re.compile(r"^SSHPILOT_VNC_ERR=(.+?)\s*$")
_RAW_X11VNC_PORT_RE = re.compile(r"(?:^|\b)PORT=(\d{2,5})(?:\b|$)")


@dataclass(frozen=True)
class QuickVncRemoteResult:
    """Outcome of starting or locating remote ``x11vnc``."""

    ok: bool
    remote_port: Optional[int] = None
    status: str = ""  # STARTED | REUSED | EXISTING | ERROR
    binary: str = ""
    remote_pid: Optional[int] = None
    tcp_forwarding_disabled: bool = False
    error: str = ""

    @property
    def is_managed_forever(self) -> bool:
        """True when ``x11vnc`` was started by Quick VNC with ``-forever -shared``."""
        return self.status in {"STARTED", "REUSED"}


def _sanitize_vnc_desktop_name(name: str) -> str:
    """Sanitize a VNC RFB desktop title passed to ``x11vnc -desktop``."""
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(name or "")).strip()
    cleaned = re.sub(r"\s{2,}", " ", cleaned)
    return cleaned[:80]


def build_x11vnc_script(
    *,
    custom_command: str = "",
    display: str = "auto",
    desktop_name: str = "",
) -> str:
    """Return the raw POSIX ``sh`` script that starts (or reuses) remote ``x11vnc``.

    The script never leaves stdout/stderr attached to the background daemon so
    non-interactive ``ssh`` command channels exit promptly once ``PORT=...`` is
    confirmed.

    When *display* is ``"auto"`` (default):
    - Portable ``vnc32/x11vnc`` bundles (e.g. vrsVQ1) try ``:0`` then ``:1``.
    - System ``x11vnc`` (e.g. Ubuntu GDM desktop on hl/cd hosts) tries ``:1``
      then ``:0``, checking ``/run/user/$UID/gdm/Xauthority``,
      ``$HOME/.Xauthority``, and ``-auth guess`` automatically.
    """
    safe_display = (display or "auto").strip() or "auto"
    if safe_display != "auto" and not re.fullmatch(r"[A-Za-z0-9_.:-]+", safe_display):
        safe_display = "auto"

    safe_desktop = _sanitize_vnc_desktop_name(desktop_name)

    custom = (custom_command or "").strip()
    custom_line = (
        f"CUSTOM_CMD={shlex.quote(custom)}\n" if custom else "CUSTOM_CMD=''\n"
    )

    return (
        f"{custom_line}"
        f"VNC_DISP_REQ={shlex.quote(safe_display)}\n"
        f"VNC_DESKTOP={shlex.quote(safe_desktop)}\n"
        'UID_TAG="$(id -u 2>/dev/null || echo 0)"\n'
        'PIDFILE="/tmp/sshpilot-x11vnc-${UID_TAG}.pid"\n'
        'LOGFILE="/tmp/sshpilot-x11vnc-${UID_TAG}.log"\n'
        'NAMEFILE="/tmp/sshpilot-x11vnc-${UID_TAG}.name"\n'
        '\n'
        'extract_port() {\n'
        '  sed -n \'s/^PORT=\\([0-9][0-9]*\\).*/\\1/p\' "$1" 2>/dev/null | tail -n 1\n'
        '}\n'
        'if grep -qiE \'^[[:space:]]*AllowTcpForwarding[[:space:]]+no([[:space:]]|#|$)\' /etc/ssh/sshd_config 2>/dev/null; then\n'
        '  echo "SSHPILOT_VNC_FWD_DISABLED=1"\n'
        'fi\n'
        '\n'
        '# 1. Reuse Quick VNC managed x11vnc (-forever -shared) if still alive\n'
        '# Note: intentionally do NOT attach to foreign/manual x11vnc instances\n'
        '# started by other users (which may lack -shared or -forever); instead\n'
        '# start our own isolated instance which auto-probes the next free port.\n'
        'if [ -f "$PIDFILE" ]; then\n'
        '  OLD_PID="$(cat "$PIDFILE" 2>/dev/null | tr -dc "0-9")"\n'
        '  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" 2>/dev/null; then\n'
        '    OLD_PORT="$(extract_port "$LOGFILE")"\n'
        '    OLD_NAME="$(cat "$NAMEFILE" 2>/dev/null || true)"\n'
        '    if [ -n "$OLD_PORT" ] && { [ -z "$VNC_DESKTOP" ] || [ "$OLD_NAME" = "$VNC_DESKTOP" ]; }; then\n'
        '      echo "SSHPILOT_VNC_STATUS=REUSED"\n'
        '      echo "SSHPILOT_VNC_PORT=$OLD_PORT"\n'
        '      echo "SSHPILOT_VNC_PID=$OLD_PID"\n'
        '      exit 0\n'
        '    fi\n'
        '    if [ -n "$VNC_DESKTOP" ] && [ "$OLD_NAME" != "$VNC_DESKTOP" ]; then\n'
        '      kill "$OLD_PID" 2>/dev/null || true\n'
        '      (sleep 0.2 2>/dev/null || sleep 1)\n'
        '    fi\n'
        '  fi\n'
        'fi\n'
        '\n'
        '# 2. Locate x11vnc binary (prefer ~/vnc32/x11vnc for vrsVQ1, then PATH)\n'
        'VNC_DIR=""\n'
        'VNC_BIN=""\n'
        'VNC_LABEL=""\n'
        'if [ -n "$CUSTOM_CMD" ]; then\n'
        '  VNC_LABEL="$CUSTOM_CMD"\n'
        'elif [ -x "$HOME/vnc32/x11vnc" ]; then\n'
        '  VNC_DIR="$HOME/vnc32"\n'
        '  VNC_BIN="./x11vnc"\n'
        '  VNC_LABEL="$HOME/vnc32/x11vnc"\n'
        'elif [ -x "./vnc32/x11vnc" ]; then\n'
        '  VNC_DIR="./vnc32"\n'
        '  VNC_BIN="./x11vnc"\n'
        '  VNC_LABEL="./vnc32/x11vnc"\n'
        'elif command -v x11vnc >/dev/null 2>&1; then\n'
        '  VNC_BIN="$(command -v x11vnc)"\n'
        '  VNC_LABEL="$VNC_BIN"\n'
        'elif [ -x "/usr/bin/x11vnc" ]; then\n'
        '  VNC_BIN="/usr/bin/x11vnc"\n'
        '  VNC_LABEL="$VNC_BIN"\n'
        'elif [ -x "/usr/local/bin/x11vnc" ]; then\n'
        '  VNC_BIN="/usr/local/bin/x11vnc"\n'
        '  VNC_LABEL="$VNC_BIN"\n'
        'else\n'
        '  echo "SSHPILOT_VNC_ERR=NOT_FOUND"\n'
        '  exit 127\n'
        'fi\n'
        '\n'
        'start_x11vnc() {\n'
        '  DISP_ARG="$1"\n'
        '  AUTH_ARG="$2"\n'
        '  : > "$LOGFILE"\n'
        '  if [ -n "$CUSTOM_CMD" ]; then\n'
        '    nohup sh -c "$CUSTOM_CMD" </dev/null >"$LOGFILE" 2>&1 &\n'
        '    echo $! > "$PIDFILE"\n'
        '    return 0\n'
        '  fi\n'
        '  if [ -n "$AUTH_ARG" ]; then\n'
        '    set -- -display "$DISP_ARG" -auth "$AUTH_ARG" -forever -shared -nopw\n'
        '  else\n'
        '    set -- -display "$DISP_ARG" -forever -shared -nopw\n'
        '  fi\n'
        '  if [ -n "$VNC_DESKTOP" ]; then\n'
        '    set -- "$@" -desktop "$VNC_DESKTOP"\n'
        '  fi\n'
        '  if [ -n "$VNC_DIR" ]; then\n'
        '    (\n'
        '      cd "$VNC_DIR" || exit 1\n'
        '      EXTRA_LD="$VNC_DIR:."\n'
        '      for d in "$VNC_DIR"/lib "$VNC_DIR"/lib32 "$VNC_DIR"/libs "$VNC_DIR"/usr/lib "$VNC_DIR"/usr/lib/i386-linux-gnu; do\n'
        '        [ -d "$d" ] && EXTRA_LD="$EXTRA_LD:$d"\n'
        '      done\n'
        '      if command -v find >/dev/null 2>&1; then\n'
        '        for so_dir in $(find "$VNC_DIR" -maxdepth 3 -name "lib*.so*" 2>/dev/null | sed "s|/[^/]*$||" | sort -u); do\n'
        '          case ":$EXTRA_LD:" in\n'
        '            *":$so_dir:"*) ;;\n'
        '            *) EXTRA_LD="$EXTRA_LD:$so_dir" ;;\n'
        '          esac\n'
        '        done\n'
        '      fi\n'
        '      LD_LIBRARY_PATH="$EXTRA_LD${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
        '      export LD_LIBRARY_PATH\n'
        '      if command -v setsid >/dev/null 2>&1; then\n'
        '        exec setsid "$VNC_BIN" "$@" </dev/null >"$LOGFILE" 2>&1\n'
        '      else\n'
        '        exec nohup "$VNC_BIN" "$@" </dev/null >"$LOGFILE" 2>&1\n'
        '      fi\n'
        '    ) &\n'
        '  else\n'
        '    if command -v setsid >/dev/null 2>&1; then\n'
        '      setsid "$VNC_BIN" "$@" </dev/null >"$LOGFILE" 2>&1 &\n'
        '    else\n'
        '      nohup "$VNC_BIN" "$@" </dev/null >"$LOGFILE" 2>&1 &\n'
        '    fi\n'
        '  fi\n'
        '  echo $! > "$PIDFILE"\n'
        '}\n'
        '\n'
        'wait_for_port() {\n'
        '  VPID="$(cat "$PIDFILE" 2>/dev/null | tr -dc "0-9")"\n'
        '  i=0\n'
        '  while [ "$i" -lt 25 ]; do\n'
        '    FOUND_PORT="$(extract_port "$LOGFILE")"\n'
        '    if [ -n "$FOUND_PORT" ]; then\n'
        '      echo "$FOUND_PORT"\n'
        '      return 0\n'
        '    fi\n'
        '    if [ -n "$VPID" ] && ! kill -0 "$VPID" 2>/dev/null; then\n'
        '      return 1\n'
        '    fi\n'
        '    (sleep 0.2 2>/dev/null || sleep 1)\n'
        '    i=$((i + 1))\n'
        '  done\n'
        '  FOUND_PORT="$(extract_port "$LOGFILE")"\n'
        '  if [ -n "$FOUND_PORT" ]; then\n'
        '    echo "$FOUND_PORT"\n'
        '    return 0\n'
        '  fi\n'
        '  return 1\n'
        '}\n'
        '\n'
        'FOUND_PORT=""\n'
        'USED_DISP=""\n'
        'if [ -n "$CUSTOM_CMD" ]; then\n'
        '  start_x11vnc "" ""\n'
        '  FOUND_PORT="$(wait_for_port)"\n'
        'else\n'
        '  if [ "$VNC_DISP_REQ" != "auto" ]; then\n'
        '    DISP_CANDIDATES="$VNC_DISP_REQ"\n'
        '  elif [ -n "$VNC_DIR" ]; then\n'
        '    DISP_CANDIDATES=":0 :1"\n'
        '  else\n'
        '    DISP_CANDIDATES=":1 :0"\n'
        '  fi\n'
        '  GDM_AUTH="/run/user/${UID_TAG}/gdm/Xauthority"\n'
        '  HOME_AUTH="$HOME/.Xauthority"\n'
        '  try_launch_candidates() {\n'
        '    for D in $DISP_CANDIDATES; do\n'
        '      for A in "$GDM_AUTH" "$HOME_AUTH" "guess" ""; do\n'
        '        if [ "$A" = "$GDM_AUTH" ] && [ ! -r "$GDM_AUTH" ]; then continue; fi\n'
        '        if [ "$A" = "$HOME_AUTH" ] && [ ! -r "$HOME_AUTH" ]; then continue; fi\n'
        '        start_x11vnc "$D" "$A"\n'
        '        FOUND_PORT="$(wait_for_port)"\n'
        '        if [ -n "$FOUND_PORT" ]; then\n'
        '          USED_DISP="$D"\n'
        '          return 0\n'
        '        fi\n'
        '        if grep -q "error while loading shared libraries" "$LOGFILE" 2>/dev/null; then\n'
        '          return 2\n'
        '        fi\n'
        '      done\n'
        '    done\n'
        '    return 1\n'
        '  }\n'
        '  try_launch_candidates\n'
        '  if [ -z "$FOUND_PORT" ] && [ -n "$VNC_DIR" ] && grep -q "error while loading shared libraries" "$LOGFILE" 2>/dev/null; then\n'
        '    SYS_VNC="$(command -v x11vnc 2>/dev/null || true)"\n'
        '    if [ -z "$SYS_VNC" ] && [ -x "/usr/bin/x11vnc" ]; then SYS_VNC="/usr/bin/x11vnc"; fi\n'
        '    if [ -n "$SYS_VNC" ]; then\n'
        '      VNC_DIR=""\n'
        '      VNC_BIN="$SYS_VNC"\n'
        '      VNC_LABEL="$SYS_VNC"\n'
        '      try_launch_candidates\n'
        '    fi\n'
        '  fi\n'
        'fi\n'
        'if [ -n "$FOUND_PORT" ]; then\n'
        '  VPID="$(cat "$PIDFILE" 2>/dev/null | tr -dc "0-9")"\n'
        '  printf "%s" "$VNC_DESKTOP" > "$NAMEFILE" 2>/dev/null || true\n'
        '  echo "SSHPILOT_VNC_STATUS=STARTED"\n'
        '  echo "SSHPILOT_VNC_PORT=$FOUND_PORT"\n'
        '  echo "SSHPILOT_VNC_PID=$VPID"\n'
        '  echo "SSHPILOT_VNC_BIN=$VNC_LABEL"\n'
        '  if [ -n "$USED_DISP" ]; then echo "SSHPILOT_VNC_DISPLAY=$USED_DISP"; fi\n'
        '  exit 0\n'
        'fi\n'
        'ERR_LINE="$(tail -n 3 "$LOGFILE" 2>/dev/null | tr "\\n" " " | sed "s/[[:space:]]\\+/ /g")"\n'
        'echo "SSHPILOT_VNC_ERR=${ERR_LINE:-x11vnc failed to start}"\n'
        'exit 1\n'
    )


def build_x11vnc_launch_command(
    *,
    custom_command: str = "",
    display: str = "auto",
    desktop_name: str = "",
) -> str:
    """Return a single-line, quote-free remote command safe on Windows & POSIX OpenSSH.

    Win32 ``CreateProcessW`` / OpenSSH ``ssh.exe`` corrupts multiline shell
    commands containing embedded quotes and newlines; base64-encoding the POSIX
    script into a single ASCII pipeline avoids all quoting issues across every
    client OS and remote login shell.
    """
    script = build_x11vnc_script(
        custom_command=custom_command,
        display=display,
        desktop_name=desktop_name,
    )
    encoded = base64.b64encode(script.encode("utf-8")).decode("ascii")
    return f"echo {encoded} | base64 -d | sh"


def parse_x11vnc_launch_output(
    stdout: str,
    stderr: str = "",
    exit_code: Optional[int] = 0,
) -> QuickVncRemoteResult:
    """Parse structured output emitted by :func:`build_x11vnc_launch_command`."""
    port: Optional[int] = None
    pid: Optional[int] = None
    status = ""
    binary = ""
    fwd_disabled = False
    err = ""

    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m = _PORT_LINE_RE.match(line)
        if m:
            port = int(m.group(1))
            continue
        m = _PID_LINE_RE.match(line)
        if m:
            pid = int(m.group(1))
            continue
        m = _BIN_LINE_RE.match(line)
        if m:
            binary = m.group(1).strip()
            continue
        m = _STATUS_LINE_RE.match(line)
        if m:
            status = m.group(1).strip()
            continue
        m = _FWD_DISABLED_LINE_RE.match(line)
        if m:
            fwd_disabled = m.group(1) == "1"
            continue
        m = _ERR_LINE_RE.match(line)
        if m:
            err = m.group(1).strip()
            continue

    if port is None:
        raw_match = _RAW_X11VNC_PORT_RE.search(stdout or "")
        if raw_match:
            port = int(raw_match.group(1))

    if port is not None and 1 <= port <= 65535 and not err:
        return QuickVncRemoteResult(
            ok=True,
            remote_port=port,
            status=status or "STARTED",
            binary=binary,
            remote_pid=pid,
            tcp_forwarding_disabled=fwd_disabled,
        )

    if err == "NOT_FOUND" or exit_code == 127:
        return QuickVncRemoteResult(
            ok=False,
            status="ERROR",
            error="x11vnc not found on remote host (checked ~/vnc32/x11vnc and PATH).",
        )

    detail = err or (stderr or "").strip() or (stdout or "").strip()
    if not detail:
        detail = f"Failed to start remote x11vnc (exit code {exit_code})."
    return QuickVncRemoteResult(
        ok=False,
        status="ERROR",
        binary=binary,
        error=detail[:240],
    )


def pick_available_local_port(
    *,
    bind_host: str = DEFAULT_LOCAL_BIND_HOST,
    start_port: int = DEFAULT_VNC_PORT_START,
    end_port: int = DEFAULT_VNC_PORT_END,
    reserved_ports: Iterable[int] = (),
    probe_fn: Callable[[str, int], Optional[str]] = probe_local_port_available,
) -> Optional[int]:
    """Return the first free local TCP port in ``[start_port, end_port]``."""
    reserved = {int(p) for p in reserved_ports if p is not None}
    for port in range(int(start_port), int(end_port) + 1):
        if port in reserved:
            continue
        if probe_fn(bind_host, port) is None:
            return port
    return None


def probe_vnc_rfb_banner(
    host: str,
    port: int,
    *,
    timeout: float = 2.5,
) -> Tuple[bool, str]:
    """Check whether a VNC server responds with an ``RFB `` banner on *host:port*.

    Returns ``(True, banner)`` when verified, or ``(False, reason)`` where
    ``reason == "closed_by_remote"`` indicates the local SSH listener accepted
    the socket and immediately closed it (typical when remote ``sshd`` rejects
    ``direct-tcpip`` with ``administratively prohibited``).
    """
    sock: Optional[socket.socket] = None
    try:
        sock = socket.create_connection((host, int(port)), timeout=max(0.2, float(timeout)))
        sock.settimeout(max(0.2, float(timeout)))
        data = sock.recv(16)
        if not data:
            return False, "closed_by_remote"
        if data.startswith(b"RFB "):
            banner = data.decode("ascii", errors="replace").strip()
            return True, banner
        return False, "unexpected_banner"
    except ConnectionResetError:
        return False, "closed_by_remote"
    except socket.timeout:
        return False, "timeout"
    except OSError as exc:
        return False, str(exc) or "connect_failed"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def _strip_jump_hop_alias(hop: str) -> str:
    tok = (hop or "").strip()
    if not tok or tok.lower() == "none":
        return ""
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
    return tok.strip()


def resolve_jump_fallback_target(
    proxy_jump: Sequence[str] | str | None,
    target_hostname: str,
) -> Optional[Tuple[str, str]]:
    """Resolve ``(jump_connection_alias, target_host)`` for ProxyJump forwarding.

    When a leaf host (e.g. ``hl-t43-vrsVQ1`` at ``192.168.100.68`` with
    ``ProxyJump hl-t43``) forbids TCP forwarding in its own ``sshd_config``,
    forwarding through the last jump hop (``hl-t43`` -> ``192.168.100.68:5900``)
    reaches ``x11vnc`` directly without relying on the leaf ``sshd``.
    """
    if not proxy_jump:
        return None
    if isinstance(proxy_jump, str):
        raw_hops = [part.strip() for part in re.split(r"[\s,]+", proxy_jump) if part.strip()]
    else:
        raw_hops = []
        for item in proxy_jump:
            raw_hops.extend(
                part.strip() for part in re.split(r"[\s,]+", str(item or "")) if part.strip()
            )

    hops = [_strip_jump_hop_alias(h) for h in raw_hops]
    hops = [h for h in hops if h]
    if not hops:
        return None

    target = normalize_host_text(target_hostname)
    if not target or target.lower() in LOOPBACK_ALIASES:
        return None

    return hops[-1], target


def detect_local_vnc_viewer(
    host: str,
    port: int,
    *,
    platform: Optional[str] = None,
    is_flatpak: bool = False,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
    host_which_fn: Optional[Callable[[str], Optional[str]]] = None,
    path_exists_fn: Optional[Callable[[str], bool]] = None,
) -> Optional[Tuple[str, Tuple[str, ...]]]:
    """Return ``(viewer_name, argv)`` for the preferred installed VNC viewer."""
    plat = platform or sys.platform
    which = which_fn or shutil.which
    endpoint = f"{host}:{int(port)}"
    uri = f"vnc://{endpoint}"

    if plat == "darwin":
        return "Screen Sharing", ("open", uri)

    if plat == "win32":
        import ntpath

        exists = path_exists_fn or os.path.isfile
        tiger_endpoint = f"{host}::{int(port)}"
        for exe in ("vncviewer.exe", "vncviewer", "tvnviewer.exe"):
            found = which(exe)
            if found:
                arg = tiger_endpoint if "tigervnc" in found.lower() else endpoint
                return ntpath.basename(found), (found, arg)
        win_candidates = (
            (r"C:\Program Files\TigerVNC\vncviewer.exe", tiger_endpoint),
            (r"C:\Program Files (x86)\TigerVNC\vncviewer.exe", tiger_endpoint),
            (r"C:\Program Files\RealVNC\VNC Viewer\vncviewer.exe", endpoint),
            (r"C:\Program Files (x86)\RealVNC\VNC Viewer\vncviewer.exe", endpoint),
            (r"C:\Program Files\TightVNC\tvnviewer.exe", endpoint),
            (r"C:\Program Files (x86)\TightVNC\tvnviewer.exe", endpoint),
        )
        for cand, arg in win_candidates:
            if exists(cand):
                return ntpath.basename(cand), (cand, arg)
        return None

    # Linux / POSIX
    tiger_endpoint = f"{host}::{int(port)}"
    linux_viewers = (
        ("vncviewer", (tiger_endpoint,)),
        ("xtigervncviewer", (tiger_endpoint,)),
        ("gvncviewer", (endpoint,)),
        ("remmina", ("-c", uri)),
        ("krdc", (uri,)),
        ("xdg-open", (uri,)),
    )

    if is_flatpak:
        spawn = which("flatpak-spawn")
        if spawn and host_which_fn is not None:
            for name, args in linux_viewers:
                resolved = host_which_fn(name)
                if resolved:
                    return name, (spawn, "--host", resolved, *args)

    for name, args in linux_viewers:
        resolved = which(name)
        if resolved:
            return name, (resolved, *args)

    return None


def host_which_via_flatpak(name: str) -> Optional[str]:
    """Resolve an executable on the Flatpak host via ``flatpak-spawn --host``."""
    spawn = shutil.which("flatpak-spawn")
    if not spawn or not name:
        return None
    try:
        proc = subprocess.run(
            [spawn, "--host", "sh", "-c", f"command -v {shlex.quote(name)}"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if proc.returncode == 0:
            found = (proc.stdout or "").strip().splitlines()
            if found and found[0].strip():
                return found[0].strip()
    except Exception:
        return None
    return None


def spawn_local_vnc_viewer(argv: Sequence[str]) -> None:
    """Launch a local VNC viewer GUI process detached from SSH Pilot."""
    kwargs: dict = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if sys.platform != "win32":
        kwargs["start_new_session"] = True
    subprocess.Popen(list(argv), **kwargs)
