"""Pure GTK-free helpers for One-Click Quick VNC sessions."""

from .quick_vnc import (
    DEFAULT_VNC_PORT_START,
    DEFAULT_VNC_PORT_END,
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

__all__ = [
    "DEFAULT_VNC_PORT_START",
    "DEFAULT_VNC_PORT_END",
    "QuickVncRemoteResult",
    "build_x11vnc_launch_command",
    "build_x11vnc_script",
    "detect_local_vnc_viewer",
    "host_which_via_flatpak",
    "parse_x11vnc_launch_output",
    "pick_available_local_port",
    "probe_vnc_rfb_banner",
    "resolve_jump_fallback_target",
    "spawn_local_vnc_viewer",
]
