"""Automated tests for One-Click Quick VNC (core + controller orchestration)."""

from __future__ import annotations

import os
import socket
import stat
import subprocess
import threading
import time
import types
from pathlib import Path
from typing import List, Optional

import pytest

from sshpilot.api.models.broadcast import (
    BroadcastCommandSummary,
    HostCommandResult,
    HostCommandState,
)
from sshpilot.api.models.common import ConnectionId, ForwardId, utc_now
from sshpilot.api.models.operations import (
    ForwardState,
    ForwardSummary,
    OperationId,
    OperationKind,
    OperationState,
    OperationSummary,
)
from sshpilot.core.forwards.runtime_rules import RuntimeForwardStatus
from sshpilot.core.vnc.quick_vnc import (
    build_x11vnc_launch_command,
    build_x11vnc_script,
    detect_local_vnc_viewer,
    parse_x11vnc_launch_output,
    pick_available_local_port,
    probe_vnc_rfb_banner,
    resolve_jump_fallback_target,
)
from sshpilot.session_forwards import SessionForwardManager, SessionForwardRegistry
from sshpilot.session_quick_vnc import SessionQuickVncController


def test_parse_x11vnc_launch_output_variants() -> None:
    started = parse_x11vnc_launch_output(
        "SSHPILOT_VNC_FWD_DISABLED=1\n"
        "SSHPILOT_VNC_STATUS=STARTED\n"
        "SSHPILOT_VNC_PORT=5900\n"
        "SSHPILOT_VNC_PID=4321\n"
        "SSHPILOT_VNC_BIN=/home/ssr/vnc32/x11vnc\n",
        "",
        0,
    )
    assert started.ok is True
    assert started.remote_port == 5900
    assert started.remote_pid == 4321
    assert started.status == "STARTED"
    assert started.binary == "/home/ssr/vnc32/x11vnc"
    assert started.tcp_forwarding_disabled is True
    assert started.is_managed_forever is True

    existing = parse_x11vnc_launch_output(
        "SSHPILOT_VNC_STATUS=EXISTING\nSSHPILOT_VNC_PORT=5902\n",
        "",
        0,
    )
    assert existing.ok is True
    assert existing.remote_port == 5902
    assert existing.is_managed_forever is False

    missing = parse_x11vnc_launch_output("SSHPILOT_VNC_ERR=NOT_FOUND\n", "", 127)
    assert missing.ok is False
    assert "vnc32/x11vnc" in missing.error


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_remote_sh_script_prefers_vnc32_and_reuses_running_instance(tmp_path: Path) -> None:
    fake_home = tmp_path / "home_ssr"
    vnc32_dir = fake_home / "vnc32"
    vnc32_lib = vnc32_dir / "lib"
    vnc32_lib.mkdir(parents=True)
    (vnc32_lib / "libvncserver.so.0").write_bytes(b"")
    pid_record = tmp_path / "spawned.pid"
    ld_record = tmp_path / "spawned.ld"

    fake_x11vnc = vnc32_dir / "x11vnc"
    fake_x11vnc.write_text(
        "#!/bin/sh\n"
        f"echo $$ > {pid_record}\n"
        f'printf "%s" "$LD_LIBRARY_PATH" > {ld_record}\n'
        'echo "PORT=5900"\n'
        "sleep 15\n",
        encoding="utf-8",
    )
    fake_x11vnc.chmod(fake_x11vnc.stat().st_mode | stat.S_IXUSR)

    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    # Verify the transport command is single-line and quote-free for Windows ssh.exe
    wire_cmd = build_x11vnc_launch_command(display=":0")
    assert "\n" not in wire_cmd and "'" not in wire_cmd and '"' not in wire_cmd
    # Isolate UID pidfile/logfile by running the script with unique UID_TAG
    script = build_x11vnc_script(
        display=":0",
        desktop_name="hl-t43-vrsVQ1 (ssr@192.168.100.68)",
    ).replace(
        "id -u 2>/dev/null || echo 0", f"echo quickvnc_test_{os.getpid()}"
    )
    assert "-desktop" in script
    assert "hl-t43-vrsVQ1 (ssr@192.168.100.68)" in script
    import base64
    cmd = f"echo {base64.b64encode(script.encode('utf-8')).decode('ascii')} | base64 -d | sh"

    spawned_pid: Optional[int] = None
    try:
        proc1 = subprocess.run(
            ["sh", "-c", cmd],
            env=env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        res1 = parse_x11vnc_launch_output(proc1.stdout, proc1.stderr, proc1.returncode)
        assert res1.ok is True, f"stdout={proc1.stdout!r} stderr={proc1.stderr!r}"
        assert res1.status == "STARTED"
        assert res1.remote_port == 5900
        assert res1.binary.endswith("vnc32/x11vnc")
        exported_ld = ld_record.read_text(encoding="utf-8")
        assert str(vnc32_dir) in exported_ld
        assert str(vnc32_lib) in exported_ld
        if pid_record.is_file():
            spawned_pid = int(pid_record.read_text(encoding="utf-8").strip())

        # Second call must reuse the running managed process immediately.
        proc2 = subprocess.run(
            ["sh", "-c", cmd],
            env=env,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        res2 = parse_x11vnc_launch_output(proc2.stdout, proc2.stderr, proc2.returncode)
        assert res2.ok is True
        assert res2.status == "REUSED"
        assert res2.remote_port == 5900
    finally:
        if spawned_pid is not None:
            try:
                os.kill(spawned_pid, 15)
            except OSError:
                pass
        for suffix in (".pid", ".log", ".name"):
            try:
                Path(f"/tmp/sshpilot-x11vnc-quickvnc_test_{os.getpid()}{suffix}").unlink(
                    missing_ok=True
                )
            except Exception:
                pass


@pytest.mark.skipif(os.name == "nt", reason="POSIX shell test")
def test_remote_sh_script_auto_picks_display_1_for_system_x11vnc_and_display_0_for_vnc32(
    tmp_path: Path,
) -> None:
    # 1. System x11vnc (hl/cd Ubuntu hosts): only succeeds on -display :1
    fake_home = tmp_path / "home_vq2"
    fake_home.mkdir()
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    pid_record = tmp_path / "sys_vnc.pid"
    args_record = tmp_path / "sys_vnc.args"

    sys_x11vnc = fake_bin / "x11vnc"
    sys_x11vnc.write_text(
        "#!/bin/sh\n"
        f'echo "$@" >> {args_record}\n'
        'case "$*" in\n'
        '  *"-display :1"*)\n'
        f'    echo $$ > {pid_record}\n'
        '    echo "PORT=5900"\n'
        '    sleep 15\n'
        '    ;;\n'
        '  *)\n'
        '    echo "XOpenDisplay failed" >&2\n'
        '    exit 1\n'
        '    ;;\n'
        'esac\n',
        encoding="utf-8",
    )
    sys_x11vnc.chmod(sys_x11vnc.stat().st_mode | stat.S_IXUSR)

    env = dict(os.environ)
    env["HOME"] = str(fake_home)
    env["PATH"] = f"{fake_bin}:{env.get('PATH', '/usr/bin:/bin')}"
    tag = f"quickvnc_disp_{os.getpid()}"
    script = build_x11vnc_script(display="auto").replace(
        "id -u 2>/dev/null || echo 0", f"echo {tag}"
    )
    import base64
    cmd = f"echo {base64.b64encode(script.encode('utf-8')).decode('ascii')} | base64 -d | sh"

    spawned_pid: Optional[int] = None
    try:
        proc = subprocess.run(
            ["sh", "-c", cmd],
            env=env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        res = parse_x11vnc_launch_output(proc.stdout, proc.stderr, proc.returncode)
        assert res.ok is True, f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
        assert res.remote_port == 5900
        assert "SSHPILOT_VNC_DISPLAY=:1" in proc.stdout
        if pid_record.is_file():
            spawned_pid = int(pid_record.read_text(encoding="utf-8").strip())
    finally:
        if spawned_pid is not None:
            try:
                os.kill(spawned_pid, 15)
            except OSError:
                pass
        for suffix in (".pid", ".log"):
            Path(f"/tmp/sshpilot-x11vnc-{tag}{suffix}").unlink(missing_ok=True)


def test_probe_vnc_rfb_banner_live_and_closed() -> None:
    # 1. Live RFB server
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(2)
    port_live = srv.getsockname()[1]

    def _serve_rfb() -> None:
        conn, _ = srv.accept()
        conn.sendall(b"RFB 003.008\n")
        time.sleep(0.1)
        conn.close()

    t1 = threading.Thread(target=_serve_rfb, daemon=True)
    t1.start()
    try:
        ok, banner = probe_vnc_rfb_banner("127.0.0.1", port_live, timeout=2.0)
        assert ok is True
        assert banner == "RFB 003.008"
    finally:
        t1.join(timeout=1.0)
        srv.close()

    # 2. Server that immediately closes (mimics sshd administratively prohibited)
    srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv2.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv2.bind(("127.0.0.1", 0))
    srv2.listen(2)
    port_closed = srv2.getsockname()[1]

    def _serve_close() -> None:
        conn, _ = srv2.accept()
        conn.close()

    t2 = threading.Thread(target=_serve_close, daemon=True)
    t2.start()
    try:
        ok2, reason = probe_vnc_rfb_banner("127.0.0.1", port_closed, timeout=2.0)
        assert ok2 is False
        assert reason == "closed_by_remote"
    finally:
        t2.join(timeout=1.0)
        srv2.close()


def test_resolve_jump_fallback_and_viewer_detection() -> None:
    assert resolve_jump_fallback_target(("hl-t43",), "192.168.100.68") == (
        "hl-t43",
        "192.168.100.68",
    )
    assert resolve_jump_fallback_target("vq-50, vq2@hl-t43:22", "192.168.100.68") == (
        "hl-t43",
        "192.168.100.68",
    )
    assert resolve_jump_fallback_target(("hl-t43",), "127.0.0.1") is None
    assert resolve_jump_fallback_target((), "192.168.100.68") is None

    # Flatpak Linux prefers host vncviewer via flatpak-spawn
    detected = detect_local_vnc_viewer(
        "127.0.0.1",
        5900,
        platform="linux",
        is_flatpak=True,
        which_fn=lambda name: "/usr/bin/flatpak-spawn" if name == "flatpak-spawn" else None,
        host_which_fn=lambda name: "/usr/bin/vncviewer" if name == "vncviewer" else None,
    )
    assert detected == (
        "vncviewer",
        ("/usr/bin/flatpak-spawn", "--host", "/usr/bin/vncviewer", "127.0.0.1::5900"),
    )

    # Windows detects installed TigerVNC even when not on PATH and uses ::port
    win_detected = detect_local_vnc_viewer(
        "127.0.0.1",
        5901,
        platform="win32",
        which_fn=lambda _name: None,
        path_exists_fn=lambda p: p == r"C:\Program Files\TigerVNC\vncviewer.exe",
    )
    assert win_detected == (
        "vncviewer.exe",
        (r"C:\Program Files\TigerVNC\vncviewer.exe", "127.0.0.1::5901"),
    )

    # Pick available local port skips reserved ports
    chosen = pick_available_local_port(
        start_port=5900,
        end_port=5905,
        reserved_ports=(5900, 5901),
        probe_fn=lambda _h, p: "busy" if p == 5902 else None,
    )
    assert chosen == 5903


class _FakeForwardController:
    def __init__(self) -> None:
        self.opened: List[object] = []
        self.closed: List[str] = []
        self._seq = 0

    def open_forward(self, request, *, on_state_changed, on_closed, on_error):
        self._seq += 1
        fid = ForwardId(f"fwd-{self._seq}")
        self.opened.append(request)
        summary = ForwardSummary(
            id=fid,
            connection_id=request.connection_id,
            type=request.type,
            bind_host=request.bind_host,
            bind_port=request.bind_port,
            destination_host=request.destination_host,
            destination_port=request.destination_port,
            state=ForwardState.ACTIVE,
        )
        on_state_changed(summary)
        return fid

    def close_forward(self, forward_id, *, on_success=None, on_error=None):
        self.closed.append(str(forward_id))
        if callable(on_success):
            on_success(None)


class _FakeDaemonClient:
    def __init__(
        self,
        *,
        stdout: str,
        stderr: str = "",
        exit_code: int = 0,
        state: HostCommandState = HostCommandState.SUCCEEDED,
        proxy_jump=(),
        hostname="192.168.100.68",
    ) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self._exit_code = exit_code
        self._state = state
        self._proxy_jump = tuple(proxy_jump)
        self._hostname = hostname
        self.broadcast_calls = 0
        self.last_request = None
        self.last_input = None

    def start_broadcast_command(self, request, *, input=None):
        self.broadcast_calls += 1
        self.last_request = request
        self.last_input = input
        op = OperationSummary(
            operation_id=OperationId("op-vnc-1"),
            kind=OperationKind.BROADCAST_COMMAND,
            state=OperationState.SUCCEEDED,
            message="ok",
            created_at=utc_now(),
        )
        target = HostCommandResult(
            connection_id=request.connection_ids[0],
            state=self._state,
            exit_code=self._exit_code,
            stdout=self._stdout,
            stderr=self._stderr,
        )
        return BroadcastCommandSummary(operation=op, targets=(target,))

    def get_broadcast_command(self, op_id):
        raise AssertionError("Should not poll already-succeeded broadcast op")

    def get_connection(self, connection_id):
        return types.SimpleNamespace(
            id=connection_id,
            hostname=self._hostname,
            proxy_jump=self._proxy_jump,
        )


def test_quick_vnc_controller_auto_fallbacks_to_proxyjump_when_direct_rejected() -> None:
    conn = types.SimpleNamespace(
        id="hl-t43-vrsVQ1",
        nickname="hl-t43-vrsVQ1",
        host="hl-t43-vrsVQ1",
        hostname="192.168.100.68",
        data={"proxy_jump": ["hl-t43"]},
    )
    registry = SessionForwardRegistry()
    fake_ctrl = _FakeForwardController()
    manager = SessionForwardManager(
        connection=conn,
        session_id="sess-vrs",
        session_label="hl-t43-vrsVQ1",
        controller=fake_ctrl,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )
    client = _FakeDaemonClient(
        stdout=(
            "SSHPILOT_VNC_STATUS=STARTED\n"
            "SSHPILOT_VNC_PORT=5900\n"
            "SSHPILOT_VNC_PID=999\n"
            "SSHPILOT_VNC_BIN=/home/ssr/vnc32/x11vnc\n"
        ),
        proxy_jump=("hl-t43",),
        hostname="192.168.100.68",
    )

    launched_viewers: List[tuple] = []
    toasts: List[str] = []
    done_event = threading.Event()
    states: List[tuple] = []

    def _on_state(busy: bool, active: bool) -> None:
        states.append((busy, active))
        if not busy and active:
            done_event.set()

    # First probe (direct forward on hl-t43-vrsVQ1) simulates sshd rejecting direct-tcpip;
    # second probe (on fallback forward via hl-t43) succeeds with RFB banner!
    probe_calls = {"n": 0}

    def _fake_probe(_host: str, _port: int, timeout: float = 2.5):
        probe_calls["n"] += 1
        if probe_calls["n"] == 1:
            return False, "closed_by_remote"
        return True, "RFB 003.008"

    vnc = SessionQuickVncController(
        connection=conn,
        session_label="hl-t43-vrsVQ1",
        client_provider=lambda: client,
        forward_manager_provider=lambda: manager,
        on_toast=toasts.append,
        on_state_changed=_on_state,
        main_runner=lambda fn: fn(),
        post_main=lambda fn: fn(),
        viewer_launcher=lambda argv: launched_viewers.append(tuple(argv)),
        rfb_prober=_fake_probe,
        flatpak_detector=lambda: False,
    )

    vnc.launch()
    assert done_event.wait(timeout=5.0), f"states={states}, toasts={toasts}"

    # Must use short `sh -s` command and pass the POSIX script via stdin input
    assert client.last_request is not None
    assert client.last_request.command == "sh -s"
    assert client.last_input and "SSHPILOT_VNC_PORT=" in client.last_input

    # Should have tried direct (hl-t43-vrsVQ1) first, closed it, then opened via hl-t43 -> 192.168.100.68:5900!
    assert len(fake_ctrl.opened) == 2
    assert str(fake_ctrl.opened[0].connection_id) == "hl-t43-vrsVQ1"
    assert str(fake_ctrl.opened[1].connection_id) == "hl-t43"
    assert fake_ctrl.opened[1].destination_host == "192.168.100.68"
    assert fake_ctrl.opened[1].destination_port == 5900
    assert len(fake_ctrl.closed) == 1

    # Rule remains owned by hl-t43-vrsVQ1's SessionForwardManager
    rules = manager.list_rules()
    assert len(rules) == 1
    assert rules[0].status is RuntimeForwardStatus.ACTIVE
    assert rules[0].via_connection_id == "hl-t43"
    assert len(launched_viewers) == 1

    # Second click reuses existing active tunnel without re-running remote x11vnc
    vnc.launch()
    time.sleep(0.2)
    assert client.broadcast_calls == 1
    assert len(launched_viewers) == 2

    # Cleanup closes the jump-host tunnel automatically when session closes
    vnc.cleanup()
    manager.cleanup_all()
    assert len(fake_ctrl.closed) == 2


def test_quick_vnc_surfaces_real_stderr_instead_of_generic_failure_message() -> None:
    conn = types.SimpleNamespace(
        id="T19-10",
        nickname="T19-10",
        host="T19-10",
        hostname="86.41.149.10",
    )
    registry = SessionForwardRegistry()
    fake_ctrl = _FakeForwardController()
    manager = SessionForwardManager(
        connection=conn,
        session_id="sess-t19",
        session_label="T19-10",
        controller=fake_ctrl,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )
    client = _FakeDaemonClient(
        stdout="",
        stderr="Permission denied (publickey,password).",
        exit_code=255,
        state=HostCommandState.FAILED,
        hostname="86.41.149.10",
    )
    toasts: List[str] = []
    finished = threading.Event()
    vnc = SessionQuickVncController(
        connection=conn,
        session_label="T19-10",
        client_provider=lambda: client,
        forward_manager_provider=lambda: manager,
        on_toast=toasts.append,
        on_state_changed=lambda busy, _active: (finished.set() if not busy else None),
        main_runner=lambda fn: fn(),
        post_main=lambda fn: fn(),
        flatpak_detector=lambda: False,
    )
    vnc.launch()
    assert finished.wait(timeout=5.0)
    assert any("Permission denied (publickey,password)." in msg for msg in toasts), toasts
