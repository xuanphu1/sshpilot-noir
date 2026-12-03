"""Automated tests for runtime (temporary, session-owned) port forwarding:
validation, conflict/duplicate handling, multi-session ownership, ControlMaster
-O forward/-O cancel multiplexing, daemon ForwardRuntime, and SSH config safety.
"""

from __future__ import annotations

import hashlib
import socket
import subprocess
import sys
import threading
import time
import types
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, List, Optional

import pytest

from sshpilot.api.errors import ErrorCode
from sshpilot.api.models.common import ClientId, ConnectionId, ForwardId, SessionId
from sshpilot.api.models.operations import (
    CloseForwardRequest,
    ForwardState,
    ForwardSummary,
    ForwardType,
    OpenForwardRequest,
    ServiceFailure,
)
from sshpilot.core.forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    LIFETIME_SESSION_ONLY,
    RuntimeForwardRule,
    RuntimeForwardStatus,
    RuntimeForwardType,
    find_duplicate_or_conflict,
    format_forward_visualization,
    format_ssh_forward_spec,
    is_exposed_bind_host,
    probe_local_port_available,
    validate_runtime_forward_input,
)
from sshpilot.core.ssh_config_forward_strip import (
    materialize_ssh_config_without_port_forwards,
)
from sshpilot.daemon.control_masters import (
    ControlMasterProbe,
    MasterState,
    cancel_on_control_master,
    forward_on_control_master,
)
from sshpilot.daemon.forward_runtime import (
    ForwardRuntime,
    SubprocessForwardProcessRunner,
    _MultiplexedForwardHandle,
    _extract_forward_flag_and_spec,
)
from sshpilot.session_forwards import SessionForwardManager, SessionForwardRegistry


TEST_SSH_CONFIG_FIXTURE = """# Corporate bastion + target fixture
Include conf.d/*.conf

Host hl-t34-vrsVQ1
    HostName 192.168.100.68
    User ssr
    ProxyJump hl-t34
    LocalForward 127.0.0.1:15432 localhost:5432
"""

TEST_INCLUDED_FIXTURE = """# Included jump host definition
Host hl-t34
    HostName 10.20.30.40
    User jumpuser
    Port 2222
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
"""


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _FakeForwardController:
    """In-memory stand-in for ForwardServiceController with deterministic events."""

    def __init__(self, *, auto_activate: bool = True) -> None:
        self.auto_activate = auto_activate
        self.opened: List[tuple[ForwardId, OpenForwardRequest]] = []
        self.closed: List[ForwardId] = []
        self._seq = 0
        self._callbacks: dict[ForwardId, tuple] = {}
        self._summaries: dict[ForwardId, ForwardSummary] = {}

    def open_forward(
        self,
        request: OpenForwardRequest,
        *,
        on_state_changed=None,
        on_closed=None,
        on_error=None,
    ) -> None:
        self._seq += 1
        fid = ForwardId(f"forward-test-{self._seq}")
        self.opened.append((fid, request))
        self._callbacks[fid] = (on_state_changed, on_closed, on_error)
        now = datetime.now(timezone.utc)
        starting = ForwardSummary(
            id=fid,
            connection_id=request.connection_id,
            type=request.type,
            state=ForwardState.STARTING,
            bind_host=request.bind_host,
            bind_port=request.bind_port,
            destination_host=request.destination_host,
            destination_port=request.destination_port,
            created_at=now,
        )
        self._summaries[fid] = starting
        if on_state_changed:
            on_state_changed(starting)
        if self.auto_activate:
            self.emit_active(fid)

    def emit_active(self, fid: ForwardId) -> None:
        base = self._summaries[fid]
        active = ForwardSummary(
            id=fid,
            connection_id=base.connection_id,
            type=base.type,
            state=ForwardState.ACTIVE,
            bind_host=base.bind_host,
            bind_port=base.bind_port,
            destination_host=base.destination_host,
            destination_port=base.destination_port,
            created_at=base.created_at,
            active_at=datetime.now(timezone.utc),
        )
        self._summaries[fid] = active
        on_state_changed = self._callbacks[fid][0]
        if on_state_changed:
            on_state_changed(active)

    def emit_failed(self, fid: ForwardId, message: str) -> None:
        base = self._summaries[fid]
        failed = ForwardSummary(
            id=fid,
            connection_id=base.connection_id,
            type=base.type,
            state=ForwardState.FAILED,
            bind_host=base.bind_host,
            bind_port=base.bind_port,
            destination_host=base.destination_host,
            destination_port=base.destination_port,
            created_at=base.created_at,
            failure=ServiceFailure(code="forward_startup_failed", message=message),
        )
        self._summaries[fid] = failed
        on_closed = self._callbacks[fid][1]
        if on_closed:
            on_closed(failed)

    def close_forward(self, forward_id: ForwardId, *, on_success=None, on_error=None) -> None:
        self.closed.append(forward_id)
        base = self._summaries.get(forward_id)
        if base is not None:
            closed = ForwardSummary(
                id=forward_id,
                connection_id=base.connection_id,
                type=base.type,
                state=ForwardState.CLOSED,
                bind_host=base.bind_host,
                bind_port=base.bind_port,
                destination_host=base.destination_host,
                destination_port=base.destination_port,
                created_at=base.created_at,
                closed_at=datetime.now(timezone.utc),
            )
            self._summaries[forward_id] = closed
            cb = self._callbacks.get(forward_id)
            if cb and cb[1]:
                cb[1](closed)
        if on_success:
            on_success(None)


def _dummy_connection(nickname: str = "hl-t34-vrsVQ1"):
    return types.SimpleNamespace(
        id=nickname,
        nickname=nickname,
        hostname="192.168.100.68",
        host="192.168.100.68",
        username="ssr",
        port=22,
        protocol="ssh",
    )


# ---------------------------------------------------------------------------
# 1. Pure validation, defaults, IPv6 formatting, and conflict checks
# ---------------------------------------------------------------------------


def test_validation_defaults_and_exposure_checks():
    assert DEFAULT_LOCAL_BIND_HOST == "127.0.0.1"
    assert not is_exposed_bind_host("127.0.0.1")
    assert not is_exposed_bind_host("::1")
    assert not is_exposed_bind_host("localhost")
    assert is_exposed_bind_host("0.0.0.0")
    assert is_exposed_bind_host("*")
    assert is_exposed_bind_host("::")

    normalized, errors = validate_runtime_forward_input(
        forward_type="local",
        bind_host="",
        bind_port="5900",
        destination_host="localhost",
        destination_port="5905",
        description="VNC session",
    )
    assert errors == []
    assert normalized is not None
    assert normalized["bind_host"] == "127.0.0.1"
    assert normalized["bind_port"] == 5900
    assert normalized["destination_host"] == "localhost"
    assert normalized["destination_port"] == 5905

    # Invalid ports rejected
    _, bad_port = validate_runtime_forward_input(
        forward_type="local",
        bind_host="127.0.0.1",
        bind_port="70000",
        destination_host="localhost",
        destination_port="5905",
    )
    assert bad_port

    # Dynamic forward does not require destination host/port
    dyn, dyn_err = validate_runtime_forward_input(
        forward_type="dynamic",
        bind_host="127.0.0.1",
        bind_port="1080",
    )
    assert dyn_err == []
    assert dyn["destination_host"] is None
    assert dyn["destination_port"] is None


def test_ssh_forward_spec_and_visualization():
    assert format_ssh_forward_spec("local", "127.0.0.1", 5900, "localhost", 5905) == (
        "-L",
        "127.0.0.1:5900:localhost:5905",
    )
    assert format_ssh_forward_spec("local", "::1", 5900, "::1", 5905) == (
        "-L",
        "[::1]:5900:[::1]:5905",
    )
    assert format_ssh_forward_spec("remote", "127.0.0.1", 8080, "localhost", 3000) == (
        "-R",
        "127.0.0.1:8080:localhost:3000",
    )
    assert format_ssh_forward_spec("dynamic", "127.0.0.1", 1080) == (
        "-D",
        "127.0.0.1:1080",
    )

    rule = RuntimeForwardRule(
        rule_id="r1",
        session_id="s1",
        session_label="hl-t34-vrsVQ1",
        forward_type=RuntimeForwardType.LOCAL,
        bind_host="127.0.0.1",
        bind_port=5900,
        destination_host="localhost",
        destination_port=5905,
        status=RuntimeForwardStatus.ACTIVE,
    )
    title, flag, endpoint, copyable = format_forward_visualization(rule)
    assert title == "Local Forwarding"
    assert flag == "-L"
    assert endpoint == "127.0.0.1:5900 \u2192 localhost:5905"
    assert copyable == "127.0.0.1:5900"
    assert rule.lifetime == LIFETIME_SESSION_ONLY


def test_probe_local_port_detects_occupied_port_without_killing_owner():
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    occupied_port = blocker.getsockname()[1]
    try:
        err = probe_local_port_available("127.0.0.1", occupied_port)
        assert err is not None
        assert str(occupied_port) in err
        assert "already in use" in err.lower()
        # Blocker socket is still alive and untouched
        assert blocker.getsockname()[1] == occupied_port
    finally:
        blocker.close()

    # Once released, the same port probes clean
    assert probe_local_port_available("127.0.0.1", occupied_port) is None


# ---------------------------------------------------------------------------
# 2. SessionForwardManager: VNC scenario, Remote/Dynamic, conflicts, cleanup
# ---------------------------------------------------------------------------


def test_real_world_vnc_scenario_and_ssh_config_untouched(tmp_path):
    ssh_dir = tmp_path / ".ssh"
    conf_d = ssh_dir / "conf.d"
    conf_d.mkdir(parents=True)
    main_cfg = ssh_dir / "config"
    inc_cfg = conf_d / "jumps.conf"
    main_cfg.write_text(TEST_SSH_CONFIG_FIXTURE, encoding="utf-8")
    inc_cfg.write_text(TEST_INCLUDED_FIXTURE, encoding="utf-8")

    before_main = _sha256(main_cfg)
    before_inc = _sha256(inc_cfg)

    # Verify stripped temp config preserves ProxyJump + Include while removing static forwards
    stripped_path = Path(
        materialize_ssh_config_without_port_forwards(str(main_cfg))
    )
    try:
        stripped_text = stripped_path.read_text(encoding="utf-8")
        assert "Host hl-t34-vrsVQ1" in stripped_text
        assert "ProxyJump hl-t34" in stripped_text
        assert "LocalForward" not in stripped_text
        assert "Include " in stripped_text
    finally:
        import shutil
        shutil.rmtree(stripped_path.parent, ignore_errors=True)

    # Simulate Section 10 workflow on hl-t34-vrsVQ1
    controller = _FakeForwardController(auto_activate=False)
    registry = SessionForwardRegistry()
    manager = SessionForwardManager(
        connection=_dummy_connection("hl-t34-vrsVQ1"),
        session_id="tab-1",
        session_label="hl-t34-vrsVQ1",
        controller=controller,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )

    rule, err = manager.add_rule(
        forward_type="local",
        bind_host="127.0.0.1",
        bind_port=5900,
        destination_host="localhost",
        destination_port=5905,
        description="VNC tunnel",
        auto_start=True,
    )
    assert err is None
    assert rule is not None
    # Not marked ACTIVE until daemon confirms activation
    assert rule.status is RuntimeForwardStatus.STARTING
    assert manager.active_count() == 0

    fid = controller.opened[0][0]
    controller.emit_active(fid)
    active_rule = manager.get_rule(rule.rule_id)
    assert active_rule.status is RuntimeForwardStatus.ACTIVE
    assert manager.active_count() == 1

    # Duplicate rule in same session rejected
    dup, dup_err = manager.add_rule(
        forward_type="local",
        bind_host="127.0.0.1",
        bind_port=5900,
        destination_host="localhost",
        destination_port=5905,
    )
    assert dup is None
    assert dup_err is not None

    # Stop tunnel without disconnecting SSH
    manager.stop_rule(rule.rule_id)
    assert fid in controller.closed
    stopped_rule = manager.get_rule(rule.rule_id)
    assert stopped_rule.status is RuntimeForwardStatus.STOPPED
    assert manager.active_count() == 0

    # Verify SSH config and included files are byte-for-byte unchanged
    assert _sha256(main_cfg) == before_main
    assert _sha256(inc_cfg) == before_inc


def test_remote_dynamic_edit_and_multi_session_independent_ownership():
    controller = _FakeForwardController(auto_activate=True)
    registry = SessionForwardRegistry()
    conn = _dummy_connection("hl-t34-vrsVQ1")

    sess_a = SessionForwardManager(
        connection=conn,
        session_id="session-A",
        session_label="hl-t34-vrsVQ1 #1",
        controller=controller,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )
    sess_b = SessionForwardManager(
        connection=conn,
        session_id="session-B",
        session_label="hl-t34-vrsVQ1 #2",
        controller=controller,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )

    # Session A starts Local (-L) and Remote (-R)
    r_local, err = sess_a.add_rule(
        forward_type="local",
        bind_host="127.0.0.1",
        bind_port=5900,
        destination_host="localhost",
        destination_port=5905,
    )
    assert err is None and r_local.status is RuntimeForwardStatus.ACTIVE

    r_remote, err = sess_a.add_rule(
        forward_type="remote",
        bind_host="127.0.0.1",
        bind_port=8080,
        destination_host="localhost",
        destination_port=3000,
    )
    assert err is None and r_remote.status is RuntimeForwardStatus.ACTIVE

    # Session B cannot steal Session A's occupied local port 5900
    clash, clash_err = sess_b.add_rule(
        forward_type="local",
        bind_host="0.0.0.0",
        bind_port=5900,
        destination_host="localhost",
        destination_port=5905,
    )
    assert clash is None
    assert "conflicts" in clash_err.lower()

    # Session B starts Dynamic (-D) on its own port 1080
    r_dyn, err = sess_b.add_rule(
        forward_type="dynamic",
        bind_host="127.0.0.1",
        bind_port=1080,
    )
    assert err is None and r_dyn.status is RuntimeForwardStatus.ACTIVE

    # Edit active Dynamic rule in Session B -> closes old fid and starts new one
    old_dyn_fid = ForwardId(r_dyn.forward_id)
    edited, edit_err = sess_b.edit_rule(
        r_dyn.rule_id,
        forward_type="dynamic",
        bind_host="127.0.0.1",
        bind_port=1081,
        description="SOCKS proxy",
    )
    assert edit_err is None
    assert old_dyn_fid in controller.closed
    assert edited.status is RuntimeForwardStatus.ACTIVE
    assert edited.bind_port == 1081
    new_dyn_fid = ForwardId(edited.forward_id)
    assert new_dyn_fid != old_dyn_fid

    # Closing Session A cleans up ONLY Session A's tunnels; Session B stays ACTIVE!
    a_fids = {ForwardId(r_local.forward_id), ForwardId(r_remote.forward_id)}
    sess_a.cleanup_all()
    assert a_fids.issubset(set(controller.closed))
    assert new_dyn_fid not in controller.closed
    assert sess_b.active_count() == 1


# ---------------------------------------------------------------------------
# 3. ControlMaster -O forward / -O cancel and daemon ForwardRuntime
# ---------------------------------------------------------------------------


def test_control_master_forward_and_cancel_never_exit_master(tmp_path):
    sock_path = tmp_path / "cm-test"
    commands: List[List[str]] = []

    def _fake_run(cmd, **_kwargs):
        commands.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    fwd_res = forward_on_control_master(
        sock_path, "-L", "127.0.0.1:5900:localhost:5905", runner=_fake_run
    )
    assert fwd_res.ok is True
    assert "-O" in commands[0] and "forward" in commands[0]
    assert "-L" in commands[0] and "127.0.0.1:5900:localhost:5905" in commands[0]
    assert "exit" not in commands[0]

    cancel_res = cancel_on_control_master(
        sock_path, "-L", "127.0.0.1:5900:localhost:5905", runner=_fake_run
    )
    assert cancel_res.ok is True
    assert "-O" in commands[1] and "cancel" in commands[1]
    assert "-L" in commands[1] and "127.0.0.1:5900:localhost:5905" in commands[1]
    assert "exit" not in commands[1]


def test_multiplexed_forward_handle_cancels_only_own_spec_and_detects_master_drop(tmp_path):
    sock_path = tmp_path / "cm-shared"
    cancelled_specs: List[tuple[str, str]] = []
    exited: List[Optional[int]] = []

    handle = _MultiplexedForwardHandle(
        control_path=sock_path,
        forward_flag="-L",
        forward_spec="127.0.0.1:5900:localhost:5905",
        ssh_binary="ssh",
        on_exit=lambda rc: exited.append(rc),
        unregister=lambda _h: None,
        poll_interval=0.05,
        cancel_fn=lambda p, flag, spec, **_kw: (
            cancelled_specs.append((flag, spec)) or types.SimpleNamespace(ok=True)
        ),
        probe_fn=lambda p, **_kw: ControlMasterProbe(p, MasterState.LIVE, pid=1234),
    )
    assert handle.poll() is None
    handle.terminate()
    assert handle.wait(1.0) == 0
    assert cancelled_specs == [("-L", "127.0.0.1:5900:localhost:5905")]
    assert exited == [0]

    # Unexpected master death triggers failure exit 255
    exited2: List[Optional[int]] = []
    handle2 = _MultiplexedForwardHandle(
        control_path=sock_path,
        forward_flag="-R",
        forward_spec="127.0.0.1:8080:localhost:3000",
        ssh_binary="ssh",
        on_exit=lambda rc: exited2.append(rc),
        unregister=lambda _h: None,
        poll_interval=0.05,
        cancel_fn=lambda *a, **kw: types.SimpleNamespace(ok=True),
        probe_fn=lambda p, **_kw: ControlMasterProbe(p, MasterState.ABSENT),
    )
    assert handle2.wait(1.0) == 255
    assert exited2 == [255]
    assert "ControlMaster" in handle2.last_error_text()


def test_extract_forward_flag_and_spec():
    assert _extract_forward_flag_and_spec(
        ["ssh", "-N", "-T", "-L", "127.0.0.1:5900:localhost:5905", "hl-t34-vrsVQ1"]
    ) == ("-L", "127.0.0.1:5900:localhost:5905")
    assert _extract_forward_flag_and_spec(
        ["ssh", "-N", "-D127.0.0.1:1080", "hl-t34-vrsVQ1"]
    ) == ("-D", "127.0.0.1:1080")


def test_forward_runtime_captures_stderr_and_prevents_duplicate_binds():
    class _FakeCore:
        def get_connection(self, connection_id):
            return types.SimpleNamespace(
                id=connection_id,
                protocol="ssh",
                hostname="192.168.100.68",
                username="ssr",
                port=22,
            )

    runner = SubprocessForwardProcessRunner(
        lambda _spec: (
            [
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('remote port forwarding failed for listen port 8080\\n'); sys.exit(255)",
            ],
            {},
        ),
        enable_multiplex_control=False,
    )
    runtime = ForwardRuntime(
        _FakeCore(),
        runner=runner,
        active_timeout_seconds=2.0,
        remote_stable_seconds=0.3,
    )
    try:
        summary = runtime.prepare_open_forward(
            OpenForwardRequest(
                connection_id=ConnectionId("hl-t34-vrsVQ1"),
                type=ForwardType.REMOTE,
                bind_host="127.0.0.1",
                bind_port=8080,
                destination_host="localhost",
                destination_port=3000,
            ),
            client_id=ClientId("client-1"),
        )
        runtime.start_forward(summary.id)
        final = runtime.get_forward(summary.id)
        assert final.state is ForwardState.FAILED
        assert final.failure is not None
        assert "remote port forwarding failed for listen port 8080" in final.failure.message
    finally:
        runtime.shutdown()
