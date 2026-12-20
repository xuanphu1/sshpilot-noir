"""Real GTK4/Libadwaita GUI contract tests for the Tabby-style Session Tools:
- SessionToolbar (5 icons, disconnected sensitivity, active badges)
- SessionToolsContainer (independent collapse & vertical split)
- SessionPortForwardingPanel & RuntimeForwardDialog (defaults, conflict UI, cards)
- SessionFileTransferPanel (remote browse, mkdir/rename/delete, recursive upload/download,
  progress/remaining bytes, individual cancel, failure & retry, cleanup)

Run with: ``SSHPILOT_GUI_TESTS=1 pytest tests/gui/test_session_tools_gui.py``
"""

from __future__ import annotations

import hashlib
import os
import types
from concurrent.futures import Future
from datetime import datetime, timezone
from typing import List, Tuple

import gi
import pytest

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, GLib, GObject, Gtk

from sshpilot.api.models.common import ForwardId
from sshpilot.api.models.operations import (
    ForwardState,
    ForwardSummary,
    OpenForwardRequest,
)
from sshpilot.api.models.transfers import TransferDirection
from sshpilot.core.forwards.runtime_rules import (
    DEFAULT_LOCAL_BIND_HOST,
    RuntimeForwardStatus,
)
from sshpilot.core.transfers.queue_model import SessionTransferStatus
from sshpilot.daemon_sftp_backend import TransferBatchResult
from sshpilot.file_manager.common import FileEntry
from sshpilot.file_manager.transfer_progress import progress_key_for_future
from sshpilot.main import load_resources
from sshpilot.session_file_transfer_panel import SessionFileTransferPanel
from sshpilot.session_forward_panel import (
    RuntimeForwardDialog,
    SessionPortForwardingPanel,
)
from sshpilot.session_forwards import SessionForwardManager, SessionForwardRegistry
from sshpilot.session_toolbar import SessionToolbar
from sshpilot.session_tools_panel import SessionToolsContainer

pytestmark = pytest.mark.skipif(
    os.environ.get("SSHPILOT_GUI_TESTS") != "1",
    reason="Real GTK4 GUI test (run with SSHPILOT_GUI_TESTS=1)",
)


@pytest.fixture(scope="module", autouse=True)
def _init_gtk():
    Gtk.init()
    Adw.init()
    load_resources()


def _pump_glib(iterations: int = 25) -> None:
    ctx = GLib.MainContext.default()
    for _ in range(iterations):
        while ctx.pending():
            ctx.iteration(False)


class _FakeForwardController:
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
        fid = ForwardId(f"forward-gui-{self._seq}")
        self.opened.append((fid, request))
        self._callbacks[fid] = (on_state_changed, on_closed, on_error)
        now = datetime.now(timezone.utc)
        summary = ForwardSummary(
            id=fid,
            connection_id=request.connection_id,
            type=request.type,
            state=ForwardState.ACTIVE if self.auto_activate else ForwardState.STARTING,
            bind_host=request.bind_host,
            bind_port=request.bind_port,
            destination_host=request.destination_host,
            destination_port=request.destination_port,
            created_at=now,
            active_at=now if self.auto_activate else None,
        )
        self._summaries[fid] = summary
        if on_state_changed:
            on_state_changed(summary)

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
            cb = self._callbacks.get(forward_id)
            if cb and cb[1]:
                cb[1](closed)
        if on_success:
            on_success(None)


class _FakeSftpManager(GObject.GObject):
    __gsignals__ = {
        "connected": (GObject.SignalFlags.RUN_FIRST, None, ()),
        "connection-error": (GObject.SignalFlags.RUN_FIRST, None, (str,)),
        "directory-loaded": (GObject.SignalFlags.RUN_FIRST, None, (str, object)),
        "operation-error": (GObject.SignalFlags.RUN_FIRST, None, (str,)),
        "progress-bytes": (GObject.SignalFlags.RUN_FIRST, None, (object, object, object)),
        "progress-items": (GObject.SignalFlags.RUN_FIRST, None, (object, object, object)),
    }

    def __init__(self) -> None:
        super().__init__()
        self.connected = False
        self.closed = False
        self.mkdir_calls: List[str] = []
        self.rename_calls: List[Tuple[str, str]] = []
        self.remove_calls: List[Tuple[str, bool]] = []
        self.batches: List[Tuple[TransferDirection, list, Future]] = []
        self.remote_entries = {
            "/srv/app": [
                FileEntry(name="releases", is_dir=True, size=0, modified=0.0),
                FileEntry(name="binary.tar.gz", is_dir=False, size=1048576, modified=0.0),
            ],
        }

    def connect_to_server(self, password=None) -> None:
        self.connected = True
        self.emit("connected")

    def listdir(self, path: str) -> None:
        self.emit("directory-loaded", path, list(self.remote_entries.get(path, [])))

    def mkdir(self, path: str) -> Future:
        self.mkdir_calls.append(path)
        fut: Future = Future()
        fut.set_result(None)
        return fut

    def rename(self, source: str, target: str) -> Future:
        self.rename_calls.append((source, target))
        fut: Future = Future()
        fut.set_result(None)
        return fut

    def remove(self, path: str, *, recursive: bool = False) -> Future:
        self.remove_calls.append((path, recursive))
        fut: Future = Future()
        fut.set_result(None)
        return fut

    def remove_many(self, items) -> Future:
        for p, is_dir in items:
            self.remove_calls.append((p, is_dir))
        fut: Future = Future()
        fut.set_result(None)
        return fut

    def transfer_batch(self, direction: TransferDirection, items) -> Future:
        fut: Future = Future()
        self.batches.append((direction, list(items), fut))
        return fut

    def close(self) -> None:
        self.closed = True


def test_session_toolbar_buttons_and_connection_sensitivity():
    toolbar = SessionToolbar(session_label="hl-t34-vrsVQ1")

    assert toolbar.is_connected() is False
    assert toolbar.upload_file_button.get_sensitive() is False
    assert toolbar.upload_folder_button.get_sensitive() is False
    assert toolbar.file_transfer_button.get_sensitive() is False
    assert toolbar.port_forwarding_button.get_sensitive() is False
    assert toolbar.connection_settings_button.get_sensitive() is True

    toolbar.set_connected(True)
    assert toolbar.is_connected() is True
    assert toolbar.upload_file_button.get_sensitive() is True
    assert toolbar.upload_folder_button.get_sensitive() is True
    assert toolbar.file_transfer_button.get_sensitive() is True
    assert toolbar.port_forwarding_button.get_sensitive() is True
    assert toolbar.quick_vnc_button.get_sensitive() is True

    events: List[tuple] = []
    toolbar.connect("upload-file-requested", lambda _t: events.append(("upload-file",)))
    toolbar.connect("upload-folder-requested", lambda _t: events.append(("upload-folder",)))
    toolbar.connect("file-transfer-toggled", lambda _t, v: events.append(("ft", v)))
    toolbar.connect("port-forwarding-toggled", lambda _t, v: events.append(("pf", v)))
    toolbar.connect("quick-vnc-requested", lambda _t: events.append(("quick-vnc",)))
    toolbar.connect("connection-settings-requested", lambda _t: events.append(("settings",)))

    toolbar.upload_file_button.emit("clicked")
    toolbar.upload_folder_button.emit("clicked")
    toolbar.file_transfer_button.set_active(True)
    toolbar.port_forwarding_button.set_active(True)
    toolbar.quick_vnc_button.emit("clicked")
    toolbar.connection_settings_button.emit("clicked")

    assert events == [
        ("upload-file",),
        ("upload-folder",),
        ("ft", True),
        ("pf", True),
        ("quick-vnc",),
        ("settings",),
    ]

    toolbar.set_quick_vnc_state(busy=True, active=False)
    assert toolbar.quick_vnc_button.has_css_class("session-tools-vnc-busy") is True
    toolbar.set_quick_vnc_state(busy=False, active=True)
    assert toolbar.quick_vnc_button.has_css_class("session-tools-vnc-active") is True
    toolbar.set_quick_vnc_state(busy=False, active=False)
    assert toolbar.quick_vnc_button.has_css_class("session-tools-vnc-active") is False

    toolbar.set_active_forward_count(2)
    toolbar.set_active_transfer_count(1)
    assert toolbar._forward_badge.get_visible() is True
    assert toolbar._forward_badge.get_text() == "2"
    assert toolbar._transfer_badge.get_visible() is True
    assert toolbar._transfer_badge.get_text() == "1"

    toolbar.set_connected(False, state_name="disconnected")
    assert toolbar.upload_file_button.get_sensitive() is False
    assert toolbar.upload_folder_button.get_sensitive() is False
    assert toolbar.file_transfer_button.get_sensitive() is False
    assert toolbar.port_forwarding_button.get_sensitive() is False
    assert toolbar.quick_vnc_button.get_sensitive() is False


def test_session_tools_container_independent_collapse_and_split():
    container = SessionToolsContainer()
    ft_box = Gtk.Box()
    pf_box = Gtk.Box()
    container.set_file_transfer_widget(ft_box)
    container.set_port_forwarding_widget(pf_box)

    vis_changes: List[bool] = []
    section_changes: List[tuple] = []
    container.connect("visibility-changed", lambda _c, v: vis_changes.append(v))
    container.connect("section-toggled", lambda _c, s, v: section_changes.append((s, v)))

    assert container.has_visible_section() is False

    container.set_file_transfer_visible(True)
    assert container.has_visible_section() is True
    assert container.is_file_transfer_visible() is True
    assert container.is_port_forwarding_visible() is False
    assert container._split_paned is None

    container.set_port_forwarding_visible(True)
    assert container.is_file_transfer_visible() is True
    assert container.is_port_forwarding_visible() is True
    assert isinstance(container._split_paned, Gtk.Paned)

    container.set_file_transfer_visible(False)
    assert container.is_file_transfer_visible() is False
    assert container.is_port_forwarding_visible() is True
    assert container._split_paned is None

    container.set_port_forwarding_visible(False)
    assert container.has_visible_section() is False
    assert vis_changes == [True, False]
    assert section_changes == [
        ("file_transfer", True),
        ("port_forwarding", True),
        ("file_transfer", False),
        ("port_forwarding", False),
    ]


def test_port_forwarding_dialog_defaults_and_panel_cards():
    controller = _FakeForwardController(auto_activate=True)
    registry = SessionForwardRegistry()
    conn = types.SimpleNamespace(
        id="hl-t34-vrsVQ1",
        nickname="hl-t34-vrsVQ1",
        hostname="192.168.100.68",
        username="ssr",
        port=22,
        protocol="ssh",
    )
    manager = SessionForwardManager(
        connection=conn,
        session_id="sess-ui-1",
        session_label="hl-t34-vrsVQ1",
        controller=controller,
        registry=registry,
        port_probe=lambda _h, _p: None,
    )

    counts: List[int] = []
    panel = SessionPortForwardingPanel(
        manager=manager,
        on_active_count_changed=lambda n: counts.append(n),
    )
    assert panel._stack.get_visible_child_name() == "empty"

    dialog = RuntimeForwardDialog(manager=manager)
    assert dialog._bind_host_row.get_text() == DEFAULT_LOCAL_BIND_HOST
    assert dialog._exposure_warning.get_visible() is False
    assert dialog._dest_host_row.get_visible() is True

    dialog._bind_host_row.set_text("0.0.0.0")
    assert dialog._exposure_warning.get_visible() is True

    dialog._type_row.set_selected(2)
    assert dialog._dest_host_row.get_visible() is False
    assert dialog._dest_port_row.get_visible() is False

    dialog._type_row.set_selected(0)
    dialog._bind_host_row.set_text("127.0.0.1")
    dialog._bind_port_row.set_text("5900")
    dialog._dest_host_row.set_text("localhost")
    dialog._dest_port_row.set_text("5905")
    dialog._description_row.set_text("VNC Display :5")
    dialog._on_submit_clicked()

    assert panel._stack.get_visible_child_name() == "list"
    assert len(manager.list_rules()) == 1
    assert manager.list_rules()[0].status is RuntimeForwardStatus.ACTIVE
    assert counts[-1] == 1
    dialog.destroy()


def test_session_file_transfer_panel_upload_download_cancel_retry_and_fs_ops(tmp_path):
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        "Host hl-t34-vrsVQ1\n    HostName 192.168.100.68\n    User ssr\n    ProxyJump hl-t34\n",
        encoding="utf-8",
    )
    cfg_hash_before = hashlib.sha256(cfg.read_bytes()).hexdigest()

    local_file = tmp_path / "upload.txt"
    local_file.write_text("payload", encoding="utf-8")
    local_dir = tmp_path / "assets"
    local_dir.mkdir()
    (local_dir / "logo.png").write_bytes(b"\x89PNG")

    fake_sftp = _FakeSftpManager()
    terminal_stub = types.SimpleNamespace(
        get_reliable_remote_directory=lambda: "/srv/app",
        open_session_file_transfer_panel=lambda: None,
    )
    conn_stub = types.SimpleNamespace(
        id="hl-t34-vrsVQ1",
        nickname="hl-t34-vrsVQ1",
        hostname="192.168.100.68",
        username="ssr",
        port=22,
        protocol="ssh",
    )

    panel = SessionFileTransferPanel(
        terminal=terminal_stub,
        connection=conn_stub,
        sftp_manager_factory=lambda: fake_sftp,
    )

    panel.ensure_connected()
    assert fake_sftp.connected is True
    assert panel.current_remote_directory == "/srv/app"

    panel._create_remote_directory("new_dir")
    assert fake_sftp.mkdir_calls == ["/srv/app/new_dir"]
    panel._rename_remote_item("/srv/app/binary.tar.gz", "binary-v2.tar.gz")
    assert fake_sftp.rename_calls == [("/srv/app/binary.tar.gz", "/srv/app/binary-v2.tar.gz")]
    panel._delete_remote_items([("/srv/app/releases", True)])
    assert fake_sftp.remove_calls == [("/srv/app/releases", True)]

    panel.start_upload_paths([str(local_file), str(local_dir)])
    assert len(fake_sftp.batches) == 1
    direction, items, fut1 = fake_sftp.batches[0]
    assert direction is TransferDirection.UPLOAD
    assert (str(local_file), "/srv/app/upload.txt", False) in items
    assert (str(local_dir), "/srv/app/assets", True) in items

    pkey1 = progress_key_for_future(fut1)
    fake_sftp.emit("progress-bytes", 256, 1024, pkey1)
    rec1 = panel.list_transfers()[0]
    assert rec1.bytes_done == 256
    assert rec1.bytes_total == 1024
    assert rec1.remaining_bytes == 768

    panel.start_download_entries([("/srv/app/releases", True)], str(tmp_path))
    assert len(fake_sftp.batches) == 2
    dir2, items2, fut2 = fake_sftp.batches[1]
    assert dir2 is TransferDirection.DOWNLOAD
    assert items2[0][2] is True

    tid1 = rec1.transfer_id
    panel.cancel_transfer(tid1)
    assert fut1.cancelled() is True
    assert fut2.cancelled() is False

    tid2 = panel.list_transfers()[0].transfer_id
    fut2.set_result(
        TransferBatchResult(
            items_total=1,
            items_done=0,
            failures={},
            cancelled=False,
            error="Connection interrupted",
        )
    )
    _pump_glib()
    failed_rec = [r for r in panel.list_transfers() if r.transfer_id == tid2][0]
    assert failed_rec.status is SessionTransferStatus.FAILED
    assert "Connection interrupted" in failed_rec.error_message

    panel.retry_transfer(tid2)
    assert len(fake_sftp.batches) == 3
    _dir3, items3, fut3 = fake_sftp.batches[2]
    assert items3 == items2
    fut3.set_result(TransferBatchResult(items_total=1, items_done=1))
    _pump_glib()
    done_rec = [r for r in panel.list_transfers() if r.transfer_id == tid2][0]
    assert done_rec.status is SessionTransferStatus.COMPLETED

    panel.cleanup()
    assert fake_sftp.closed is True
    assert hashlib.sha256(cfg.read_bytes()).hexdigest() == cfg_hash_before


def test_first_upload_coalesces_async_sftp_connect_and_waits_for_ready(tmp_path):
    """Regression test: first upload before SFTP is connected must not open two
    competing SFTP services or fail with 'The SFTP service is not ready'."""
    local_file = tmp_path / "x11vnc.deb"
    local_file.write_bytes(b"deb-payload")

    class _StrictAsyncSftpManager(_FakeSftpManager):
        def is_connected(self) -> bool:
            return bool(self.connected and not self.closed)

        def connect_to_server(self, password=None) -> None:
            # Stay in 'opening' state until finish_connect() fires.
            self.connected = False

        def finish_connect(self) -> None:
            self.connected = True
            self.emit("connected")

        def listdir(self, path: str) -> None:
            if not self.is_connected():
                raise OSError("The SFTP service is not ready")
            super().listdir(path)

        def transfer_batch(self, direction: TransferDirection, items) -> Future:
            if not self.is_connected():
                fut: Future = Future()
                fut.set_exception(OSError("The SFTP service is not ready"))
                return fut
            return super().transfer_batch(direction, items)

    created_managers: List[_StrictAsyncSftpManager] = []
    unlock_callbacks: List[object] = []

    class _FakeMainWindow(Gtk.Window):
        def __init__(self) -> None:
            super().__init__()
            self.terminal_manager = types.SimpleNamespace(
                _maybe_unlock_secrets_then=self._defer_unlock
            )

        def _defer_unlock(self, retry) -> bool:
            unlock_callbacks.append(retry)
            return True

    fake_win = _FakeMainWindow()
    panel_holder: dict = {}

    terminal_stub = types.SimpleNamespace(
        get_reliable_remote_directory=lambda: None,
        open_session_file_transfer_panel=lambda: panel_holder["panel"].ensure_connected(),
    )
    conn_stub = types.SimpleNamespace(
        id="hl-t52",
        nickname="hl-t52",
        hostname="hl.t52.c4i.vn",
        username="vq2",
        port=22,
        protocol="ssh",
    )

    def _factory():
        mgr = _StrictAsyncSftpManager()
        created_managers.append(mgr)
        return mgr

    panel = SessionFileTransferPanel(
        terminal=terminal_stub,
        connection=conn_stub,
        main_window_provider=lambda: fake_win,
        sftp_manager_factory=_factory,
    )
    panel_holder["panel"] = panel

    # Trigger first upload directly (opens panel + submits transfer in one tick).
    panel.start_upload_paths([str(local_file)], explicit_remote_dir="~")

    # Back-to-back ensure_connected() calls must coalesce into ONE unlock/open.
    assert len(unlock_callbacks) == 1
    assert len(created_managers) == 0
    recs = panel.list_transfers()
    assert len(recs) == 1
    assert recs[0].status is SessionTransferStatus.QUEUED

    # Unlock check completes -> opens exactly one SFTP manager, still opening.
    for cb in list(unlock_callbacks):
        cb()
    assert len(created_managers) == 1
    assert created_managers[0].is_connected() is False
    assert len(created_managers[0].batches) == 0
    assert panel.list_transfers()[0].status is SessionTransferStatus.QUEUED

    # Once SFTP reaches READY, the queued upload starts automatically without failing.
    created_managers[0].finish_connect()
    _pump_glib()
    assert len(created_managers[0].batches) == 1
    direction, items, fut = created_managers[0].batches[0]
    assert direction is TransferDirection.UPLOAD
    assert items == [(str(local_file), "~/x11vnc.deb", False)]
    assert panel.list_transfers()[0].status is SessionTransferStatus.RUNNING

    fut.set_result(TransferBatchResult(items_total=1, items_done=1))
    _pump_glib()
    assert panel.list_transfers()[0].status is SessionTransferStatus.COMPLETED

    # Also verify queued transfer fails cleanly if SFTP connection fails.
    panel.ensure_connected(force=True)
    assert len(unlock_callbacks) == 2
    unlock_callbacks[-1]()
    assert len(created_managers) == 2
    panel.start_upload_paths([str(local_file)], explicit_remote_dir="~")
    assert panel.list_transfers()[0].status is SessionTransferStatus.QUEUED
    created_managers[1].emit("connection-error", "Auth refused")
    _pump_glib()
    assert panel.list_transfers()[0].status is SessionTransferStatus.FAILED
    assert "Auth refused" in panel.list_transfers()[0].error_message

    panel.cleanup()
    fake_win.destroy()


def test_jump_route_switcher_button_modes_and_quick_swap():
    from sshpilot.core.ssh.jump_route import JUMP_ROUTE_SETTING_KEY, JumpRouteMode
    from sshpilot.jump_route_switcher import JumpRouteSwitcherButton

    store: dict = {}

    class _FakeConfig:
        def get_setting(self, key, default=None):
            return store.get(key, default)

        def set_setting(self, key, value):
            store[key] = value

    conns = [
        types.SimpleNamespace(
            id="vq-50", nickname="vq-50", host="vq-50", hostname="86.38.200.50",
            port=31999, protocol="ssh", data={"proxy_jump": ["llq176"]},
        ),
        types.SimpleNamespace(
            id="qcvq1m", nickname="qcvq1m", host="qcvq1m", hostname="86.38.200.50",
            port=31999, protocol="ssh", data={"proxy_jump": ["vht"]},
        ),
    ]
    toasts: List[str] = []
    btn = JumpRouteSwitcherButton(
        config=_FakeConfig(),
        connections_provider=lambda: conns,
        on_toast=toasts.append,
    )
    assert btn._button_label.get_text() == "Route"

    # Clicking Force Backup while entries are empty must keep the error visible
    # (not silently erase it while reverting the radio button).
    btn._mode_buttons[JumpRouteMode.BACKUP].set_active(True)
    assert btn._error_label.get_visible() is True
    assert btn._mode_buttons[JumpRouteMode.OFF].get_active() is True

    # Showing popover auto-prefills vq-50 / qcvq1m when both exist in SSH config.
    btn._on_popover_shown(None)
    assert btn._primary_entry.get_text() == "vq-50"
    assert btn._backup_entry.get_text() == "qcvq1m"
    assert btn._swap_btn.get_sensitive() is True

    btn._mode_buttons[JumpRouteMode.AUTO].set_active(True)
    assert store[JUMP_ROUTE_SETTING_KEY]["mode"] == "auto"
    assert store[JUMP_ROUTE_SETTING_KEY]["primary"] == "vq-50"
    assert store[JUMP_ROUTE_SETTING_KEY]["backup"] == "qcvq1m"
    assert "vq-50" in btn._button_label.get_text()

    # Quick-swap toggles to Force Backup, then back to Force Primary.
    btn._on_quick_swap_clicked(None)
    assert store[JUMP_ROUTE_SETTING_KEY]["mode"] == "backup"
    assert btn._button_label.get_text() == "Via: qcvq1m"

    btn._on_quick_swap_clicked(None)
    assert store[JUMP_ROUTE_SETTING_KEY]["mode"] == "primary"
    assert btn._button_label.get_text() == "Via: vq-50"
    assert len(toasts) == 3


def test_pyte_view_ctrl_shift_v_pastes_and_uses_mime_fallback():
    from gi.repository import Gdk
    from sshpilot.terminal_backend_pyte import PyteTerminalView

    view = PyteTerminalView("pyte")
    sent: List[bytes] = []
    view.connect(
        "commit",
        lambda _v, data, _length: sent.append(
            data if isinstance(data, bytes) else str(data).encode("utf-8")
        ),
    )

    class _FakeBytes:
        def __init__(self, data: bytes) -> None:
            self._data = data

        def get_data(self) -> bytes:
            return self._data

    class _FakeStream:
        def __init__(self, payload: bytes) -> None:
            self._chunks = [payload, b""]

        def read_bytes(self, _size, _cancellable):
            return _FakeBytes(self._chunks.pop(0))

        def close(self, _cancellable):
            return True

    class _FakeClipboard:
        def read_text_async(self, _cancellable, callback):
            callback(self, None)

        def read_text_finish(self, _result):
            raise GLib.Error("text/plain conversion failed")

        def read_async(self, mime_types, _prio, _cancellable, callback):
            assert "text/plain;charset=utf-8" in mime_types
            callback(self, None)

        def read_finish(self, _result):
            return _FakeStream(b"echo hello-from-browser\n"), "text/plain;charset=utf-8"

    view.get_clipboard = lambda: _FakeClipboard()  # type: ignore[method-assign]

    # Ctrl+Shift+V must trigger paste (NOT send raw 0x16 Ctrl+V byte).
    handled = view._on_key_pressed(
        None,
        Gdk.KEY_V,
        0,
        Gdk.ModifierType.CONTROL_MASK | Gdk.ModifierType.SHIFT_MASK,
    )
    assert handled is True
    assert sent == [b"echo hello-from-browser\r"]
