"""Headless unit tests for per-session File Transfer queue model, destination
resolution, sliding-window speed/remaining-size metrics, and recursive transfer
item construction.
"""

from __future__ import annotations

import hashlib
import os

import pytest

from sshpilot.core.transfers.queue_model import (
    SessionTransferDirection,
    SessionTransferRecord,
    SessionTransferStatus,
    TransferRateTracker,
    build_download_items,
    build_upload_items,
    describe_transfer_items,
    format_bytes,
    format_eta,
    format_speed,
    format_transfer_metrics,
    is_valid_remote_directory,
    join_remote_path,
    parent_remote_path,
    resolve_upload_destination,
)


def test_upload_destination_resolution_never_guesses_cwd():
    # Priority 1: reliable OSC 7 terminal CWD
    dest, needs_prompt = resolve_upload_destination(
        reliable_terminal_cwd="/srv/app",
        last_selected_remote_dir="/tmp",
    )
    assert dest == "/srv/app" and needs_prompt is False

    # Priority 2: last selected remote directory when terminal CWD unavailable
    dest, needs_prompt = resolve_upload_destination(
        reliable_terminal_cwd=None,
        last_selected_remote_dir="/var/uploads",
    )
    assert dest == "/var/uploads" and needs_prompt is False

    # Priority 3: neither available -> explicitly ask user
    dest, needs_prompt = resolve_upload_destination(
        reliable_terminal_cwd=None,
        last_selected_remote_dir=None,
    )
    assert dest is None and needs_prompt is True

    # Invalid / corrupted CWD strings are ignored safely
    assert is_valid_remote_directory("/home/ssr") is True
    assert is_valid_remote_directory("~/projects") is True
    assert is_valid_remote_directory("not a path") is False
    assert is_valid_remote_directory("/bad\npath") is False


def test_transfer_rate_tracker_and_metrics_formatting():
    tracker = TransferRateTracker(window_seconds=5.0, stall_seconds=10.0)
    tracker.reset(100.0)
    tracker.record(101.0, 2 * 1024 * 1024)
    tracker.record(102.0, 4 * 1024 * 1024)

    rate = tracker.rate_bps(102.0)
    assert rate == pytest.approx(2 * 1024 * 1024, rel=0.05)
    eta = tracker.eta_seconds(102.0, 4 * 1024 * 1024, 10 * 1024 * 1024)
    assert eta == pytest.approx(3.0, rel=0.05)
    assert tracker.is_stalled(102.0) is False
    assert tracker.is_stalled(113.0) is True

    rec = SessionTransferRecord(
        transfer_id="t1",
        direction=SessionTransferDirection.UPLOAD,
        items=(),
        title="bundle.tar.gz",
        destination_label="To remote: /srv/app",
        status=SessionTransferStatus.RUNNING,
        bytes_done=4 * 1024 * 1024,
        bytes_total=10 * 1024 * 1024,
        speed_bps=rate,
        eta_seconds=eta,
    )
    assert rec.remaining_bytes == 6 * 1024 * 1024
    assert rec.fraction == pytest.approx(0.4)
    text = format_transfer_metrics(rec)
    assert "4.0 MB / 10.0 MB" in text
    assert "6.0 MB left" in text
    assert "MB/s" in text
    assert format_bytes(1536) == "1.5 KB"
    assert format_speed(2048) == "2.0 KB/s"
    assert format_eta(75) == "1m 15s"


def test_build_upload_and_download_items_recursive(tmp_path):
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        "Host hl-t34-vrsVQ1\n    HostName 192.168.100.68\n    User ssr\n    ProxyJump hl-t34\n",
        encoding="utf-8",
    )
    before = hashlib.sha256(cfg.read_bytes()).hexdigest()

    f1 = tmp_path / "alpha.txt"
    f1.write_text("hello", encoding="utf-8")
    folder = tmp_path / "deploy_pkg"
    folder.mkdir()
    (folder / "nested.bin").write_bytes(b"12345")

    up_items = build_upload_items([str(f1), str(folder)], "/srv/app")
    assert len(up_items) == 2
    assert up_items[0].remote_path == "/srv/app/alpha.txt"
    assert up_items[0].is_dir is False
    assert up_items[1].remote_path == "/srv/app/deploy_pkg"
    assert up_items[1].is_dir is True
    assert describe_transfer_items(up_items) == "1 files, 1 folders"

    down_items = build_download_items(
        [("/srv/app/releases", True), ("/srv/app/binary.tar.gz", False)],
        str(tmp_path / "downloads"),
    )
    assert down_items[0].is_dir is True
    assert down_items[0].local_path.endswith(os.path.join("downloads", "releases"))
    assert down_items[1].is_dir is False

    assert join_remote_path("~", "docs") == "~/docs"
    assert join_remote_path("/", "etc") == "/etc"
    assert parent_remote_path("/srv/app/releases") == "/srv/app"
    assert parent_remote_path("~/sub") == "~"
    assert hashlib.sha256(cfg.read_bytes()).hexdigest() == before
