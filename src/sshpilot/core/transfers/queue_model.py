"""Pure GTK-free transfer queue model, throughput/remaining-size metrics,
and remote upload destination resolution policy for per-session file transfers.
"""

from __future__ import annotations

import os
import posixpath
import uuid
from collections import deque
from dataclasses import dataclass, replace
from enum import Enum
from typing import Callable, Deque, Iterable, List, Optional, Sequence, Tuple

SPEED_WINDOW_SECONDS = 5.0
STALL_THRESHOLD_SECONDS = 15.0


class SessionTransferDirection(str, Enum):
    UPLOAD = "upload"
    DOWNLOAD = "download"


class SessionTransferStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass(frozen=True)
class TransferSpecItem:
    """One local <-> remote file or recursive directory entry in a transfer job."""

    local_path: str
    remote_path: str
    is_dir: bool = False


@dataclass(frozen=True)
class SessionTransferRecord:
    """Immutable UI-facing snapshot of one session transfer job."""

    transfer_id: str
    direction: SessionTransferDirection
    items: Tuple[TransferSpecItem, ...]
    title: str
    destination_label: str
    status: SessionTransferStatus = SessionTransferStatus.QUEUED
    bytes_done: int = 0
    bytes_total: Optional[int] = None
    items_done: int = 0
    items_total: Optional[int] = None
    speed_bps: float = 0.0
    eta_seconds: Optional[float] = None
    stalled: bool = False
    error_message: str = ""

    @property
    def is_active(self) -> bool:
        return self.status in {
            SessionTransferStatus.QUEUED,
            SessionTransferStatus.RUNNING,
        }

    @property
    def is_terminal(self) -> bool:
        return self.status in {
            SessionTransferStatus.COMPLETED,
            SessionTransferStatus.CANCELLED,
            SessionTransferStatus.FAILED,
        }

    @property
    def remaining_bytes(self) -> Optional[int]:
        if self.bytes_total is None:
            return None
        return max(0, int(self.bytes_total) - max(0, int(self.bytes_done)))

    @property
    def fraction(self) -> Optional[float]:
        if self.status is SessionTransferStatus.COMPLETED:
            return 1.0
        if self.bytes_total is not None and self.bytes_total > 0:
            return max(0.0, min(1.0, self.bytes_done / self.bytes_total))
        if self.items_total is not None and self.items_total > 0:
            return max(0.0, min(1.0, self.items_done / self.items_total))
        return None

    def with_updates(self, **kwargs) -> "SessionTransferRecord":
        return replace(self, **kwargs)


def new_session_transfer_id() -> str:
    return f"sxfer-{uuid.uuid4().hex[:12]}"


class TransferRateTracker:
    """Sliding-window throughput and ETA estimator for one transfer job."""

    def __init__(
        self,
        *,
        window_seconds: float = SPEED_WINDOW_SECONDS,
        stall_seconds: float = STALL_THRESHOLD_SECONDS,
    ) -> None:
        self._window = max(0.5, float(window_seconds))
        self._stall = max(1.0, float(stall_seconds))
        self._samples: Deque[Tuple[float, int]] = deque()
        self._last_progress_at: Optional[float] = None
        self._last_bytes: int = 0

    def reset(self, now: float) -> None:
        self._samples.clear()
        self._samples.append((float(now), 0))
        self._last_progress_at = float(now)
        self._last_bytes = 0

    def record(self, now: float, bytes_done: int) -> None:
        t = float(now)
        b = max(0, int(bytes_done))
        if not self._samples:
            self._samples.append((t, b))
            self._last_progress_at = t
            self._last_bytes = b
            return
        if b > self._last_bytes:
            self._last_progress_at = t
            self._last_bytes = b
        self._samples.append((t, b))
        cutoff = t - self._window
        while len(self._samples) > 2 and self._samples[1][0] < cutoff:
            self._samples.popleft()

    def rate_bps(self, now: float) -> float:
        if len(self._samples) < 2:
            return 0.0
        t = float(now)
        oldest_t, oldest_b = self._samples[0]
        latest_t, latest_b = self._samples[-1]
        elapsed = max(t - oldest_t, latest_t - oldest_t)
        delta = latest_b - oldest_b
        if elapsed <= 0.05 or delta <= 0:
            return 0.0
        return delta / elapsed

    def is_stalled(self, now: float) -> bool:
        if self._last_progress_at is None:
            return False
        return (float(now) - self._last_progress_at) >= self._stall

    def eta_seconds(
        self, now: float, bytes_done: int, bytes_total: Optional[int]
    ) -> Optional[float]:
        if bytes_total is None or bytes_total <= 0:
            return None
        remaining = max(0, int(bytes_total) - max(0, int(bytes_done)))
        if remaining == 0:
            return 0.0
        rate = self.rate_bps(now)
        if rate <= 1.0:
            return None
        return remaining / rate


def format_bytes(num_bytes: int) -> str:
    value = float(max(0, int(num_bytes)))
    units = ("B", "KB", "MB", "GB", "TB")
    for unit in units:
        if value < 1024.0 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{int(num_bytes)} B"


def format_speed(bps: float) -> str:
    if bps <= 0:
        return "0 B/s"
    return f"{format_bytes(int(bps))}/s"


def format_eta(seconds: Optional[float]) -> str:
    if seconds is None or seconds < 0:
        return ""
    total = int(round(seconds))
    if total < 60:
        return f"{total}s"
    minutes, secs = divmod(total, 60)
    if minutes < 60:
        return f"{minutes}m {secs:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes:02d}m"


def format_transfer_metrics(record: SessionTransferRecord) -> str:
    """Format human-readable progress metrics: transferred, remaining, speed, ETA."""
    if record.status is SessionTransferStatus.QUEUED:
        return "Queued…"
    if record.status is SessionTransferStatus.COMPLETED:
        if record.bytes_total is not None and record.bytes_total > 0:
            return f"Completed · {format_bytes(record.bytes_total)}"
        if record.bytes_done > 0:
            return f"Completed · {format_bytes(record.bytes_done)}"
        return "Completed"
    if record.status is SessionTransferStatus.CANCELLED:
        if record.bytes_done > 0:
            return f"Cancelled after {format_bytes(record.bytes_done)}"
        return "Cancelled"
    if record.status is SessionTransferStatus.FAILED:
        if record.bytes_done > 0 and record.bytes_total:
            return (
                f"Failed at {format_bytes(record.bytes_done)} / "
                f"{format_bytes(record.bytes_total)}"
            )
        return "Failed"

    parts: List[str] = []
    if record.bytes_total is not None and record.bytes_total > 0:
        parts.append(
            f"{format_bytes(record.bytes_done)} / {format_bytes(record.bytes_total)}"
        )
        remaining = record.remaining_bytes
        if remaining is not None:
            parts.append(f"{format_bytes(remaining)} left")
    elif record.bytes_done > 0:
        parts.append(f"{format_bytes(record.bytes_done)} transferred")
    else:
        parts.append("Preparing…")

    if record.stalled:
        parts.append("Stalled")
    elif record.speed_bps > 0:
        parts.append(format_speed(record.speed_bps))
        eta = format_eta(record.eta_seconds)
        if eta:
            parts.append(f"ETA {eta}")

    if record.items_total and record.items_total > 1:
        parts.append(f"{record.items_done}/{record.items_total} items")

    return " · ".join(parts)


def is_valid_remote_directory(path: Optional[str]) -> bool:
    if not path or not isinstance(path, str):
        return False
    cleaned = path.strip()
    if not cleaned or "\x00" in cleaned or "\n" in cleaned or "\r" in cleaned:
        return False
    return cleaned == "~" or cleaned.startswith("~/") or cleaned.startswith("/")


def resolve_upload_destination(
    *,
    reliable_terminal_cwd: Optional[str],
    last_selected_remote_dir: Optional[str],
) -> Tuple[Optional[str], bool]:
    """Choose the default remote upload destination without guessing shell CWD.

    Priority:
    1. Reliable remote working directory from the terminal (e.g., OSC 7).
    2. Last remote directory explicitly browsed or selected in this session.
    3. Neither available -> return ``(None, True)`` so the UI requests the
       destination explicitly from the user.
    """
    if is_valid_remote_directory(reliable_terminal_cwd):
        return str(reliable_terminal_cwd).strip(), False
    if is_valid_remote_directory(last_selected_remote_dir):
        return str(last_selected_remote_dir).strip(), False
    return None, True


def join_remote_path(base_dir: str, name: str) -> str:
    base = (base_dir or "~").strip() or "~"
    clean_name = (name or "").strip().strip("/")
    if not clean_name:
        return base
    if base == "/":
        return f"/{clean_name}"
    if base.endswith("/"):
        return f"{base}{clean_name}"
    return f"{base}/{clean_name}"


def parent_remote_path(path: str) -> str:
    cleaned = (path or "~").strip()
    if cleaned in ("", "~", "/"):
        return cleaned or "~"
    if cleaned.startswith("~/"):
        rest = cleaned[2:].rstrip("/")
        if "/" not in rest:
            return "~"
        return "~/" + posixpath.dirname(rest)
    parent = posixpath.dirname(cleaned.rstrip("/"))
    return parent or "/"


def build_upload_items(
    local_paths: Sequence[str],
    remote_dir: str,
    *,
    is_dir_fn: Callable[[str], bool] = os.path.isdir,
) -> Tuple[TransferSpecItem, ...]:
    items: List[TransferSpecItem] = []
    for raw in local_paths:
        if not raw:
            continue
        cleaned = os.path.normpath(str(raw))
        name = os.path.basename(cleaned)
        if not name:
            continue
        items.append(
            TransferSpecItem(
                local_path=cleaned,
                remote_path=join_remote_path(remote_dir, name),
                is_dir=bool(is_dir_fn(cleaned)),
            )
        )
    return tuple(items)


def build_download_items(
    remote_entries: Iterable[Tuple[str, bool]],
    local_dir: str,
) -> Tuple[TransferSpecItem, ...]:
    items: List[TransferSpecItem] = []
    base_local = os.path.normpath(str(local_dir))
    for remote_path, is_dir in remote_entries:
        if not remote_path:
            continue
        name = posixpath.basename(str(remote_path).rstrip("/"))
        if not name:
            continue
        items.append(
            TransferSpecItem(
                local_path=os.path.join(base_local, name),
                remote_path=str(remote_path),
                is_dir=bool(is_dir),
            )
        )
    return tuple(items)


def describe_transfer_items(items: Sequence[TransferSpecItem]) -> str:
    if not items:
        return "Transfer"
    if len(items) == 1:
        item = items[0]
        name = os.path.basename(item.local_path.rstrip(os.sep)) or posixpath.basename(
            item.remote_path.rstrip("/")
        )
        return f"{name}/" if item.is_dir else name
    dir_count = sum(1 for item in items if item.is_dir)
    file_count = len(items) - dir_count
    if dir_count and file_count:
        return f"{file_count} files, {dir_count} folders"
    if dir_count:
        return f"{dir_count} folders"
    return f"{file_count} files"
