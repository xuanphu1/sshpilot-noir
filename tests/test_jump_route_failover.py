"""Automated tests for Jump Route quick-switching and automatic failover."""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import types
from pathlib import Path

import pytest

from sshpilot.core.ssh.jump_route import (
    JumpProbeResult,
    JumpRouteConfig,
    JumpRouteMode,
    format_jump_route_badge,
    parse_ssh_probe_outcome,
    render_jump_route_overlay,
    validate_jump_alias,
)
from sshpilot.daemon.jump_route_runtime import (
    JumpRouteRuntime,
    resolve_entry_hop_endpoint,
)


def test_jump_route_config_round_trip_and_alias_validation() -> None:
    cfg = JumpRouteConfig.from_dict(
        {"mode": "auto", "primary": "vq-50", "backup": "qcvq1m", "probe_timeout": 4.5}
    )
    assert cfg.mode is JumpRouteMode.AUTO
    assert cfg.is_configured is True
    assert cfg.is_active is True
    assert cfg.to_dict() == {
        "mode": "auto",
        "primary": "vq-50",
        "backup": "qcvq1m",
        "probe_timeout": 4.5,
    }

    assert format_jump_route_badge(cfg) == "Auto: vq-50 → qcvq1m"
    assert format_jump_route_badge(cfg, resolved_active="qcvq1m") == "Auto: qcvq1m"
    assert (
        format_jump_route_badge(
            JumpRouteConfig(mode=JumpRouteMode.BACKUP, primary="vq-50", backup="qcvq1m")
        )
        == "Via: qcvq1m"
    )
    assert (
        format_jump_route_badge(
            JumpRouteConfig(mode=JumpRouteMode.OFF, primary="vq-50", backup="qcvq1m")
        )
        == "Route"
    )

    with pytest.raises(ValueError):
        validate_jump_alias("vq-50; rm -rf /")
    with pytest.raises(ValueError):
        validate_jump_alias("bad host")
    with pytest.raises(ValueError):
        validate_jump_alias("wild*")


@pytest.mark.parametrize(
    ("rc", "stderr", "expected_reachable"),
    [
        (0, "", True),
        (255, "vq1m@86.38.200.50: Permission denied (publickey,password).", True),
        (255, "Host key verification failed.", True),
        (255, "ssh: connect to host 10.61.153.176 port 22: Connection timed out", False),
        (255, "ssh: connect to host 10.61.153.176 port 22: Connection refused", False),
        (255, "channel 0: open failed: connect failed: No route to host\nstdio forwarding failed", False),
        (255, "kex_exchange_identification: Connection closed by remote host", False),
    ],
)
def test_parse_ssh_probe_outcome(rc: int, stderr: str, expected_reachable: bool) -> None:
    reachable, _detail = parse_ssh_probe_outcome(rc, stderr)
    assert reachable is expected_reachable


def _write_fixture_ssh_config(tmp_path: Path) -> Path:
    cfg = tmp_path / "ssh_config"
    cfg.write_text(
        """
Host virtualPC
    HostName 10.0.0.10
    User vuser

Host llq176
    HostName 10.61.153.176
    User vht
    ProxyJump virtualPC

Host vq-50
    HostName 86.38.200.50
    User vq1m
    Port 31999
    ProxyJump llq176

Host dathq4
    HostName 100.116.11.68
    User dathq4

Host vht
    HostName 10.61.153.176
    User vht
    ProxyJump dathq4

Host qcvq1m
    HostName 86.38.200.50
    User vb1m
    Port 31999
    ProxyJump vht

Host MayTrungGianTramDao
    HostName 86.145.1.28
    User root
    ProxyJump vq-50

Host hl-t26
    HostName hl.t26.c4i.vn
    User vq2
    ProxyJump vq-50

Host hl-t57-TD
    HostName hl.t57.c4i.vn
    User vq2
    ProxyJump MayTrungGianTramDao
""".lstrip(),
        encoding="utf-8",
    )
    return cfg


def _ssh_g(config_path: Path, host: str) -> dict[str, str]:
    proc = subprocess.run(
        ["ssh", "-F", str(config_path), "-G", host],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    )
    out: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        k, sep, v = line.partition(" ")
        if sep and k and k.lower() not in out:
            out[k.lower()] = v.strip()
    return out


@pytest.mark.skipif(shutil.which("ssh") is None, reason="OpenSSH client not installed")
def test_real_openssh_overlay_redirects_vq50_to_qcvq1m_without_touching_config(
    tmp_path: Path,
) -> None:
    base_cfg = _write_fixture_ssh_config(tmp_path)
    hash_before = hashlib.sha256(base_cfg.read_bytes()).hexdigest()

    qcvq1m_eff = _ssh_g(base_cfg, "qcvq1m")
    overlay_text = render_jump_route_overlay(
        "vq-50",
        "qcvq1m",
        qcvq1m_eff,
        str(base_cfg),
    )
    overlay_path = tmp_path / "overlay.conf"
    overlay_path.write_text(overlay_text, encoding="utf-8")

    # vq-50 now resolves to qcvq1m's exact gateway & upstream jump (vht -> dathq4)
    vq50_overridden = _ssh_g(overlay_path, "vq-50")
    assert vq50_overridden["hostname"] == "86.38.200.50"
    assert vq50_overridden["user"] == "vb1m"
    assert vq50_overridden["port"] == "31999"
    assert vq50_overridden["proxyjump"] == "vht"

    # Both direct (hl-t26) and nested (hl-t57-TD -> MayTrungGianTramDao -> vq-50)
    # hosts preserve all their own config while their vq-50 hop now uses qcvq1m.
    t26 = _ssh_g(overlay_path, "hl-t26")
    assert t26["hostname"] == "hl.t26.c4i.vn"
    assert t26["user"] == "vq2"
    assert t26["proxyjump"] == "vq-50"

    t57 = _ssh_g(overlay_path, "hl-t57-TD")
    assert t57["hostname"] == "hl.t57.c4i.vn"
    assert t57["proxyjump"] == "MayTrungGianTramDao"

    # Original ~/.ssh/config is 100% untouched.
    assert hashlib.sha256(base_cfg.read_bytes()).hexdigest() == hash_before


def test_jump_route_runtime_auto_failover_and_manual_modes(tmp_path: Path) -> None:
    base_cfg = _write_fixture_ssh_config(tmp_path)
    effective_map = {
        "vq-50": {
            "hostname": "86.38.200.50",
            "user": "vq1m",
            "port": "31999",
            "proxyjump": "llq176",
        },
        "qcvq1m": {
            "hostname": "86.38.200.50",
            "user": "vb1m",
            "port": "31999",
            "proxyjump": "vht",
        },
        "llq176": {"hostname": "10.61.153.176", "user": "vht", "port": "22", "proxyjump": "virtualPC"},
        "virtualPC": {"hostname": "10.0.0.10", "user": "vuser", "port": "22"},
    }
    probes: list[str] = []
    primary_up = {"value": False}

    def _fake_probe(alias: str, *, base_config_path=None, timeout=3.0) -> JumpProbeResult:
        probes.append(alias)
        return JumpProbeResult(
            host=alias,
            reachable=primary_up["value"],
            latency_ms=42,
            detail="OK" if primary_up["value"] else "Connection timed out",
        )

    runtime = JumpRouteRuntime(
        runtime_dir=tmp_path / "rt",
        probe_fn=_fake_probe,
        effective_loader=lambda alias, config_file=None: effective_map.get(alias, {}),
        cache_ttl=60.0,
    )

    # Entry-hop resolver walks vq-50 -> llq176 -> virtualPC
    entry_host, entry_port = resolve_entry_hop_endpoint(
        "vq-50",
        effective_loader=lambda alias, config_file=None: effective_map.get(alias, {}),
    )
    assert (entry_host, entry_port) == ("10.0.0.10", 22)

    # 1. AUTO mode with vq-50 unreachable -> fails over to qcvq1m!
    auto_cfg = JumpRouteConfig(mode=JumpRouteMode.AUTO, primary="vq-50", backup="qcvq1m")
    res1 = runtime.resolve_overlay_for_launch("hl-t26", auto_cfg, base_config_path=str(base_cfg))
    assert res1 is not None
    assert res1.used_failover is True
    assert res1.overridden_alias == "vq-50"
    assert res1.chosen_alias == "qcvq1m"
    assert Path(res1.overlay_path).is_file()
    assert "User vb1m" in Path(res1.overlay_path).read_text(encoding="utf-8")

    # Cached probe: second launch within TTL does NOT re-probe.
    res1b = runtime.resolve_overlay_for_launch("hl-t57-TD", auto_cfg, base_config_path=str(base_cfg))
    assert res1b is not None and res1b.chosen_alias == "qcvq1m"
    assert probes == ["vq-50"]

    # Clicking vq-50 directly is NOT overridden so the user can test/debug vq-50 itself.
    assert (
        runtime.resolve_overlay_for_launch("vq-50", auto_cfg, base_config_path=str(base_cfg))
        is None
    )

    # 2. AUTO mode after cache clear when vq-50 comes back UP -> prefers vq-50!
    runtime.clear_cache()
    primary_up["value"] = True
    res2 = runtime.resolve_overlay_for_launch("hl-t26", auto_cfg, base_config_path=str(base_cfg))
    assert res2 is not None
    assert res2.used_failover is False
    assert res2.chosen_alias == "vq-50"
    assert res2.overridden_alias == "qcvq1m"

    # 3. Force BACKUP mode -> immediate switch to qcvq1m without probing.
    probes.clear()
    backup_cfg = JumpRouteConfig(mode=JumpRouteMode.BACKUP, primary="vq-50", backup="qcvq1m")
    res3 = runtime.resolve_overlay_for_launch("hl-t26", backup_cfg, base_config_path=str(base_cfg))
    assert res3 is not None
    assert res3.chosen_alias == "qcvq1m"
    assert probes == []

    # 4. OFF mode -> no overlay at all.
    off_cfg = JumpRouteConfig(mode=JumpRouteMode.OFF, primary="vq-50", backup="qcvq1m")
    assert runtime.resolve_overlay_for_launch("hl-t26", off_cfg, base_config_path=str(base_cfg)) is None


def test_jump_route_runtime_dir_uses_xdg_on_posix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sshpilot.daemon.jump_route_runtime import get_jump_route_runtime_dir

    monkeypatch.setattr("sys.platform", "linux")
    xdg_run = tmp_path / "run"
    xdg_run.mkdir()
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_run))
    resolved = get_jump_route_runtime_dir()
    assert resolved == xdg_run / "sshpilot" / "jump-route"
    assert "AppData" not in str(resolved)

    monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
    xdg_state = tmp_path / "state"
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    fallback = get_jump_route_runtime_dir()
    assert fallback == xdg_state / "sshpilot" / "jump-route"
    assert "AppData" not in str(fallback)


def test_windows_proxycommand_ssh_w_is_redirected_in_overlay(tmp_path: Path) -> None:
    from sshpilot.core.ssh.jump_route import extract_ssh_w_proxy_target

    assert (
        extract_ssh_w_proxy_target(
            "C:/Windows/System32/OpenSSH/ssh.exe -W %h:%p vq-50"
        )
        == "vq-50"
    )
    assert extract_ssh_w_proxy_target("ssh -W [%h]:%p vq-50") == "vq-50"
    assert extract_ssh_w_proxy_target("none") == ""

    base_cfg = _write_fixture_ssh_config(tmp_path)
    effective_map = {
        "t29-10": {
            "hostname": "86.81.213.10",
            "user": "vq2",
            "proxycommand": "C:/Windows/System32/OpenSSH/ssh.exe -W %h:%p vq-50",
        },
        "qcvq1m": {
            "hostname": "86.38.200.50",
            "user": "vb1m",
            "port": "31999",
            "proxyjump": "vht",
        },
    }
    runtime = JumpRouteRuntime(
        runtime_dir=tmp_path / "run",
        effective_loader=lambda alias, config_file=None: effective_map.get(alias, {}),
    )
    backup_cfg = JumpRouteConfig(mode=JumpRouteMode.BACKUP, primary="vq-50", backup="qcvq1m")
    res = runtime.resolve_overlay_for_launch("t29-10", backup_cfg, base_config_path=str(base_cfg))
    assert res is not None
    overlay_text = Path(res.overlay_path).read_text(encoding="utf-8")
    assert "Host t29-10\n    ProxyJump qcvq1m\n    ProxyCommand none" in overlay_text
    assert "Host vq-50\n    HostName 86.38.200.50" in overlay_text
