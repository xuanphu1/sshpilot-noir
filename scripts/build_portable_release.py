#!/usr/bin/env python3
"""Build redistributable Linux/Ubuntu packages for the enhanced SSH Pilot
(Tabby-style Session Tools + Noir Crimson blurred-wallpaper theme).

Produces in ``dist/``:
  1. ``sshpilot-<version>-py3-none-any.whl``   — standard Python wheel
  2. ``sshpilot_<version>-1+noir1_all.deb``    — native Debian/Ubuntu 24.04+ package
  3. ``sshpilot-<version>-noir-ubuntu.tar.gz`` — universal Ubuntu 22.04 & 24.04+
     portable installer bundle (with ``install.sh`` & ``uninstall.sh``)
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = REPO_ROOT / "dist"
SRC_PKG = REPO_ROOT / "src" / "sshpilot"
ICON_SRC = REPO_ROOT / "data" / "icons" / "hicolor" / "scalable" / "apps" / "io.github.mfat.sshpilot.svg"


def _read_version() -> str:
    init_py = (SRC_PKG / "__init__.py").read_text(encoding="utf-8")
    for line in init_py.splitlines():
        if line.strip().startswith("__version__"):
            return line.split("=", 1)[1].strip().strip("\"'")
    raise RuntimeError("Could not determine __version__")


def _build_wheel(version: str) -> Path:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    # Remove previous wheels for this version
    for old in DIST_DIR.glob(f"sshpilot-{version}*.whl"):
        old.unlink()

    # Build wheel using pip wheel --no-deps --no-build-isolation (or setuptools)
    cmd = [
        sys.executable,
        "-m",
        "pip",
        "wheel",
        "--no-deps",
        "--no-build-isolation",
        "--wheel-dir",
        str(DIST_DIR),
        str(REPO_ROOT),
    ]
    res = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Wheel build failed:\n{res.stdout}\n{res.stderr}")

    wheels = sorted(DIST_DIR.glob(f"sshpilot-{version}*.whl"))
    if not wheels:
        raise RuntimeError("No wheel produced in dist/")
    wheel_path = wheels[-1]

    # Verify critical assets are inside the wheel
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = set(zf.namelist())
        for required in (
            "sshpilot/session_toolbar.py",
            "sshpilot/session_forward_panel.py",
            "sshpilot/session_file_transfer_panel.py",
            "sshpilot/noir_crimson_theme.py",
            "sshpilot/resources/sshpilot.gresource",
            "sshpilot/resources/noir-crimson-emblem.jpg",
            "sshpilot/resources/noir-crimson-wallpaper.jpg",
        ):
            if required not in names:
                raise RuntimeError(f"Wheel missing required file: {required}")
    print(f"[OK] Wheel built: {wheel_path.name} ({wheel_path.stat().st_size / 1024 / 1024:.2f} MB)")
    return wheel_path


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _build_deb(version: str, wheel_path: Path) -> Path:
    dpkg_deb = shutil.which("dpkg-deb")
    if not dpkg_deb:
        raise RuntimeError("dpkg-deb is not installed")

    deb_version = f"{version}-1+noir1"
    deb_path = DIST_DIR / f"sshpilot_{deb_version}_all.deb"

    with tempfile.TemporaryDirectory(prefix="sshpilot-deb-") as tmp:
        stage = Path(tmp) / f"sshpilot_{deb_version}_all"
        dist_packages = stage / "usr" / "lib" / "python3" / "dist-packages"
        dist_packages.mkdir(parents=True)

        # Unpack wheel directly into /usr/lib/python3/dist-packages
        with zipfile.ZipFile(wheel_path, "r") as zf:
            zf.extractall(dist_packages)

        # CLI & GUI launchers in /usr/bin
        _write_executable(
            stage / "usr" / "bin" / "sshpilot",
            """#!/usr/bin/env python3
import sys
from sshpilot.daemon_prelaunch import start_from_argv
from sshpilot.main import main

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--daemon":
        from sshpilot.daemon.cli import main as daemon_main
        raise SystemExit(daemon_main(sys.argv[2:]))
    start_from_argv(sys.argv[1:])
    raise SystemExit(main())
""",
        )
        _write_executable(
            stage / "usr" / "bin" / "sshpilot-cli",
            """#!/usr/bin/env python3
from sshpilot.cli.main import main
if __name__ == "__main__":
    raise SystemExit(main())
""",
        )
        _write_executable(
            stage / "usr" / "bin" / "sshpilot-core",
            """#!/usr/bin/env python3
from sshpilot.core.cli import main
if __name__ == "__main__":
    raise SystemExit(main())
""",
        )
        _write_executable(
            stage / "usr" / "bin" / "sshpilot-daemon",
            """#!/usr/bin/env python3
from sshpilot.daemon.cli import main
if __name__ == "__main__":
    raise SystemExit(main())
""",
        )

        # Desktop entry & icon
        apps_dir = stage / "usr" / "share" / "applications"
        apps_dir.mkdir(parents=True)
        (apps_dir / "io.github.mfat.sshpilot.desktop").write_text(
            """[Desktop Entry]
Version=1.0
Type=Application
Name=SSH Pilot
GenericName=SSH Connection Manager
Comment=SSH connection manager with integrated terminal, runtime port forwarding, and SFTP file transfer
Exec=/usr/bin/sshpilot %u
Icon=io.github.mfat.sshpilot
Terminal=false
Keywords=ssh;sftp;terminal;tunnel;port-forwarding;
Categories=GNOME;GTK;Network;RemoteAccess;
StartupNotify=true
StartupWMClass=io.github.mfat.sshpilot
""",
            encoding="utf-8",
        )

        icon_dir = stage / "usr" / "share" / "icons" / "hicolor" / "scalable" / "apps"
        icon_dir.mkdir(parents=True)
        shutil.copy2(ICON_SRC, icon_dir / "io.github.mfat.sshpilot.svg")

        # Installed size in KiB
        total_bytes = sum(
            p.stat().st_size for p in stage.rglob("*") if p.is_file()
        )
        installed_kb = max(1, total_bytes // 1024)

        debian_dir = stage / "DEBIAN"
        debian_dir.mkdir(parents=True)
        (debian_dir / "control").write_text(
            f"""Package: sshpilot
Version: {deb_version}
Section: net
Priority: optional
Architecture: all
Installed-Size: {installed_kb}
Maintainer: SSH Pilot Custom Build <sshpilot@local>
Depends: python3 (>= 3.12), python3-gi, python3-gi-cairo, gir1.2-gtk-4.0, gir1.2-adw-1 (>= 1.5), gir1.2-gtksource-5, gir1.2-secret-1, python3-cryptography, python3-keyring, python3-psutil, python3-certifi, python3-yaml, openssh-client
Recommends: gir1.2-vte-3.91, gir1.2-webkit-6.0, python3-pykeepass, python3-pyte, sshpass
Description: SSH connection manager with Tabby-style Session Tools & Noir Crimson UI
 Enhanced SSH Pilot build featuring per-session quick-action toolbar,
 runtime Local/Remote/Dynamic port forwarding without modifying ~/.ssh/config,
 dedicated async SFTP file transfer panel & queue, and Noir Crimson blurred theme.
""",
            encoding="utf-8",
        )
        _write_executable(
            debian_dir / "postinst",
            """#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
""",
        )

        subprocess.run(
            [dpkg_deb, "--root-owner-group", "--build", str(stage), str(deb_path)],
            check=True,
        )

    print(f"[OK] .deb built: {deb_path.name} ({deb_path.stat().st_size / 1024 / 1024:.2f} MB)")
    return deb_path


def _build_universal_tarball(version: str, wheel_path: Path) -> Path:
    bundle_name = f"sshpilot-{version}-noir-ubuntu"
    tar_path = DIST_DIR / f"{bundle_name}.tar.gz"

    with tempfile.TemporaryDirectory(prefix="sshpilot-bundle-") as tmp:
        root = Path(tmp) / bundle_name
        root.mkdir(parents=True)

        shutil.copy2(wheel_path, root / wheel_path.name)
        shutil.copy2(ICON_SRC, root / "io.github.mfat.sshpilot.svg")

        install_sh = f"""#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${{BASH_SOURCE[0]}}")" && pwd)"
WHEEL_FILE="${{SCRIPT_DIR}}/{wheel_path.name}"
APP_DIR="${{HOME}}/.local/share/sshpilot-app"
BIN_DIR="${{HOME}}/.local/bin"
APPS_DIR="${{HOME}}/.local/share/applications"
ICONS_DIR="${{HOME}}/.local/share/icons/hicolor/scalable/apps"
CONFIG_FILE="${{HOME}}/.config/sshpilot/config.json"

echo "============================================================"
echo "  SSH Pilot {version} (Tabby Session Tools + Noir Crimson)"
echo "============================================================"

mkdir -p "${{APP_DIR}}" "${{BIN_DIR}}" "${{APPS_DIR}}" "${{ICONS_DIR}}"

# Detect whether host Python >= 3.12 AND GTK >= 4.14 + Adw >= 1.5 are available natively.
NATIVE_OK=0
if command -v python3 >/dev/null 2>&1; then
  if python3 - <<'PYCHECK' >/dev/null 2>&1
import sys
assert sys.version_info >= (3, 12)
import gi
gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Gtk, Adw
assert (Gtk.get_major_version(), Gtk.get_minor_version()) >= (4, 14)
assert (Adw.get_major_version(), Adw.get_minor_version()) >= (1, 5)
PYCHECK
  then
    NATIVE_OK=1
  fi
fi

if [ "${{NATIVE_OK}}" -eq 1 ] && [ "${{SSHPILOT_FORCE_FLATPAK:-0}}" != "1" ]; then
  echo "[1/4] Phát hiện môi trường native (Python >= 3.12, GTK >= 4.14) — cài chế độ Native..."
  python3 -m venv --system-site-packages "${{APP_DIR}}/venv"
  "${{APP_DIR}}/venv/bin/pip" install --upgrade --quiet pip
  "${{APP_DIR}}/venv/bin/pip" install --upgrade --quiet "${{WHEEL_FILE}}" pyte

  cat > "${{BIN_DIR}}/sshpilot" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec "${{APP_DIR}}/venv/bin/python3" -c '
import sys
from sshpilot.daemon_prelaunch import start_from_argv
from sshpilot.main import main
if len(sys.argv) > 1 and sys.argv[1] == "--daemon":
    from sshpilot.daemon.cli import main as daemon_main
    raise SystemExit(daemon_main(sys.argv[2:]))
start_from_argv(sys.argv[1:])
raise SystemExit(main())
' "\\$@"
EOF
else
  echo "[1/4] Máy dùng Python/GTK cũ hơn (vd. Ubuntu 22.04) — cài qua GNOME 51 Flatpak Runtime..."
  if ! command -v flatpak >/dev/null 2>&1; then
    echo "Lỗi: Chưa cài flatpak. Hãy chạy: sudo apt update && sudo apt install -y flatpak"
    exit 1
  fi
  flatpak remote-add --user --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo
  if ! flatpak info --user org.gnome.Platform//51 >/dev/null 2>&1; then
    echo "      Đang tải runtime org.gnome.Platform//51 (chỉ tải 1 lần duy nhất)..."
    flatpak install --user -y flathub org.gnome.Platform//51
  fi

  flatpak run --user --share=network --filesystem="${{APP_DIR}}" --filesystem="${{SCRIPT_DIR}}" \\
    --command=python3 org.gnome.Platform//51 -m venv --system-site-packages "${{APP_DIR}}/venv"

  flatpak run --user --share=network --filesystem="${{APP_DIR}}" --filesystem="${{SCRIPT_DIR}}" \\
    --command="${{APP_DIR}}/venv/bin/pip" org.gnome.Platform//51 \\
    install --upgrade --quiet "${{WHEEL_FILE}}" cryptography keyring psutil certifi PyYAML pyte

  cat > "${{BIN_DIR}}/sshpilot" <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec flatpak run --user \\
  --share=network \\
  --share=ipc \\
  --socket=wayland \\
  --socket=fallback-x11 \\
  --socket=ssh-auth \\
  --socket=pulseaudio \\
  --device=all \\
  --filesystem=home \\
  --filesystem=/tmp \\
  --own-name=io.github.mfat.sshpilot \\
  --talk-name=org.freedesktop.secrets \\
  --talk-name=org.freedesktop.Flatpak \\
  --talk-name=org.freedesktop.portal.Desktop \\
  --command="${{APP_DIR}}/venv/bin/python3" \\
  org.gnome.Platform//51 \\
  -c '
import sys
from sshpilot.daemon_prelaunch import start_from_argv
from sshpilot.main import main
if len(sys.argv) > 1 and sys.argv[1] == "--daemon":
    from sshpilot.daemon.cli import main as daemon_main
    raise SystemExit(daemon_main(sys.argv[2:]))
start_from_argv(sys.argv[1:])
raise SystemExit(main())
' "\\$@"
EOF
fi

chmod +x "${{BIN_DIR}}/sshpilot"

echo "[2/4] Cài đặt biểu tượng & lối tắt menu ứng dụng Ubuntu..."
cp "${{SCRIPT_DIR}}/io.github.mfat.sshpilot.svg" "${{ICONS_DIR}}/io.github.mfat.sshpilot.svg"

cat > "${{APPS_DIR}}/io.github.mfat.sshpilot.desktop" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=SSH Pilot
GenericName=SSH Connection Manager
Comment=SSH connection manager with integrated terminal, runtime port forwarding, and SFTP file transfer
Exec=${{BIN_DIR}}/sshpilot %u
Icon=io.github.mfat.sshpilot
Terminal=false
Keywords=ssh;sftp;terminal;tunnel;port-forwarding;
Categories=GNOME;GTK;Network;RemoteAccess;
StartupNotify=true
StartupWMClass=io.github.mfat.sshpilot
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${{APPS_DIR}}" || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t "${{HOME}}/.local/share/icons/hicolor" >/dev/null 2>&1 || true
fi

echo "[3/4] Bật mặc định giao diện Noir Crimson kèm hình nền mờ..."
mkdir -p "$(dirname "${{CONFIG_FILE}}")"
python3 - <<PYCFG
import json
from pathlib import Path
p = Path("${{CONFIG_FILE}}")
data = {{}}
if p.is_file():
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        data = {{}}
data.setdefault("app-theme", "noir-crimson")
data.setdefault("terminal.theme", "noir_crimson")
p.write_text(json.dumps(data, indent=2) + "\\n", encoding="utf-8")
PYCFG

echo "[4/4] Hoàn tất!"
echo ""
echo "Bạn có thể mở SSH Pilot bằng:"
echo "  - Menu ứng dụng Ubuntu (nhấn phím Super -> gõ 'SSH Pilot')"
echo "  - Hoặc chạy lệnh trong Terminal: ${{BIN_DIR}}/sshpilot"
if [[ ":${{PATH}}:" != *":${{BIN_DIR}}:"* ]]; then
  echo ""
  echo "Lưu ý: Hãy thêm ~/.local/bin vào PATH để gõ ngắn 'sshpilot':"
  echo '  echo '\''export PATH="$HOME/.local/bin:$PATH"'\'' >> ~/.bashrc && source ~/.bashrc'
fi
"""
        _write_executable(root / "install.sh", install_sh)

        uninstall_sh = """#!/usr/bin/env bash
set -euo pipefail
rm -rf "${HOME}/.local/bin/sshpilot" \
       "${HOME}/.local/share/sshpilot-app" \
       "${HOME}/.local/share/applications/io.github.mfat.sshpilot.desktop" \
       "${HOME}/.local/share/icons/hicolor/scalable/apps/io.github.mfat.sshpilot.svg"
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "${HOME}/.local/share/applications" || true
fi
echo "Đã gỡ bỏ SSH Pilot khỏi tài khoản hiện tại (file ~/.ssh/config và cấu hình vẫn được giữ nguyên)."
"""
        _write_executable(root / "uninstall.sh", uninstall_sh)

        (root / "README-INSTALL.md").write_text(
            f"""# Cài đặt SSH Pilot {version} (Tabby Session Tools + Noir Crimson)

Gói này hoạt động trên **cả Ubuntu 22.04 lẫn Ubuntu 24.04+** (và các bản phân phối Linux khác).

## Cài đặt nhanh (1 lệnh)
```bash
tar -xzf {bundle_name}.tar.gz
cd {bundle_name}
./install.sh
```

- Trên **Ubuntu 24.04+** (Python >= 3.12, GTK >= 4.14): cài trực tiếp chế độ Native.
- Trên **Ubuntu 22.04**: tự động sử dụng runtime `org.gnome.Platform//51` qua Flatpak (không cần biên dịch, không cần thay đổi Python hệ thống).
- Mặc định bật sẵn giao diện **Noir Crimson** kèm hình nền mờ (có thể đổi lại Light/Dark/Follow System bất kỳ lúc nào trong menu Theme).

## Gỡ cài đặt
```bash
./uninstall.sh
```
""",
            encoding="utf-8",
        )

        with tarfile.open(tar_path, "w:gz") as tf:
            tf.add(root, arcname=bundle_name)

    print(f"[OK] Universal installer tarball built: {tar_path.name} ({tar_path.stat().st_size / 1024 / 1024:.2f} MB)")
    return tar_path


def main() -> int:
    version = _read_version()
    wheel = _build_wheel(version)
    deb = _build_deb(version, wheel)
    tarball = _build_universal_tarball(version, wheel)
    print("\n=== RELEASE ARTIFACTS READY ===")
    for p in (wheel, deb, tarball):
        print(f"  - {p} ({p.stat().st_size / 1024 / 1024:.2f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
