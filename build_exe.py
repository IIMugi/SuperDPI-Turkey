"""SuperDPI-Turkey taşınabilir Windows (.exe + .zip) derleme betiği."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from PIL import Image

from superdpi import APP_VERSION
from superdpi.tray_icon import create_shield_icon

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "assets"
DIST_DIR = ROOT / "dist"
BUILD_DIR = ROOT / "build"


def generate_app_ico() -> Path:
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    ico_path = ASSETS_DIR / "superdpi.ico"
    base = create_shield_icon(active=True, scanning=False).resize((256, 256), Image.Resampling.LANCZOS)
    base.save(
        ico_path,
        format="ICO",
        sizes=[(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
    )
    return ico_path


def build() -> None:
    ico = generate_app_ico()
    entry = ROOT / "src" / "superdpi" / "__main__.py"

    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR, ignore_errors=True)
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onedir",
        "--windowed",
        "--name",
        "SuperDPI-Turkey",
        "--icon",
        str(ico),
        "--paths",
        str(ROOT / "src"),
        "--collect-all",
        "customtkinter",
        "--collect-all",
        "pystray",
        str(entry),
    ]
    print("PyInstaller calistiriliyor...")
    subprocess.run(cmd, cwd=str(ROOT), check=True)

    bundle_dir = DIST_DIR / "SuperDPI-Turkey"
    target_cfg = bundle_dir / "config"
    target_cfg.mkdir(parents=True, exist_ok=True)
    for cfg_name in ("safe_direct_hosts.txt", "auto_blocked_hosts.default.txt"):
        src_cfg = ROOT / "config" / cfg_name
        if src_cfg.exists():
            shutil.copy2(src_cfg, target_cfg / cfg_name)

    # Eğer yerel engines/ klasörü mevcutsa taşınabilir pakete dahil et
    src_engines = ROOT / "engines"
    if src_engines.exists() and any(src_engines.iterdir()):
        shutil.copytree(src_engines, bundle_dir / "engines", dirs_exist_ok=True)

    for doc in ("LICENSE", "THIRD_PARTY_NOTICES.md", "README.md"):
        if (ROOT / doc).exists():
            shutil.copy2(ROOT / doc, bundle_dir / doc)

    zip_base = DIST_DIR / f"SuperDPI-Turkey-v{APP_VERSION}-win64-Portable"
    zip_file = shutil.make_archive(str(zip_base), "zip", root_dir=DIST_DIR, base_dir="SuperDPI-Turkey")
    print(f"Derleme tamamlandi!\n  EXE: {bundle_dir / 'SuperDPI-Turkey.exe'}\n  ZIP: {zip_file}")


if __name__ == "__main__":
    build()
