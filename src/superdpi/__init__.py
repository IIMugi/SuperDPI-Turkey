"""SuperDPI-Turkey — Türkiye İSS'leri için Akıllı Oto-Pilotlu Hibrit DPI & DoH Çözücü."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "SuperDPI-Turkey"
APP_VERSION = "1.0.2"

# PyInstaller (.exe) veya kaynak dizin tespiti
if getattr(sys, "frozen", False):
    PROJECT_ROOT = Path(sys.executable).resolve().parent
else:
    PROJECT_ROOT = Path(__file__).resolve().parents[2]

ENGINES_DIR = PROJECT_ROOT / "engines"
ZAPRET_DIR = ENGINES_DIR / "zapret"
GOODBYEDPI_DIR = ENGINES_DIR / "goodbyedpi"
CONFIG_DIR = PROJECT_ROOT / "config"
CONFIG_FILE = CONFIG_DIR / "settings.json"
DNS_BACKUP_FILE = CONFIG_DIR / "dns_backup.json"

# Kullanıcının keşfettiği engelli siteler (gizli, git'e girmez) ve depoda gelen varsayılan tohum listesi
AUTO_BLOCKED_FILE = CONFIG_DIR / "auto_blocked_hosts.txt"
AUTO_BLOCKED_DEFAULT_FILE = CONFIG_DIR / "auto_blocked_hosts.default.txt"
_AUTO_BLOCKED_FALLBACK = (
    "discord.com\ndiscordapp.com\ndiscordapp.net\ndiscord.gg\ndiscord.media\n"
    "roblox.com\nrbxcdn.com\nwattpad.com\npastebin.com\nimgur.com\nnewgrounds.com\n"
)

for _d in (CONFIG_DIR, ENGINES_DIR):
    try:
        _d.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass


def ensure_auto_blocked_file(target: Path | None = None) -> Path:
    """Kullanıcıya özel engelli site listesi yoksa varsayılan tohum listesinden oluşturur."""
    path = target or AUTO_BLOCKED_FILE
    if not path.exists():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            try:
                seed = AUTO_BLOCKED_DEFAULT_FILE.read_text(encoding="utf-8")
            except OSError:
                seed = _AUTO_BLOCKED_FALLBACK
            path.write_text(seed, encoding="utf-8")
        except OSError:
            pass
    return path


def is_admin() -> bool:
    """İşlemin Windows Yönetici (Administrator) yetkisiyle çalışıp çalışmadığını döndürür."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    """Konsol / paket giriş noktası (arayüz modüllerini yalnızca çağrıldığında yükler)."""
    from superdpi.__main__ import main as _main

    return _main(argv)
