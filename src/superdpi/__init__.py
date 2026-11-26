"""SuperDPI-Turkey — Türkiye İSS'leri için Akıllı Oto-Pilotlu Hibrit DPI & DoH Çözücü."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "SuperDPI-Turkey"
APP_VERSION = "1.0.0"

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

CONFIG_DIR.mkdir(parents=True, exist_ok=True)
ENGINES_DIR.mkdir(parents=True, exist_ok=True)


def is_admin() -> bool:
    """İşlemin Windows Yönetici (Administrator) yetkisiyle çalışıp çalışmadığını döndürür."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
