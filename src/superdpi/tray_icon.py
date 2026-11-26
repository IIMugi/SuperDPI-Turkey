"""Pillow ile dinamik ikon üreten Sistem Tepsisi (System Tray) bileşeni."""

from __future__ import annotations

import threading
from typing import Callable, Optional

import pystray
from PIL import Image, ImageDraw


def create_shield_icon(active: bool = False, scanning: bool = False) -> Image.Image:
    """Duruma göre zümrüt yeşili (aktif), turkuaz (tarama) veya koyu mavi-gri (bekleme) ikon çizer."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if scanning:
        bg = (6, 182, 212, 255)      # Cyan
        border = (165, 243, 252, 255)
    elif active:
        bg = (16, 185, 129, 255)     # Emerald
        border = (167, 243, 208, 255)
    else:
        bg = (51, 65, 85, 255)       # Slate
        border = (148, 163, 184, 255)

    # Kalkan çokgeni
    shield = [
        (32, 4),
        (56, 14),
        (54, 36),
        (32, 60),
        (10, 36),
        (8, 14),
    ]
    draw.polygon(shield, fill=bg, outline=border)

    # İç yıldırım / sinyal simgesi
    bolt = [
        (35, 14),
        (21, 34),
        (31, 34),
        (27, 50),
        (43, 29),
        (33, 29),
    ]
    draw.polygon(bolt, fill=(255, 255, 255, 255))
    return img


class TrayController:
    """pystray tabanlı arka plan sistem tepsisi yöneticisi."""

    def __init__(
        self,
        on_show: Callable[[], None],
        on_toggle: Callable[[], None],
        on_scan: Callable[[], None],
        on_quit: Callable[[], None],
    ) -> None:
        self._on_show = on_show
        self._on_toggle = on_toggle
        self._on_scan = on_scan
        self._on_quit = on_quit
        self._icon: Optional[pystray.Icon] = None
        self._thread: Optional[threading.Thread] = None
        self._last_state: Optional[tuple[bool, bool, str]] = None
        self._icon_cache = {
            (False, False): create_shield_icon(active=False, scanning=False),
            (True, False): create_shield_icon(active=True, scanning=False),
            (False, True): create_shield_icon(active=False, scanning=True),
            (True, True): create_shield_icon(active=True, scanning=True),
        }

    def start(self) -> None:
        if self._icon is not None:
            return
        menu = pystray.Menu(
            pystray.MenuItem("SuperDPI Hybrid'i Aç", lambda _i, _m: self._on_show(), default=True),
            pystray.MenuItem("Başlat / Durdur", lambda _i, _m: self._on_toggle()),
            pystray.MenuItem("Otomatik Superonline Taraması", lambda _i, _m: self._on_scan()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Tamamen Çıkış Yap", lambda _i, _m: self._on_quit()),
        )
        self._icon = pystray.Icon(
            "superdpi_hybrid",
            create_shield_icon(active=False),
            "SuperDPI Hybrid — Beklemede",
            menu,
        )
        self._thread = threading.Thread(target=self._icon.run, name="SuperDPI-Tray", daemon=True)
        self._thread.start()

    def update_state(self, active: bool, scanning: bool = False, subtitle: str = "") -> None:
        if self._icon is None:
            return
        state_key = (active, scanning, subtitle)
        if self._last_state == state_key:
            return
        self._last_state = state_key
        try:
            self._icon.icon = self._icon_cache[(active, scanning)]
            if scanning:
                self._icon.title = "SuperDPI-Turkey — Strateji Taranıyor..."
            elif active:
                self._icon.title = f"SuperDPI-Turkey — AKTİF ({subtitle})"[:120]
            else:
                self._icon.title = "SuperDPI-Turkey — Devre Dışı"
        except Exception:
            pass

    def stop(self) -> None:
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass
            self._icon = None
