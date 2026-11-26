"""Oyun & Anti-Cheat Otomatik Koruyucu (Game Guard).

Valorant (Vanguard), Faceit, EasyAntiCheat veya BattlEye kullanan rekabetçi bir oyun
açıldığında eğer çekirdek sürücülü (WinDivert) bir mod aktifse, anti-cheat çakışmasını
önlemek için otomatik olarak WinDivert sürücüsünü kapatıp %100 güvenli Sürücüsüz
'Akıllı Oto-Pilot' moduna geçiş yapar.
"""

from __future__ import annotations

import os
import subprocess
import threading
import time
from typing import Callable, Dict, Optional

# Aktif oyun / anti-cheat istemci süreçleri (boşta bekleyen arka plan servisleri hariç)
WATCHED_GAME_PROCESSES: Dict[str, str] = {
    "valorant-win64-shipping.exe": "Valorant (Riot Vanguard)",
    "valorant.exe": "Valorant",
    "faceitclient.exe": "FACEIT Anti-Cheat",
    "faceit.exe": "FACEIT",
    "easyanticheat_eos.exe": "EasyAntiCheat (EOS)",
    "easyanticheat.exe": "EasyAntiCheat",
    "beservice.exe": "BattlEye Anti-Cheat",
    "cs2.exe": "Counter-Strike 2",
    "r5apex.exe": "Apex Legends",
    "rainbowsix.exe": "Rainbow Six Siege",
    "fortniteclient-win64-shipping.exe": "Fortnite",
}


def find_running_protected_game() -> Optional[str]:
    """Çalışan rekabetçi oyun veya anti-cheat varsa okunabilir adını döndürür."""
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            timeout=3.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode != 0 or not proc.stdout:
            return None
        for line in proc.stdout.splitlines():
            if not line.startswith('"'):
                continue
            exe_name = line.split('"', 2)[1].strip().lower()
            if exe_name in WATCHED_GAME_PROCESSES:
                return WATCHED_GAME_PROCESSES[exe_name]
    except Exception:
        pass
    return None


class GameGuardMonitor:
    """Arka planda çalışan anti-cheat izleyicisi."""

    def __init__(
        self,
        is_enabled_fn: Callable[[], bool],
        on_game_detected: Callable[[str], None],
        interval_sec: float = 4.5,
    ) -> None:
        self._is_enabled_fn = is_enabled_fn
        self._on_game_detected = on_game_detected
        self.interval_sec = interval_sec
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._last_triggered_game: Optional[str] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="SuperDPI-GameGuard", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()

    def _loop(self) -> None:
        while not self._stop_event.wait(self.interval_sec):
            if not self._is_enabled_fn():
                self._last_triggered_game = None
                continue
            game = find_running_protected_game()
            if game and game != self._last_triggered_game:
                self._last_triggered_game = game
                try:
                    self._on_game_detected(game)
                except Exception:
                    pass
            elif not game:
                self._last_triggered_game = None
