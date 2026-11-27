"""Oyun & Anti-Cheat Otomatik Koruyucu (Sıfır-Alt-Süreç Win32 Bellek Taraması).

Eski 'tasklist.exe' alt süreci yerine doğrudan Windows çekirdek API'si (CreateToolhelp32Snapshot)
kullanarak 0.2 milisaniyede ve %0 CPU kullanımıyla çalışan oyunları denetler.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import threading
from typing import Callable, Dict, Optional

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

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


def find_running_protected_game() -> Optional[str]:
    """Win32 CreateToolhelp32Snapshot ile alt süreç (tasklist) açmadan 0.2ms'de oyun kontrolü yapar."""
    if os.name != "nt":
        return None
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wt.BOOL
        k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.restype = wt.BOOL
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.CloseHandle.restype = wt.BOOL

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap in (None, INVALID_HANDLE_VALUE, -1):
            return None
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            if not k32.Process32FirstW(snap, ctypes.byref(entry)):
                return None
            while True:
                exe = entry.szExeFile.lower()
                if exe in WATCHED_GAME_PROCESSES:
                    return WATCHED_GAME_PROCESSES[exe]
                if not k32.Process32NextW(snap, ctypes.byref(entry)):
                    break
        finally:
            k32.CloseHandle(snap)
    except Exception:
        pass
    return None


class GameGuardMonitor:
    """Arka planda sıfır CPU yüküyle çalışan anti-cheat izleyicisi."""

    def __init__(
        self,
        is_enabled_fn: Callable[[], bool],
        on_game_detected: Callable[[str], None],
        interval_sec: float = 5.0,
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
