"""DPI Motor Yöneticisi (Zapret winws + GoodbyeDPI + Sürücüsüz Yerel Proxy + Başlangıç Görevi)."""

from __future__ import annotations

import atexit
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from pathlib import Path
from typing import Callable, List, Optional, Tuple

import httpx

from superdpi import GOODBYEDPI_DIR, PROJECT_ROOT, ZAPRET_DIR, is_admin
from superdpi.native_fragmenter import NativeSNIFragmenterProxy, WindowsSystemProxyHelper
from superdpi.profiles import DPIProfile, get_goodbyedpi_exe, get_profile, get_winws_exe

STARTUP_TASK_NAME = "SuperDPI_Hybrid_AutoStart"


class EngineManager:
    """Çift motorlu süreç yaşam döngüsünü, WinDivert temizliğini ve başlangıç görevini yönetir."""

    def __init__(self, on_log: Optional[Callable[[str], None]] = None) -> None:
        self._on_log = on_log
        self._procs: List[subprocess.Popen] = []
        self._native_proxy: Optional[NativeSNIFragmenterProxy] = None
        self._active_profile: Optional[DPIProfile] = None
        self._lock = threading.RLock()
        # Önceki beklenmedik kapanmalardan kalma sistem proxy ayarını temizle
        WindowsSystemProxyHelper.disable_if_ours(8881)
        atexit.register(self.stop_all)

    def log(self, msg: str) -> None:
        if self._on_log:
            try:
                self._on_log(msg)
            except Exception:
                pass

    @staticmethod
    def engines_installed() -> Tuple[bool, str]:
        winws = get_winws_exe()
        gdpi = get_goodbyedpi_exe()
        missing = []
        if not winws.exists():
            missing.append("Zapret (winws.exe)")
        if not gdpi.exists():
            missing.append("GoodbyeDPI (goodbyedpi.exe)")
        if missing:
            return False, f"Eksik motorlar: {', '.join(missing)}"
        return True, "Zapret + GoodbyeDPI + Sürücüsüz Motor hazır."

    def ensure_engines_downloaded(self) -> Tuple[bool, str]:
        """Motor dosyaları silinmişse GitHub resmi kaynaklarından otomatik indirir."""
        ok, status = self.engines_installed()
        if ok:
            return True, status

        try:
            if not get_goodbyedpi_exe().exists():
                self.log("GoodbyeDPI-Turkey resmi sürümü indiriliyor...")
                GOODBYEDPI_DIR.mkdir(parents=True, exist_ok=True)
                with httpx.Client(follow_redirects=True, timeout=30.0) as client:
                    rel = client.get(
                        "https://api.github.com/repos/cagritaskn/GoodbyeDPI-Turkey/releases/latest",
                        headers={"User-Agent": "SuperDPI-Hybrid"},
                    ).json()
                    zip_url = next(a["browser_download_url"] for a in rel["assets"] if a["name"].endswith(".zip"))
                    raw_zip = Path(tempfile.gettempdir()) / "superdpi_gdpi.zip"
                    raw_zip.write_bytes(client.get(zip_url).content)
                extract_tmp = Path(tempfile.gettempdir()) / "superdpi_gdpi_ext"
                if extract_tmp.exists():
                    shutil.rmtree(extract_tmp, ignore_errors=True)
                with zipfile.ZipFile(raw_zip, "r") as zf:
                    zf.extractall(extract_tmp)
                items = list(extract_tmp.iterdir())
                src_root = items[0] if (len(items) == 1 and items[0].is_dir()) else extract_tmp
                shutil.copytree(src_root, GOODBYEDPI_DIR, dirs_exist_ok=True)
                shutil.rmtree(extract_tmp, ignore_errors=True)
                raw_zip.unlink(missing_ok=True)

            if not get_winws_exe().exists():
                self.log("Zapret (winws) resmi paketi indiriliyor...")
                ZAPRET_DIR.mkdir(parents=True, exist_ok=True)
                tmp_clone = Path(tempfile.gettempdir()) / "superdpi_zapret_sparse"
                if tmp_clone.exists():
                    shutil.rmtree(tmp_clone, ignore_errors=True)
                subprocess.run(
                    [
                        "git",
                        "clone",
                        "--depth",
                        "1",
                        "--filter=blob:none",
                        "--sparse",
                        "https://github.com/bol-van/zapret-win-bundle.git",
                        str(tmp_clone),
                    ],
                    check=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                subprocess.run(
                    ["git", "sparse-checkout", "set", "zapret-winws", "files"],
                    cwd=str(tmp_clone),
                    check=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if (tmp_clone / "zapret-winws").exists():
                    shutil.copytree(tmp_clone / "zapret-winws", ZAPRET_DIR, dirs_exist_ok=True)
                if (tmp_clone / "files").exists():
                    shutil.copytree(tmp_clone / "files", ZAPRET_DIR / "files", dirs_exist_ok=True)
                shutil.rmtree(tmp_clone, ignore_errors=True)

            return self.engines_installed()
        except Exception as exc:
            return False, f"Motor indirme hatası: {exc}"

    @property
    def active_profile(self) -> Optional[DPIProfile]:
        return self._active_profile

    @property
    def active_learned_store(self):
        if self._native_proxy is not None:
            return self._native_proxy.store
        return None

    @property
    def is_running(self) -> bool:
        with self._lock:
            proxy_ok = bool(self._native_proxy and self._native_proxy.is_running)
            alive = [p for p in self._procs if p.poll() is None]
            procs_ok = len(alive) > 0 and len(alive) == len(self._procs)
            if self._active_profile and self._active_profile.uses_native_proxy and self._procs:
                return proxy_ok and procs_ok
            return proxy_ok or procs_ok

    def cleanup_conflicting_services(self, unload_driver: bool = False) -> None:
        """Sistemde eskiden kalma çakışan GoodbyeDPI / Zapret süreçlerini ve servislerini durdurur."""
        if os.name != "nt" or not is_admin():
            return
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for svc in ("GoodbyeDPI", "zapret", "winws1", "winws2"):
            subprocess.run(["sc", "stop", svc], capture_output=True, creationflags=flags)
        for img in ("goodbyedpi.exe", "winws.exe", "winws2.exe"):
            subprocess.run(["taskkill", "/F", "/IM", img], capture_output=True, creationflags=flags)
        if unload_driver:
            for drv in ("WinDivert", "WinDivert14", "windivert"):
                subprocess.run(["sc", "stop", drv], capture_output=True, creationflags=flags)

    def start_profile(self, profile_id: str, set_system_proxy: bool = True, quiet: bool = False) -> Tuple[bool, str]:
        """Seçilen profili (tekli motor, çift motorlu hibrit veya sürücüsüz proxy) başlatır."""
        with self._lock:
            self.stop_all(quiet=True)
            profile = get_profile(profile_id)

            if profile.requires_admin and not is_admin():
                return (
                    False,
                    f"'{profile.name}' çekirdek paket filtresi (WinDivert) için Yönetici yetkisi gerektirir. "
                    "Lütfen üstteki 'Yönetici Olarak Yeniden Başlat' butonuna tıklayın veya 'Sürücüsüz Mod'u seçin.",
                )

            if profile.uses_native_proxy:
                try:
                    proxy = NativeSNIFragmenterProxy(
                        host="127.0.0.1",
                        port=8881,
                        set_system_proxy=set_system_proxy,
                        smart_autopilot=profile.smart_autopilot,
                        on_log=None if quiet else self.log,
                    )
                    proxy.start()
                    self._native_proxy = proxy
                    if not quiet:
                        mode_lbl = "Akıllı Oto-Pilot" if profile.smart_autopilot else "Sürücüsüz Mikro-Bölme"
                        self.log(f"[AKTİF] {mode_lbl} başlatıldı (127.0.0.1:{proxy.port}).")
                except Exception as exc:
                    return False, f"Oto-Pilot / Vekil sunucu başlatılamadı: {exc}"

                specs = profile.build_commands()
                if not specs:
                    self._active_profile = profile
                    return True, f"{profile.name} aktif."

            ok_eng, eng_msg = self.engines_installed()
            if not ok_eng:
                if not quiet:
                    self.log("[İndirici] Çekirdek motorları eksik, GitHub resmi depolarından otomatik indiriliyor...")
                ok_eng, eng_msg = self.ensure_engines_downloaded()
                if not ok_eng:
                    return False, eng_msg

            # Eski çakışan servis/işlemleri temizle
            self.cleanup_conflicting_services(unload_driver=False)
            time.sleep(0.25)

            specs = profile.build_commands()
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            started: List[subprocess.Popen] = []

            try:
                for spec in specs:
                    cmd = [str(spec.executable)] + spec.args
                    if not quiet:
                        self.log(f"Başlatılıyor: {spec.executable.name} {' '.join(spec.args[:5])} ...")
                    proc = subprocess.Popen(
                        cmd,
                        cwd=str(spec.cwd),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        creationflags=flags,
                    )
                    started.append(proc)

                time.sleep(0.75)
                for proc in started:
                    rc = proc.poll()
                    if rc is not None:
                        err_txt = ""
                        if proc.stderr:
                            try:
                                err_txt = proc.stderr.read().decode("utf-8", errors="ignore").strip()
                            except Exception:
                                pass
                        for p in started:
                            if p.poll() is None:
                                p.terminate()
                        return False, f"Motor erken kapandı (Kod {rc}). {err_txt[:180]}"

                self._procs = started
                self._active_profile = profile
                if not quiet:
                    self.log(f"[AKTİF] {profile.name} sorunsuz çalışıyor ({len(started)} aktif motor).")
                return True, f"{profile.name} aktif."
            except Exception as exc:
                for p in started:
                    try:
                        p.terminate()
                    except Exception:
                        pass
                return False, f"Motor başlatma hatası: {exc}"

    def stop_all(self, unload_driver: bool = False, quiet: bool = False) -> None:
        """Aktif tüm motorları ve vekil sunucuları güvenli şekilde durdurur."""
        with self._lock:
            if self._native_proxy is not None:
                try:
                    self._native_proxy.stop()
                except Exception:
                    pass
                self._native_proxy = None

            for proc in self._procs:
                if proc.poll() is None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
            self._procs.clear()
            prev = self._active_profile
            self._active_profile = None

            if unload_driver:
                self.cleanup_conflicting_services(unload_driver=True)

            if prev and not quiet:
                self.log(f"[DURDURULDU] {prev.name} kapatıldı.")

    @staticmethod
    def is_autostart_installed() -> bool:
        if os.name != "nt":
            return False
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", STARTUP_TASK_NAME],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return res.returncode == 0

    @classmethod
    def set_autostart(cls, enable: bool) -> Tuple[bool, str]:
        """Windows açılışında Yönetici yetkisiyle sistem tepsisinde otomatik başlatma görevi kurar/kaldırır."""
        if os.name != "nt":
            return False, "Yalnızca Windows desteklenir."
        if not is_admin():
            return False, "Otomatik başlatma görevi için Yönetici yetkisi gereklidir."

        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if not enable:
            subprocess.run(["schtasks", "/Delete", "/TN", STARTUP_TASK_NAME, "/F"], capture_output=True, creationflags=flags)
            return True, "Windows başlangıç görevi kaldırıldı."

        launcher = PROJECT_ROOT / "Baslat.bat"
        pythonw = Path(sys.executable).with_name("pythonw.exe")
        if pythonw.exists() and not getattr(sys, "frozen", False):
            cmd_tr = f'"{pythonw}" -m superdpi --minimized --autostart-connect'
        elif getattr(sys, "frozen", False):
            cmd_tr = f'"{sys.executable}" --minimized --autostart-connect'
        else:
            cmd_tr = f'"{launcher}" --minimized'

        res = subprocess.run(
            [
                "schtasks",
                "/Create",
                "/TN",
                STARTUP_TASK_NAME,
                "/TR",
                cmd_tr,
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ],
            capture_output=True,
            text=True,
            creationflags=flags,
        )
        if res.returncode == 0:
            return True, "Windows açılışında otomatik başlatma (Yüksek Yetki / Sistem Tepsisi) etkinleştirildi."
        return False, f"Görev oluşturulamadı: {res.stderr.strip()}"

    @staticmethod
    def relaunch_as_admin() -> bool:
        """Uygulamayı Windows UAC onayıyla Yönetici olarak yeniden başlatır."""
        if os.name != "nt":
            return False
        try:
            import ctypes

            pythonw = Path(sys.executable).with_name("pythonw.exe")
            exe = str(pythonw if pythonw.exists() else Path(sys.executable))
            if getattr(sys, "frozen", False):
                params = ""
            else:
                params = f'-m superdpi'
            rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, str(PROJECT_ROOT), 1)
            return int(rc) > 32
        except Exception:
            return False
