"""DPI Motor Yöneticisi (Zapret winws + GoodbyeDPI + Sürücüsüz Yerel Proxy + Başlangıç Görevi)."""

from __future__ import annotations

import atexit
import hashlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from collections import deque
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import httpx

from superdpi import GOODBYEDPI_DIR, PROJECT_ROOT, ZAPRET_DIR, is_admin
from superdpi.native_fragmenter import NativeSNIFragmenterProxy, WindowsSystemProxyHelper
from superdpi.profiles import DPIProfile, get_goodbyedpi_exe, get_profile, get_winws_exe

STARTUP_TASK_NAME = "SuperDPI_Hybrid_AutoStart"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "SuperDPI-Turkey"

# ---------------------------------------------------------------------------
# Sabitlenmiş motor sürümleri + SHA256 manifesti (tedarik zinciri koruması)
# Sürüm yükseltirken: yeni sürümü indir, hash'leri yeniden hesapla, burayı güncelle.
# ---------------------------------------------------------------------------
GOODBYEDPI_TAG = "release-0.2.3rc3-turkey"
GOODBYEDPI_ZIP_URL = (
    "https://github.com/cagritaskn/GoodbyeDPI-Turkey/releases/download/"
    f"{GOODBYEDPI_TAG}/goodbyedpi-0.2.3rc3-turkey.zip"
)
GOODBYEDPI_ZIP_SHA256 = "b1f93b2e9434d93c5321275c4a3d0a87f3b822c552eceabdbeb1610c879e1863"
GOODBYEDPI_FILES: Dict[str, str] = {
    "x86_64/goodbyedpi.exe": "8d412b094bb9c137ff25ba9a794d1122ecc84bb776debff6c249723a13cc31cd",
    "x86_64/WinDivert.dll": "6110bfa44667405179c3e15e12af1b62037e447ed59b054b19042032995e6c7e",
    "x86_64/WinDivert64.sys": "e69b5ba3f0cd6cfb2983e442636e7f0b342b61b15264b0328317d4559c82cf50",
    "x86/goodbyedpi.exe": "66e202c9fce9e769e2bc791b7fd6f56f21eab59f607f4ed0724e0c68c430dd1f",
    "x86/WinDivert.dll": "625ffdd95bfabff32d0e8a95beabcd303c01c8bba73b90402d4e84d6e15dd8e5",
    "x86/WinDivert32.sys": "29ca5ceb59c9c6993a349e82b1fd46078e6f8a302764153ab84fa22e382fcdca",
    "x86/WinDivert64.sys": "e69b5ba3f0cd6cfb2983e442636e7f0b342b61b15264b0328317d4559c82cf50",
}

ZAPRET_COMMIT = "caf11b2d799325453e7eb9faa7217f771a268bfb"
ZAPRET_RAW_BASE = f"https://raw.githubusercontent.com/bol-van/zapret-win-bundle/{ZAPRET_COMMIT}/zapret-winws/"
ZAPRET_FILES: Dict[str, str] = {
    "winws.exe": "2da71e80878dc270ac83f5893ecbb841f9752a57f1da8ff9325636b4346bc632",
    "cygwin1.dll": "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    "WinDivert.dll": "16abd6a029e65557c6a309bea7b13bf81fff4e193567582e1cddbf6719f323e0",
    "WinDivert64.sys": "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    "windivert.filter/windivert_part.discord_media.txt": "2f2deaf49ed68eb684258497134181753188f2b475161deb244488a53872b7c5",
    "windivert.filter/windivert_part.stun.txt": "2a14f470b00cd9704003e0cade500086398f9222c858d9ae944bdeb89f520595",
    "windivert.filter/windivert_part.quic_initial_ietf.txt": "f243ddc22758b9e04838211a3815e43fb3abe615e6be29e6a812ae4c72b392e0",
    "files/quic_initial_www_google_com.bin": "f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def verify_files(root: Path, manifest: Dict[str, str]) -> Tuple[bool, str]:
    """Manifestteki her dosyanın var olduğunu ve SHA256'sının tuttuğunu doğrular."""
    for rel, expected in manifest.items():
        path = root / rel
        if not path.is_file():
            return False, f"Eksik motor dosyası: {path}"
        if sha256_file(path) != expected:
            return False, f"Motor dosyası doğrulanamadı (değiştirilmiş olabilir): {path}"
    return True, "SHA256 doğrulandı"


def http_get_bytes(url: str) -> bytes:
    """Testlerde değiştirilebilmesi için tek indirme noktası."""
    with httpx.Client(follow_redirects=True, timeout=60.0, headers={"User-Agent": "SuperDPI-Turkey"}) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.content


def _install_staged(staging: Path, target: Path) -> None:
    for src in staging.rglob("*"):
        if src.is_file():
            dst = target / src.relative_to(staging)
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)


def install_goodbyedpi(target: Path = GOODBYEDPI_DIR) -> None:
    raw = http_get_bytes(GOODBYEDPI_ZIP_URL)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != GOODBYEDPI_ZIP_SHA256:
        raise ValueError(f"GoodbyeDPI arşivi SHA256 uyuşmuyor ({digest[:16]}…) — kurulum iptal edildi")
    with tempfile.TemporaryDirectory(prefix="superdpi_gdpi_") as tmp:
        staging = Path(tmp)
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            zf.extractall(staging)
        items = list(staging.iterdir())
        if len(items) == 1 and items[0].is_dir():
            staging = items[0]
        ok, msg = verify_files(staging, GOODBYEDPI_FILES)
        if not ok:
            raise ValueError(msg)
        _install_staged(staging, target)


def install_zapret(target: Path = ZAPRET_DIR) -> None:
    with tempfile.TemporaryDirectory(prefix="superdpi_zapret_") as tmp:
        staging = Path(tmp)
        for rel, expected in ZAPRET_FILES.items():
            data = http_get_bytes(ZAPRET_RAW_BASE + rel)
            digest = hashlib.sha256(data).hexdigest()
            if digest != expected:
                raise ValueError(f"Zapret dosyası SHA256 uyuşmuyor: {rel} — kurulum iptal edildi")
            dst = staging / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        _install_staged(staging, target)


def is_protected_install_location(path: Path) -> bool:
    """Standart kullanıcının yazamadığı Program Files altında mı? (Yüksek yetkili oto-başlatma için şart)"""
    try:
        resolved = path.resolve()
    except OSError:
        return False
    for var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"):
        root = os.environ.get(var)
        if not root:
            continue
        try:
            resolved.relative_to(Path(root).resolve())
            return True
        except ValueError:
            continue
    return False


def autostart_command() -> str:
    """Oturum açılışında çalışacak komut satırı."""
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" --minimized --autostart-connect'
    pythonw = Path(sys.executable).with_name("pythonw.exe")
    if pythonw.exists():
        return f'"{pythonw}" -m superdpi --minimized --autostart-connect'
    return f'"{PROJECT_ROOT / "Baslat.bat"}" --minimized'


def start_stderr_drain(proc: subprocess.Popen, max_lines: int = 50) -> Tuple[threading.Thread, deque]:
    """Motorun stderr borusunu arka planda sürekli boşaltır; son `max_lines` satırı saklar.

    Okunmayan bir PIPE dolduğunda (Windows'ta ~4 KB) motor bir sonraki stderr yazımında BLOKLANIR ve
    DPI aşma sessizce durur. Bu yüzden boru her zaman okunur; erken kapanmada hata metni kuyruktan alınır.
    """
    tail: deque = deque(maxlen=max_lines)

    def _drain() -> None:
        stream = proc.stderr
        if stream is None:
            return
        try:
            for raw in iter(stream.readline, b""):
                tail.append(raw.decode("utf-8", errors="ignore").rstrip())
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    t = threading.Thread(target=_drain, name="SuperDPI-EngineStderr", daemon=True)
    t.start()
    return t, tail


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
        """Eksik veya bozuk/değiştirilmiş motorları SABİT sürümden indirir; SHA256 tutmazsa hiçbir şey kurmaz."""
        try:
            if not get_goodbyedpi_exe().exists() or not verify_files(GOODBYEDPI_DIR, GOODBYEDPI_FILES)[0]:
                self.log(f"GoodbyeDPI-Turkey ({GOODBYEDPI_TAG}) indiriliyor ve doğrulanıyor...")
                install_goodbyedpi()
            if not get_winws_exe().exists() or not verify_files(ZAPRET_DIR, ZAPRET_FILES)[0]:
                self.log(f"Zapret winws ({ZAPRET_COMMIT[:10]}) indiriliyor ve doğrulanıyor...")
                install_zapret()
            ok, status = self.engines_installed()
            if not ok:
                return ok, status
            ok_g, msg_g = verify_files(GOODBYEDPI_DIR, GOODBYEDPI_FILES)
            ok_z, msg_z = verify_files(ZAPRET_DIR, ZAPRET_FILES)
            if not (ok_g and ok_z):
                return False, "; ".join(m for ok_, m in ((ok_g, msg_g), (ok_z, msg_z)) if not ok_)
            return True, f"{status} (SHA256 doğrulandı)"
        except Exception as exc:
            return False, f"Motor indirme hatası: {exc}"

    @staticmethod
    def verify_profile_integrity(profile: DPIProfile) -> Tuple[bool, str]:
        """Profilin çalıştıracağı motorların sabitlenmiş SHA256 değerleriyle eşleştiğini doğrular."""
        for spec in profile.build_commands():
            exe = Path(spec.executable).resolve()
            if exe.is_relative_to(ZAPRET_DIR.resolve()):
                ok, msg = verify_files(ZAPRET_DIR, ZAPRET_FILES)
            elif exe.is_relative_to(GOODBYEDPI_DIR.resolve()):
                arch = exe.parent.name
                ok, msg = verify_files(
                    GOODBYEDPI_DIR, {k: v for k, v in GOODBYEDPI_FILES.items() if k.startswith(f"{arch}/")}
                )
            else:
                ok, msg = False, f"Bilinmeyen motor yolu: {exe}"
            if not ok:
                return False, msg
        return True, "SHA256 doğrulandı"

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
        # Kilit ALINMAZ: arayüz bunu ana iş parçacığında her 2 sn'de çağırır; start_profile kilidi
        # saniyelerce (motor indirmede dakikalarca) tutabildiği için kilit beklemek arayüzü dondurur.
        # Alanların anlık kopyası okunur (CPython'da referans okuma atomiktir).
        proxy = self._native_proxy
        procs = list(self._procs)
        profile = self._active_profile
        proxy_ok = bool(proxy and proxy.is_running)
        alive = [p for p in procs if p.poll() is None]
        procs_ok = len(alive) > 0 and len(alive) == len(procs)
        if profile and profile.uses_native_proxy and procs:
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
                    self.stop_all(quiet=True)
                    return False, eng_msg

            # Yönetici yetkisiyle çalıştırmadan ÖNCE ikili dosyaları ve sürücüyü doğrula
            # (kullanıcı klasöründeki değiştirilmiş bir winws.exe yönetici olarak çalışmasın)
            ok_int, int_msg = self.verify_profile_integrity(profile)
            if not ok_int:
                self.stop_all(quiet=True)
                return False, f"{int_msg}. 'Motorları İndir / Onar' ile yeniden indirin."

            # Eski çakışan servis/işlemleri temizle
            self.cleanup_conflicting_services(unload_driver=False)
            time.sleep(0.25)

            specs = profile.build_commands()
            flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            started: List[subprocess.Popen] = []
            drains: Dict[int, Tuple[threading.Thread, deque]] = {}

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
                    drains[id(proc)] = start_stderr_drain(proc)

                time.sleep(0.75)
                for proc in started:
                    rc = proc.poll()
                    if rc is not None:
                        drain_thread, tail = drains[id(proc)]
                        drain_thread.join(timeout=1.0)
                        err_txt = " ".join(line for line in tail if line).strip()
                        for p in started:
                            if p.poll() is None:
                                p.terminate()
                        self.stop_all(quiet=True)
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
                self.stop_all(quiet=True)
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
    def _task_exists() -> bool:
        if os.name != "nt":
            return False
        res = subprocess.run(
            ["schtasks", "/Query", "/TN", STARTUP_TASK_NAME],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return res.returncode == 0

    @staticmethod
    def _run_value_exists() -> bool:
        if os.name != "nt":
            return False
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
                winreg.QueryValueEx(key, RUN_VALUE_NAME)
            return True
        except OSError:
            return False

    @staticmethod
    def _set_run_value(command: Optional[str]) -> None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            if command is None:
                try:
                    winreg.DeleteValue(key, RUN_VALUE_NAME)
                except FileNotFoundError:
                    pass
            else:
                winreg.SetValueEx(key, RUN_VALUE_NAME, 0, winreg.REG_SZ, command)

    @classmethod
    def is_autostart_installed(cls) -> bool:
        return cls._run_value_exists() or cls._task_exists()

    @classmethod
    def unsafe_elevated_task_present(cls) -> bool:
        """Eski sürümlerin kurduğu, yazılabilir klasördeki exe'yi yönetici olarak çalıştıran görev var mı?"""
        return cls._task_exists() and not is_protected_install_location(PROJECT_ROOT)

    @staticmethod
    def choose_autostart_method(elevated: bool, install_dir: Optional[Path] = None) -> str:
        """'task' (yüksek yetki, sadece Program Files altında) veya 'run' (HKCU Run kaydı, yetki gerekmez)."""
        target = install_dir if install_dir is not None else PROJECT_ROOT
        return "task" if elevated and is_protected_install_location(target) else "run"

    @classmethod
    def set_autostart(cls, enable: bool, elevated: bool = False) -> Tuple[bool, str]:
        """Oturum açılışında otomatik başlatmayı kurar/kaldırır.

        Yüksek yetkili zamanlanmış görev (/RL HIGHEST) YALNIZCA uygulama Program Files altındaysa kurulur:
        kullanıcı klasöründeki bir exe'yi her açılışta yönetici olarak çalıştırmak, kullanıcı yetkisindeki
        herhangi bir zararlının exe'yi değiştirip yönetici olmasına izin verirdi.
        """
        if os.name != "nt":
            return False, "Yalnızca Windows desteklenir."
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        def _delete_task() -> bool:
            if not cls._task_exists():
                return True
            res = subprocess.run(
                ["schtasks", "/Delete", "/TN", STARTUP_TASK_NAME, "/F"], capture_output=True, creationflags=flags
            )
            return res.returncode == 0

        if not enable:
            cls._set_run_value(None)
            if not _delete_task():
                return False, "Başlangıç kaydı kaldırıldı ama eski yüksek yetkili görev için Yönetici yetkisi gerekiyor."
            return True, "Windows açılışında otomatik başlatma kaldırıldı."

        cmd = autostart_command()
        method = cls.choose_autostart_method(elevated)
        if method == "task":
            if not is_admin():
                return False, "Yüksek yetkili otomatik başlatma görevi için Yönetici yetkisi gereklidir."
            res = subprocess.run(
                ["schtasks", "/Create", "/TN", STARTUP_TASK_NAME, "/TR", cmd, "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"],
                capture_output=True,
                text=True,
                errors="replace",
                creationflags=flags,
            )
            if res.returncode != 0:
                return False, f"Görev oluşturulamadı: {(res.stderr or res.stdout or '').strip()}"
            cls._set_run_value(None)
            return True, "Windows açılışında otomatik başlatma (Yüksek Yetki) etkinleştirildi."

        cls._set_run_value(cmd)
        task_removed = _delete_task()
        msg = "Windows açılışında otomatik başlatma (sürücüsüz, normal yetki) etkinleştirildi."
        if elevated:
            msg += (
                " Not: Çekirdek (WinDivert) profilleri için yüksek yetkili başlatma yalnızca uygulama "
                "'Program Files' klasörü altındayken kurulur; şu an açılışta yönetici yetkisi olmadan başlar."
            )
        if not task_removed:
            msg += " Eski yüksek yetkili görevi kaldırmak için uygulamayı bir kez Yönetici olarak açıp tekrar kaydedin."
        return True, msg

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
