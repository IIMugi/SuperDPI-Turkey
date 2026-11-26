"""Akıllı Oto-Pilot (Per-Domain Adaptive Bypass) + Sürücüsüz Mikro-SNI Parçalayıcı.

Nasıl Çalışır?
1. Normal sitelere (Instagram, YouTube, Google, Bankalar, .tr siteleri vb.) ASLA dokunmaz;
   %100 ham Superonline bağlantısıyla (DIRECT) geçirir — Instagram/sosyal medya asla kopmaz!
2. İlk kez girilen bilinmeyen bir sitede tarayıcının gönderdiği TLS ClientHello paketini RAM'de tutar:
   - Adım 1 (DIRECT): Önce normal internetten dener (~1.0 sn). Sunucu gerçek TLS ServerHello (0x16 0x03)
     dönerse siteyi 'DIRECT' (Normal) olarak öğrenir ve hiç paket bölmeden aktarır.
   - Adım 2 (SPLIT_FAST - GoodbyeDPI Tarzı Hızlı Bölme): Adım 1'de Superonline RST (10054), sahte sertifika,
     HTTP engel sayfası veya zaman aşımı olursa TARAYICIYA HATA YANSITMADAN Şifreli DoH IP'si üzerinden
     3 parçalı hızlı SNI bölme dener. Açılırsa 'SPLIT_FAST' olarak hafızaya alır!
   - Adım 3 (MICRO_2B - Derin 2-Bayt DPI Taşırma): Adım 2 de Superonline durum bilgili DPI'ına takılırsa,
     yine tarayıcı bağlantısını koparmadan 1ms zamanlayıcılı 2-bayt mikro segmentleme ile açar ve
     bu siteyi 'MICRO_2B' olarak kalıcı hafızaya (config/learned_domains.json) kaydeder!
3. İkinci girişten itibaren o site için doğrudan çalışan yöntemi 0 deneme kaybıyla anında kullanır.
"""

from __future__ import annotations

import asyncio
import atexit
import ipaddress
import json
import os
import re
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Callable, Dict, Optional, Set, Tuple

from superdpi import CONFIG_DIR, ensure_auto_blocked_file
from superdpi.doh_resolver import DoHResolver

LEARNED_DOMAINS_FILE = CONFIG_DIR / "learned_domains.json"
SAFE_HOSTS_FILE = CONFIG_DIR / "safe_direct_hosts.txt"
AUTO_BLOCKED_FILE = CONFIG_DIR / "auto_blocked_hosts.txt"

STRATEGY_DIRECT = "DIRECT"
STRATEGY_SPLIT_FAST = "SPLIT_FAST"
STRATEGY_MICRO_2B = "MICRO_2B"


class SelfLoopError(ConnectionError):
    """Proxy'nin kendi dinleme adresine geri bağlanma girişimi (sonsuz döngü / bağlantı fırtınası)."""


def is_loopback_host(host: str) -> bool:
    """'localhost', 127.0.0.0/8, ::1 veya 0.0.0.0 gibi bu makineyi gösteren hedefleri tanır."""
    h = host.strip().strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


_HOP_BY_HOP_HEADERS = (b"connection", b"proxy-connection", b"keep-alive")


def rewrite_http_request_header(header: bytes, obfuscate_host: bool) -> bytes:
    """Düz HTTP isteğini tek-istek-tek-bağlantı olacak şekilde yeniden yazar.

    Proxy yalnızca ilk isteğin Host başlığına bakarak üst bağlantıyı açar; tarayıcı aynı proxy
    bağlantısından başka bir siteye ikinci istek gönderirse yanlış sunucuya gider. Bu yüzden
    hop-by-hop başlıklar atılır ve 'Connection: close' eklenir (RFC 9112 §9.6).
    """
    lines = header.split(b"\r\n")
    names = [ln.split(b":", 1)[0].strip().lower() for ln in lines[1:] if ln]
    is_upgrade = b"upgrade" in names
    out = [lines[0]]
    for line in lines[1:]:
        if not line:
            continue
        name = line.split(b":", 1)[0].strip().lower()
        if name in _HOP_BY_HOP_HEADERS and not is_upgrade:
            continue
        if obfuscate_host and name == b"host":
            line = b"hoSt:" + line.split(b":", 1)[1]
        out.append(line)
    if not is_upgrade:
        out.append(b"Connection: close")
    return b"\r\n".join(out) + b"\r\n\r\n"


def get_base_domain(host: str) -> str:
    """Alt alan adlarını (örn. www.instagram.com -> instagram.com, ei.phncdn.com -> phncdn.com) kök etki alanına indirger."""
    h = host.strip().lower().rstrip(".")
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    # com.tr, gov.tr, edu.tr, org.tr, co.uk gibi çift uzantılar
    if parts[-1] in ("tr", "uk", "au", "jp", "br") and len(parts[-2]) <= 3 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def find_tls_sni_bounds(data: bytes) -> Optional[Tuple[int, int]]:
    """TLS ClientHello kaydı içindeki SNI alan adının tam başlangıç ve bitiş bayt indekslerini (host_start, host_end) bulur."""
    if len(data) < 43 or data[0] != 0x16 or data[1] != 0x03:
        return None

    record_len = struct.unpack("!H", data[3:5])[0]
    end = min(len(data), 5 + record_len)
    if data[5] != 0x01:
        return None

    pos = 5 + 4 + 2 + 32
    if pos >= end:
        return None

    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 2 > end:
        return None

    cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > end:
        return None

    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > end:
        return None

    ext_total_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    ext_end = min(end, pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
        ext_data_start = pos + 4
        if ext_type == 0x0000 and ext_data_start + 5 <= ext_end:
            name_len = struct.unpack("!H", data[ext_data_start + 3 : ext_data_start + 5])[0]
            host_start = ext_data_start + 5
            host_end = host_start + name_len
            if host_end <= ext_end and name_len >= 2:
                return (host_start, host_end)
        pos = ext_data_start + ext_len

    return None


def find_tls_sni_split_offsets(data: bytes) -> Optional[Tuple[int, int]]:
    """TLS ClientHello kaydı içindeki SNI alan adının orta noktasını bulur."""
    bounds = find_tls_sni_bounds(data)
    if bounds is not None:
        h_start, h_end = bounds
        if h_end - h_start >= 4:
            return (2, h_start + ((h_end - h_start) // 2))
    if len(data) >= 43 and data[0] == 0x16 and data[1] == 0x03 and data[5] == 0x01:
        return (2, min(17, len(data) // 2))
    return None


class LearnedDomainStore:
    """Hangi sitenin normal açıldığını, hangisinin hangi DPI yöntemiyle açıldığını öğrenip diske kaydeder."""

    # Başlangıçta bilinen güvenli ve bilinen derin DPI siteleri
    DEFAULT_SAFE_SUFFIXES = (".gov.tr", ".edu.tr", ".bel.tr", ".pol.tr", ".tsk.tr", ".k12.tr")

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._routes: Dict[str, str] = {}
        self._safe_bases: Set[str] = set()
        self._load()

    def _load(self) -> None:
        if SAFE_HOSTS_FILE.exists():
            for line in SAFE_HOSTS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
                d = line.strip().lower()
                if d and not d.startswith("#"):
                    self._safe_bases.add(get_base_domain(d))

        if LEARNED_DOMAINS_FILE.exists():
            try:
                data = json.loads(LEARNED_DOMAINS_FILE.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._routes.update({str(k): str(v) for k, v in data.items()})
            except Exception:
                pass

    def save(self) -> None:
        with self._lock:
            payload = dict(self._routes)

        def _write_disk() -> None:
            try:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                LEARNED_DOMAINS_FILE.write_text(
                    json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
                )
            except Exception:
                pass

        # Asenkron ağ döngüsünü (event loop) disk yazımıyla ASLA bloklama!
        threading.Thread(target=_write_disk, daemon=True).start()

    def get_strategy(self, host: str) -> Optional[str]:
        h = host.strip().lower().rstrip(".")
        if h.endswith(self.DEFAULT_SAFE_SUFFIXES):
            return STRATEGY_DIRECT
        base = get_base_domain(h)
        if base in self._safe_bases:
            return STRATEGY_DIRECT
        with self._lock:
            return self._routes.get(h) or self._routes.get(base)

    def record_strategy(self, host: str, strategy: str) -> None:
        base = get_base_domain(host)
        with self._lock:
            prev = self._routes.get(base)
            self._routes[base] = strategy
        if prev != strategy:
            self.save()
            # Eğer engelli bir site keşfedildiyse çekirdek Zapret listesine de ekle
            if strategy != STRATEGY_DIRECT:
                try:
                    existing = set()
                    ensure_auto_blocked_file(AUTO_BLOCKED_FILE)
                    if AUTO_BLOCKED_FILE.exists():
                        existing = set(AUTO_BLOCKED_FILE.read_text(encoding="utf-8", errors="ignore").splitlines())
                    if base not in existing:
                        with AUTO_BLOCKED_FILE.open("a", encoding="utf-8") as f:
                            f.write(f"{base}\n")
                except Exception:
                    pass

    def delete_domain(self, host: str) -> None:
        base = get_base_domain(host)
        with self._lock:
            self._routes.pop(host.strip().lower(), None)
            self._routes.pop(base, None)
        self.save()

    def clear_all(self) -> None:
        with self._lock:
            self._routes.clear()
        self.save()

    def summary_dict(self) -> Dict[str, str]:
        with self._lock:
            return dict(self._routes)


class WindowsSystemProxyHelper:
    """Kapanma/Çökme Korumalı (PAC + Fallback DIRECT) Windows Vekil Sunucu Yöneticisi.

    Kritik Güvenlik Mimarisi:
    Klasik 'ProxyEnable=1' kullanıldığında bilgisayar uygulama açıkken kapatılırsa (Windows Shutdown),
    ertesi gün uygulama çalışmadığında tarayıcılar 127.0.0.1:8881'e gitmeye çalışıp interneti keser!
    Bunun yerine 'AutoConfigURL = http://127.0.0.1:8881/proxy.pac' ('PROXY 127.0.0.1:8881; DIRECT')
    kullanılır:
    - Uygulama açıkken tüm trafik Akıllı Oto-Pilot (127.0.0.1:8881) üzerinden geçer.
    - Uygulama kapalıyken (PC yeniden başladığında, elektrik kesildiğinde veya Görev Yöneticisi'nden
      kapatıldığında) tarayıcı 0.5 ms içinde otomatik olarak 'DIRECT' (Normal İnternet) moduna düşer;
      internet ASLA kesilmez!
    """

    REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    RUNONCE_PATH = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
    _ctrl_handler_ref = None

    @classmethod
    def build_pac_script(
        cls,
        host: str = "127.0.0.1",
        port: int = 8881,
        extra_direct_domains: Optional[Set[str]] = None,
    ) -> bytes:
        # Yüksek bant genişlikli hız testi, video CDN ve Türkiye siteleri Python proxy'ye HİÇ girmeden
        # %100 donanım hızıyla doğrudan (DIRECT) çıkar -> %0 CPU kullanımı, 0 kasma!
        direct_Check = [
            "*.local",
            "*.gov.tr",
            "*.edu.tr",
            "*.com.tr",
            "*.net.tr",
            "*.org.tr",
            "*.bel.tr",
            "*instagram.com",
            "*.cdninstagram.com",
            "*.fbcdn.net",
            "*facebook.com",
            "*whatsapp.com",
            "*youtube.com",
            "*.googlevideo.com",
            "*.ytimg.com",
            "*google.com",
            "*.gstatic.com",
            "*.googleapis.com",
            "*speedtest.net",
            "*.ooklaserver.net",
            "*hizinitestet.com",
            "*fast.com",
            "*.nflxvideo.net",
            "*netflix.com",
            "*steampowered.com",
            "*.steamserver.net",
            "*twitch.tv",
            "*.ttvnw.net",
            "*chatgpt.com",
            "*openai.com",
        ]
        conds = " ||\n      ".join(f"shExpMatch(host, '{pat}')" for pat in direct_Check)
        learned_map = ""
        if extra_direct_domains:
            items = ",".join(f"'{d}':1" for d in sorted(extra_direct_domains)[:300])
            learned_map = f"  var directMap = {{{items}}};\n  if (directMap[host]) return 'DIRECT';\n"

        pac = (
            "function FindProxyForURL(url, host) {\n"
            "  host = host.toLowerCase();\n"
            "  if (isPlainHostName(host) ||\n"
            "      host === 'localhost' ||\n"
            "      shExpMatch(host, '127.*') ||\n"
            "      shExpMatch(host, '10.*') ||\n"
            "      shExpMatch(host, '192.168.*') ||\n"
            f"      {conds}) {{\n"
            "    return 'DIRECT';\n"
            "  }\n"
            + learned_map
            + f"  return 'PROXY {host}:{port}; DIRECT';\n"
            "}\n"
        )
        return pac.encode("utf-8")

    @classmethod
    def _notify_wininet(cls) -> None:
        try:
            import ctypes

            internet_set_option = ctypes.windll.Wininet.InternetSetOptionW
            internet_set_option(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
            internet_set_option(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
        except Exception:
            pass

    @classmethod
    def _register_shutdown_handler(cls, port: int = 8881) -> None:
        if os.name != "nt" or cls._ctrl_handler_ref is not None:
            return
        try:
            import ctypes

            handler_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

            def _on_ctrl(ctrl_type: int) -> int:
                # CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6)
                if ctrl_type in (0, 1, 2, 5, 6):
                    cls.disable_if_ours(port)
                return 0

            cls._ctrl_handler_ref = handler_type(_on_ctrl)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(cls._ctrl_handler_ref, 1)
        except Exception:
            pass

    @classmethod
    def enable(cls, host: str = "127.0.0.1", port: int = 8881) -> bool:
        if os.name != "nt":
            return False
        try:
            import winreg

            pac_url = f"http://{host}:{port}/proxy.pac"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
                # Kritik: Sert ProxyEnable=0 tutulur, esnek PAC AutoConfigURL kullanılır!
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)

            # Ek emniyet kemeri: Ani kapanma sonrası bir sonraki Windows açılışında eski kaydı temizle
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.RUNONCE_PATH, 0, winreg.KEY_SET_VALUE) as rkey:
                    cleanup_cmd = (
                        r'reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" '
                        r'/v ProxyEnable /t REG_DWORD /d 0 /f'
                    )
                    winreg.SetValueEx(rkey, "SuperDPI_SafeProxyReset", 0, winreg.REG_SZ, cleanup_cmd)
            except Exception:
                pass

            cls._register_shutdown_handler(port)
            cls._notify_wininet()
            return True
        except Exception:
            return False

    @classmethod
    def disable_if_ours(cls, port: int = 8881) -> bool:
        if os.name != "nt":
            return False
        try:
            import winreg

            changed = False
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
            ) as key:
                try:
                    current_server, _ = winreg.QueryValueEx(key, "ProxyServer")
                except FileNotFoundError:
                    current_server = ""
                try:
                    current_en, _ = winreg.QueryValueEx(key, "ProxyEnable")
                except FileNotFoundError:
                    current_en = 0
                if f":{port}" in str(current_server) and current_en != 0:
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                    changed = True

                try:
                    auto_url, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                except FileNotFoundError:
                    auto_url = ""
                if f":{port}/proxy.pac" in str(auto_url):
                    winreg.DeleteValue(key, "AutoConfigURL")
                    changed = True

            if changed:
                cls._notify_wininet()
            return True
        except Exception:
            return False


class NativeSNIFragmenterProxy:
    """Akıllı Oto-Pilot (Smart Adaptive Per-Site) & Sürücüsüz DPI Aşma Vekil Sunucusu."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8881,
        set_system_proxy: bool = True,
        smart_autopilot: bool = True,
        on_log: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.set_system_proxy = set_system_proxy
        self.smart_autopilot = smart_autopilot
        self._on_log = on_log
        self.doh = DoHResolver(timeout=2.8)
        self.store = LearnedDomainStore()
        self._domain_locks: Dict[str, asyncio.Lock] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._running = False
        atexit.register(self.stop)

    def _log(self, msg: str) -> None:
        if self._on_log:
            try:
                self._on_log(msg)
            except Exception:
                pass

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        ready = threading.Event()
        err_holder: list[Exception] = []

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            try:
                self._server = loop.run_until_complete(
                    asyncio.start_server(self._handle_client, self.host, self.port)
                )
                if self._server.sockets:
                    self.port = self._server.sockets[0].getsockname()[1]
                self._running = True
                if self.set_system_proxy:
                    WindowsSystemProxyHelper.enable(self.host, self.port)
                ready.set()
                loop.run_forever()
            except Exception as exc:
                err_holder.append(exc)
                ready.set()
            finally:
                if self._server is not None:
                    self._server.close()
                    try:
                        loop.run_until_complete(self._server.wait_closed())
                    except Exception:
                        pass
                loop.close()
                self._running = False

        self._thread = threading.Thread(target=_runner, name="SuperDPI-SmartAutoPilot", daemon=True)
        self._thread.start()
        ready.wait(timeout=4.0)
        if err_holder:
            raise err_holder[0]

    def stop(self) -> None:
        if self.set_system_proxy:
            WindowsSystemProxyHelper.disable_if_ours(self.port)
        if not self._running or self._loop is None:
            self._running = False
            return
        self._running = False
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except Exception:
            pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _is_self_endpoint(self, host: str, port: int) -> bool:
        return int(port) == int(self.port) and is_loopback_host(str(host))

    async def _open_upstream(
        self, host: str, port: int, timeout: float
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Tüm üst bağlantılar buradan açılır: proxy'nin kendine bağlanmasını (döngü) engeller."""
        if self._is_self_endpoint(host, port):
            raise SelfLoopError(f"{host}:{port} proxy'nin kendisi")
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        # DNS ile 127.0.0.1'e çözülen adlar (örn. localtest.me) için bağlantı sonrası kontrol
        peer = writer.get_extra_info("peername")
        if peer and self._is_self_endpoint(str(peer[0]), int(peer[1])):
            writer.close()
            raise SelfLoopError(f"{host}:{port} -> proxy'nin kendisi ({peer[0]})")
        return reader, writer

    async def _resolve_doh(self, target_host: str) -> str:
        loop = asyncio.get_running_loop()
        ips = await loop.run_in_executor(None, self.doh.resolve_a, target_host, True)
        return ips[0] if ips else target_host

    async def _send_with_strategy(
        self, sock: socket.socket, writer: asyncio.StreamWriter, chunk: bytes, strategy: str
    ) -> None:
        if strategy == STRATEGY_DIRECT or len(chunk) < 6 or chunk[0] != 0x16 or chunk[1] != 0x03:
            writer.write(chunk)
            await writer.drain()
            return

        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

        if strategy == STRATEGY_SPLIT_FAST:
            # Hızlı 3 parçalı SNI bölme (GoodbyeDPI tarzı — gecikme ~15ms!)
            splits = find_tls_sni_split_offsets(chunk)
            if splits is None:
                writer.write(chunk)
                await writer.drain()
                return
            p1, p2 = splits
            for seg in (chunk[:p1], chunk[p1:p2], chunk[p2:]):
                if seg:
                    writer.write(seg)
                    await writer.drain()
                    await asyncio.sleep(0.004)
            return

        # STRATEGY_MICRO_2B: Derin 2-bayt DPI tamponu taşırma (Superonline katı engeller için)
        bounds = find_tls_sni_bounds(chunk)
        winmm = None
        if os.name == "nt":
            try:
                import ctypes

                winmm = ctypes.windll.winmm
                winmm.timeBeginPeriod(1)
            except Exception:
                winmm = None

        try:
            sni_end = bounds[1] if bounds is not None else min(len(chunk), 240)
            micro_limit = min(len(chunk), max(sni_end + 4, 200))
            for i in range(0, micro_limit, 2):
                writer.write(chunk[i : i + 2])
                await writer.drain()
                if (i & 2) == 2:
                    await asyncio.sleep(0.001)
            if micro_limit < len(chunk):
                writer.write(chunk[micro_limit:])
                await writer.drain()
        finally:
            if winmm is not None:
                try:
                    winmm.timeEndPeriod(1)
                except Exception:
                    pass

    async def _try_upstream_tls(
        self,
        connect_addr: str,
        target_port: int,
        client_hello: bytes,
        strategy: str,
        timeout: float,
    ) -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
        """Belirtilen stratejiyle hedefe bağlanıp gerçek bir TLS ServerHello (0x16 0x03) gelip gelmediğini sınar."""
        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            remote_reader, remote_writer = await self._open_upstream(
                connect_addr, target_port, timeout=min(timeout, 2.2)
            )
            sock = remote_writer.get_extra_info("socket")
            if sock is None:
                remote_writer.close()
                return None

            await self._send_with_strategy(sock, remote_writer, client_hello, strategy)
            first_resp = await asyncio.wait_for(remote_reader.read(16384), timeout=timeout)

            # Gerçek bir TLS Handshake yanıtı (0x16 0x03 ...) gelmeli!
            # Eğer TLS Alert (0x15 = ERR_SSL_PROTOCOL_ERROR) veya HTTP engel sayfası ('HTTP/') geldiyse başarısız say!
            if len(first_resp) >= 5 and first_resp[0] == 0x16 and first_resp[1] == 0x03:
                return (remote_reader, remote_writer, first_resp)

            remote_writer.close()
            return None
        except Exception:
            if remote_writer is not None:
                try:
                    remote_writer.close()
                except Exception:
                    pass
            return None

    async def _read_initial_client_payload(self, client_reader: asyncio.StreamReader) -> bytes:
        """Tarayıcıdan gelen ilk TLS ClientHello kaydının tamamını (büyük PQ key_share dahil) okur."""
        chunk = await asyncio.wait_for(client_reader.read(65536), timeout=8.0)
        if not chunk:
            return b""
        if len(chunk) >= 5 and chunk[0] == 0x16 and chunk[1] == 0x03:
            rec_len = 5 + struct.unpack("!H", chunk[3:5])[0]
            if 5 < rec_len <= 16384 and len(chunk) < rec_len:
                try:
                    rest = await asyncio.wait_for(client_reader.readexactly(rec_len - len(chunk)), timeout=2.0)
                    chunk += rest
                except Exception:
                    pass
        return chunk

    async def _establish_smart_https(
        self, target_host: str, target_port: int, client_hello: bytes
    ) -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
        """Site daha önce öğrenildiyse doğrudan o yöntemi kullanır; bilinmiyorsa canlı keşfeder!"""
        if not self.smart_autopilot:
            ip = await self._resolve_doh(target_host)
            return await self._try_upstream_tls(ip, target_port, client_hello, STRATEGY_MICRO_2B, timeout=4.5)

        known = self.store.get_strategy(target_host)
        if known is not None:
            addr = target_host if known == STRATEGY_DIRECT else await self._resolve_doh(target_host)
            res = await self._try_upstream_tls(
                addr,
                target_port,
                client_hello,
                known,
                timeout=3.5 if known != STRATEGY_DIRECT else 2.2,
            )
            if res is not None:
                return res
            # Eğer önceden DIRECT sanılan bir site sonradan BTK tarafından engellendiyse aşağı düşüp yeniden keşfetsin!

        base = get_base_domain(target_host)
        lock = self._domain_locks.setdefault(base, asyncio.Lock())
        async with lock:
            # Kilidi beklerken başka bir paralel sekme/istek stratejiyi zaten bulmuş olabilir!
            known_after = self.store.get_strategy(target_host)
            if known_after is not None and known_after != known:
                addr = target_host if known_after == STRATEGY_DIRECT else await self._resolve_doh(target_host)
                res = await self._try_upstream_tls(addr, target_port, client_hello, known_after, timeout=4.0)
                if res is not None:
                    return res

            t0 = time.perf_counter()
            # DoH çözümlemesini arka planda paralel başlat (DIRECT takılırsa 0ms bekleme kazandırır!)
            doh_task = asyncio.create_task(self._resolve_doh(target_host))

            # 1) Önce NORMAL İNTERNET (DIRECT) dene (0.65 sn hızlı kontrol — engelli değilse dokunma!)
            res_direct = await self._try_upstream_tls(
                target_host, target_port, client_hello, STRATEGY_DIRECT, timeout=0.65
            )
            if res_direct is not None:
                doh_task.cancel()
                ms = int((time.perf_counter() - t0) * 1000)
                self.store.record_strategy(target_host, STRATEGY_DIRECT)
                self._log(f"[Oto-Pilot] {base} -> Açık (Normal İnternet, {ms} ms — Dokunulmadı)")
                return res_direct

            # Normal bağlantı başarısız! Paralel çözülen gerçek DoH IP'sini hemen al:
            doh_ip = await doh_task

            # 2) Doğrudan garantili 2-Bayt Mikro-Parçalama ile aç (1.6sn'lik ara zaman aşımını tamamen ortadan kaldırır!)
            t2 = time.perf_counter()
            res_micro = await self._try_upstream_tls(
                doh_ip, target_port, client_hello, STRATEGY_MICRO_2B, timeout=3.8
            )
            if res_micro is not None:
                ms = int((time.perf_counter() - t2) * 1000)
                self.store.record_strategy(target_host, STRATEGY_MICRO_2B)
                self._log(f"[Oto-Pilot] {base} -> ENGEL AŞILDI! (2-Bayt Mikro-Parçalama, {ms} ms)")
                return res_micro

            # 3) Yedek: Hızlı 3-Parça SNI Bölme
            t1 = time.perf_counter()
            res_fast = await self._try_upstream_tls(
                doh_ip, target_port, client_hello, STRATEGY_SPLIT_FAST, timeout=1.8
            )
            if res_fast is not None:
                ms = int((time.perf_counter() - t1) * 1000)
                self.store.record_strategy(target_host, STRATEGY_SPLIT_FAST)
                self._log(f"[Oto-Pilot] {base} -> ENGEL AŞILDI! (Hızlı SNI Bölme, {ms} ms)")
                return res_fast

            return None

    async def _pipe_plain(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _pipe_single_http_exchange(
        self,
        header: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        remote_reader: asyncio.StreamReader,
        remote_writer: asyncio.StreamWriter,
    ) -> None:
        """Düz HTTP'de bağlantı başına TEK istek/yanıt.

        'Connection: close' kurala uyan sunucularda zaten yeterlidir; uymayan sunucuya karşı da tarayıcı aynı
        proxy bağlantısından ikinci bir istek gönderirse bu istek ilk siteye İLETİLMEZ, bağlantı kapatılır
        (tarayıcı isteği yeni bir bağlantıyla tekrarlar).
        """
        lower = header.lower()
        if b"\r\nupgrade:" in lower or b"\r\ntransfer-encoding:" in lower:
            await asyncio.gather(
                self._pipe_plain(client_reader, remote_writer),
                self._pipe_plain(remote_reader, client_writer),
            )
            return

        m = re.search(rb"\r\ncontent-length:\s*(\d+)", lower)
        body_left = int(m.group(1)) if m else 0

        async def client_to_remote() -> None:
            nonlocal body_left
            try:
                while body_left > 0:
                    data = await client_reader.read(min(65536, body_left))
                    if not data:
                        return
                    remote_writer.write(data)
                    await remote_writer.drain()
                    body_left -= len(data)
                # Gövde bitti: bundan sonra gelen her bayt ya EOF ya da BAŞKA bir istektir -> iletme, kapat
                await client_reader.read(1)
            except Exception:
                pass
            finally:
                for w in (remote_writer, client_writer):
                    try:
                        w.close()
                    except Exception:
                        pass

        async def remote_to_client() -> None:
            try:
                head = await remote_reader.readuntil(b"\r\n\r\n")
                if not re.match(rb"HTTP/1\.\d 1\d\d", head):
                    head = rewrite_http_request_header(head, obfuscate_host=False)
                client_writer.write(head)
                await client_writer.drain()
            except asyncio.IncompleteReadError as exc:
                client_writer.write(exc.partial)
            except asyncio.LimitOverrunError:
                pass  # aşırı büyük başlık: dokunmadan aktar
            except Exception:
                pass
            await self._pipe_plain(remote_reader, client_writer)

        await asyncio.gather(client_to_remote(), remote_to_client())

    async def _handle_client(self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter) -> None:
        remote_writer: Optional[asyncio.StreamWriter] = None
        try:
            header = await asyncio.wait_for(client_reader.readuntil(b"\r\n\r\n"), timeout=8.0)
            first_line = header.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
            parts = first_line.split(" ")
            if len(parts) < 2:
                client_writer.close()
                return

            method = parts[0].upper()
            target = parts[1]

            # Yerel PAC otomatik yapılandırma dosyası isteği (http://127.0.0.1:8881/proxy.pac)
            if method == "GET" and (target == "/proxy.pac" or target.endswith("/proxy.pac")):
                learned_direct = {
                    k for k, v in self.store.summary_dict().items() if v == STRATEGY_DIRECT
                }
                pac_body = WindowsSystemProxyHelper.build_pac_script(
                    self.host, self.port, extra_direct_domains=learned_direct
                )
                resp_hdr = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/x-ns-proxy-autoconfig\r\n"
                    b"Cache-Control: no-cache, no-store, must-revalidate\r\n"
                    + f"Content-Length: {len(pac_body)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                )
                client_writer.write(resp_hdr + pac_body)
                await client_writer.drain()
                client_writer.close()
                return

            if method == "CONNECT":
                host_port = target.split(":")
                target_host = host_port[0]
                target_port = int(host_port[1]) if len(host_port) > 1 else 443

                client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await client_writer.drain()

                first_payload = await self._read_initial_client_payload(client_reader)
                if not first_payload:
                    client_writer.close()
                    return

                # TLS dışı bir protokolse doğrudan geçir
                if len(first_payload) < 6 or first_payload[0] != 0x16:
                    remote_reader, remote_writer = await self._open_upstream(
                        target_host, target_port, timeout=5.0
                    )
                    remote_writer.write(first_payload)
                    await remote_writer.drain()
                    await asyncio.gather(
                        self._pipe_plain(client_reader, remote_writer),
                        self._pipe_plain(remote_reader, client_writer),
                    )
                    return

                established = await self._establish_smart_https(target_host, target_port, first_payload)
                if established is None:
                    client_writer.close()
                    return

                remote_reader, remote_writer, first_server_hello = established
                client_writer.write(first_server_hello)
                await client_writer.drain()

                await asyncio.gather(
                    self._pipe_plain(client_reader, remote_writer),
                    self._pipe_plain(remote_reader, client_writer),
                )
            else:
                # Port 80 HTTP: Normal sitelerde doğrudan, engellilerde Host bölme ile
                host_header = ""
                for line in header.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"host:"):
                        host_header = line.split(b":", 1)[1].strip().decode("latin-1")
                        break
                if not host_header:
                    client_writer.close()
                    return
                hp = host_header.split(":")
                target_host = hp[0]
                target_port = int(hp[1]) if len(hp) > 1 else 80

                strat = self.store.get_strategy(target_host)
                if strat == STRATEGY_DIRECT:
                    remote_reader, remote_writer = await self._open_upstream(
                        target_host, target_port, timeout=5.0
                    )
                    remote_writer.write(rewrite_http_request_header(header, obfuscate_host=False))
                    await remote_writer.drain()
                else:
                    if self._is_self_endpoint(target_host, target_port):
                        raise SelfLoopError(target_host)
                    resolved_ip = await self._resolve_doh(target_host)
                    remote_reader, remote_writer = await self._open_upstream(
                        resolved_ip, target_port, timeout=5.0
                    )
                    remote_writer.write(rewrite_http_request_header(header, obfuscate_host=True))
                    await remote_writer.drain()

                await self._pipe_single_http_exchange(
                    header, client_reader, client_writer, remote_reader, remote_writer
                )
        except Exception:
            try:
                client_writer.close()
            except Exception:
                pass
            if remote_writer is not None:
                try:
                    remote_writer.close()
                except Exception:
                    pass
