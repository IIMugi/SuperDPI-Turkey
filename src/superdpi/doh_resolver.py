"""Superonline Korumalı Şifreli DNS (Fragmented-TLS DoH + Port 443 DNS) ve Yerel DNS Kalkanı.

Canlı Superonline hat analizi bulguları:
1. Superonline; 1.1.1.1:443, 8.8.8.8:443, 9.9.9.9:443 IP'lerine doğrudan TCP/TLS bağlantısını
   ve Yandex 77.88.8.8:1253 portunu engellemektedir.
2. 'mozilla.cloudflare-dns.com' (162.159.61.4:443) hedefine giden TLS ClientHello paketi
   2-baytlık TCP segmentlerine bölündüğünde (SNI Fragmentation) gerçek uçtan uca şifreli
   RFC 8484 DoH bağlantısı ~200 ms içinde sorunsuz çalışmaktadır!
3. Ayrıca Cisco OpenDNS Port 443 (208.67.222.222:443 / 208.67.220.220:443) Superonline'da
   Port 53 yakalamasına takılmadan ~70 ms içinde temiz yanıt dönmektedir.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

import dns.flags
import dns.message
import dns.query
import dns.rcode
import dns.rdatatype

from superdpi import DNS_BACKUP_FILE, is_admin

# Cloudflare Mozilla DoH Anycast IP'leri (1.1.1.1 bloğu dışında olduğu için Superonline IP engeline takılmaz)
FRAGMENTED_DOH_TARGETS: List[Tuple[str, str]] = [
    ("162.159.61.4", "mozilla.cloudflare-dns.com"),
    ("172.64.41.4", "mozilla.cloudflare-dns.com"),
]

# Port 443 üzerinden çalışan hızlı temiz DNS sunucuları (Yandex 1253 Superonline'da engelli olduğu için)
PORT443_DNS_SERVERS: List[str] = [
    "208.67.222.222",
    "208.67.220.220",
]

BOGON_PREFIXES = ("0.", "127.", "10.", "192.168.", "169.254.")


@dataclass
class DNSCheckResult:
    domain: str
    doh_ips: List[str]
    system_ips: List[str]
    hijacked: bool
    detail: str


def query_doh_fragmented_tls(wire_query: bytes, ip: str, sni_host: str, timeout: float = 3.0) -> bytes:
    """TLS ClientHello paketini 2 baytlık parçalara bölerek Superonline DoH SNI engelini aşar.

    `timeout` TOPLAM süredir: sunucu her 0,4 sn'de 1 bayt gönderse bile (slowloris) çağrı bu süreyi aşamaz.
    """
    deadline = time.monotonic() + timeout

    def _arm() -> None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DoH toplam süre sınırı aşıldı")
        raw.settimeout(remaining)

    raw = socket.create_connection((ip, 443), timeout=timeout)
    _arm()
    try:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass

    ctx = ssl.create_default_context()
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    ssl_obj = ctx.wrap_bio(in_bio, out_bio, server_hostname=sni_host)

    try:
        try:
            ssl_obj.do_handshake()
        except ssl.SSLWantReadError:
            pass

        # İlk ClientHello paketini 2-baytlık TCP segmentleriyle gönder (Superonline DPI aşımı)
        client_hello = out_bio.read()
        for i in range(0, len(client_hello), 2):
            _arm()
            raw.sendall(client_hello[i : i + 2])

        # El sıkışmayı tamamla
        while True:
            try:
                ssl_obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                pending_out = out_bio.read()
                _arm()
                if pending_out:
                    raw.sendall(pending_out)
                chunk = raw.recv(16384)
                if not chunk:
                    raise EOFError("TLS el sıkışması sırasında bağlantı kapandı")
                in_bio.write(chunk)

        # RFC 8484 HTTP/1.1 POST isteği
        http_req = (
            f"POST /dns-query HTTP/1.1\r\n"
            f"Host: {sni_host}\r\n"
            f"Accept: application/dns-message\r\n"
            f"Content-Type: application/dns-message\r\n"
            f"Content-Length: {len(wire_query)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + wire_query

        ssl_obj.write(http_req)
        _arm()
        raw.sendall(out_bio.read())

        plain_chunks: List[bytes] = []
        while True:
            try:
                dec = ssl_obj.read(8192)
                if dec:
                    plain_chunks.append(dec)
                else:
                    break
            except ssl.SSLWantReadError:
                pending_out = out_bio.read()
                _arm()
                if pending_out:
                    raw.sendall(pending_out)
                enc = raw.recv(16384)
                if not enc:
                    break
                in_bio.write(enc)
            except ssl.ZeroReturnError:
                break

        raw_http = b"".join(plain_chunks)
        if b"\r\n\r\n" not in raw_http:
            raise ValueError("Geçersiz DoH HTTP yanıtı")
        hdr, body = raw_http.split(b"\r\n\r\n", 1)
        status_line = hdr.split(b"\r\n", 1)[0]
        if b" 200 " not in status_line:
            raise ValueError(f"DoH HTTP durum hatası: {status_line.decode('latin-1', 'ignore')}")

        # Chunked transfer-encoding kontrolü
        if b"transfer-encoding: chunked" in hdr.lower():
            decoded = bytearray()
            idx = 0
            while idx < len(body):
                rn = body.find(b"\r\n", idx)
                if rn == -1:
                    break
                size_hex = body[idx:rn].split(b";", 1)[0].strip()
                if not size_hex:
                    break
                csize = int(size_hex, 16)
                if csize == 0:
                    break
                start = rn + 2
                decoded.extend(body[start : start + csize])
                idx = start + csize + 2
            return bytes(decoded)

        return body
    finally:
        try:
            raw.close()
        except Exception:
            pass


class DoHResolver:
    """Önbellekli, Parçalı-TLS DoH + Port 443 DNS hibrit çözücü."""

    def __init__(self, timeout: float = 3.0) -> None:
        self.timeout = timeout
        self._cache: Dict[str, Tuple[List[str], float]] = {}
        self._lock = threading.Lock()

    def resolve_wire(self, wire_query: bytes) -> Optional[bytes]:
        """Ham DNS sorgusunu önce gerçek Şifreli Parçalı-TLS Cloudflare DoH, yedek olarak Port 443 DNS ile çözer."""
        for ip, sni in FRAGMENTED_DOH_TARGETS:
            try:
                return query_doh_fragmented_tls(wire_query, ip, sni, timeout=self.timeout)
            except Exception:
                continue

        try:
            q_msg = dns.message.from_wire(wire_query)
            for srv in PORT443_DNS_SERVERS:
                try:
                    r_msg = dns.query.udp(q_msg, srv, port=443, timeout=1.5)
                    if r_msg.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN) and not (r_msg.flags & dns.flags.TC):
                        return r_msg.to_wire()
                except Exception:
                    continue
        except Exception:
            pass

        return None

    def resolve_a(self, domain: str, use_cache: bool = True) -> List[str]:
        """Verilen alan adının gerçek IPv4 (A) kayıtlarını Superonline engeline takılmadan çözer."""
        host = domain.strip().lower().rstrip(".")
        if not host:
            return []

        try:
            socket.inet_aton(host)
            return [host]
        except OSError:
            pass

        now = time.monotonic()
        if use_cache:
            with self._lock:
                cached = self._cache.get(host)
                if cached and cached[1] > now:
                    return list(cached[0])

        query = dns.message.make_query(host, dns.rdatatype.A)
        wire_resp = self.resolve_wire(query.to_wire())
        if wire_resp:
            try:
                parsed = dns.message.from_wire(wire_resp)
                ips: List[str] = []
                ttl_min = 300
                for rrset in parsed.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        ttl_min = max(60, min(ttl_min, int(rrset.ttl or 300)))
                        for rdata in rrset:
                            addr = rdata.address
                            if not addr.startswith(BOGON_PREFIXES):
                                ips.append(addr)
                if ips:
                    with self._lock:
                        self._cache[host] = (ips, time.monotonic() + ttl_min)
                    return ips
            except Exception:
                pass

        return []

    def check_dns_hijacking(self, probe_domain: str = "www.roblox.com") -> DNSCheckResult:
        """Sistem DNS cevabı ile Şifreli Parçalı-TLS DoH cevabını karşılaştırır."""
        doh_ips = self.resolve_a(probe_domain, use_cache=False)
        sys_ips: List[str] = []
        try:
            infos = socket.getaddrinfo(probe_domain, 443, socket.AF_INET, socket.SOCK_STREAM)
            for info in infos:
                ip = info[4][0]
                if ip not in sys_ips:
                    sys_ips.append(ip)
        except Exception:
            sys_ips = []

        if not doh_ips:
            return DNSCheckResult(
                domain=probe_domain,
                doh_ips=[],
                system_ips=sys_ips,
                hijacked=False,
                detail="Şifreli DoH yanıtı alınamadı (internet bağlantısını kontrol edin).",
            )

        if not sys_ips:
            return DNSCheckResult(
                domain=probe_domain,
                doh_ips=doh_ips,
                system_ips=[],
                hijacked=True,
                detail=(
                    f"Sistem DNS '{probe_domain}' sorgusunu engelliyor! "
                    f"Şifreli Parçalı-DoH gerçek IP'yi buldu: {doh_ips[0]}"
                ),
            )

        for ip in sys_ips:
            if ip.startswith(BOGON_PREFIXES) or ip.startswith("195.175.") or ip.startswith("212.252."):
                return DNSCheckResult(
                    domain=probe_domain,
                    doh_ips=doh_ips,
                    system_ips=sys_ips,
                    hijacked=True,
                    detail=f"ISS DNS Zehirlenmesi tespit edildi! Sahte IP: {ip} (Gerçek IP: {doh_ips[0]})",
                )

        doh_prefixes = {".".join(ip.split(".")[:2]) for ip in doh_ips}
        sys_prefixes = {".".join(ip.split(".")[:2]) for ip in sys_ips}
        if not (doh_prefixes & sys_prefixes):
            return DNSCheckResult(
                domain=probe_domain,
                doh_ips=doh_ips,
                system_ips=sys_ips,
                hijacked=True,
                detail=f"Sistem DNS farklı bir ağa yönlendiriyor ({sys_ips[0]} != {doh_ips[0]}).",
            )

        return DNSCheckResult(
            domain=probe_domain,
            doh_ips=doh_ips,
            system_ips=sys_ips,
            hijacked=False,
            detail=f"DNS temiz ({probe_domain} -> {sys_ips[0]}). Superonline SNI/DPI engeli aktif olabilir.",
        )

    def close(self) -> None:
        with self._lock:
            self._cache.clear()


def build_servfail(query: bytes) -> Optional[bytes]:
    """Sorguya SERVFAIL yanıtı üretir: istemci (Windows) yanıtsız kalıp zaman aşımını beklemesin."""
    try:
        resp = dns.message.make_response(dns.message.from_wire(query))
        resp.set_rcode(dns.rcode.SERVFAIL)
        return resp.to_wire()
    except Exception:
        if len(query) < 12:
            return None
        # Ayrıştırılamayan sorgu: soru bölümü olmadan yalın başlık (QR=1, opcode+RD korunur, RA=1, RCODE=2)
        return query[:2] + bytes([0x80 | (query[2] & 0x79), 0x82]) + b"\x00" * 8


def _cache_ttl(resp: bytes) -> Optional[float]:
    """Önbellek süresi: yanıttaki en küçük TTL (30–600 sn). Önbelleğe alınmaması gereken yanıtlar için None."""
    try:
        msg = dns.message.from_wire(resp)
    except Exception:
        return None
    if msg.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        return None
    ttls = [int(rr.ttl) for rr in (*msg.answer, *msg.authority)]
    ttl = min(ttls) if ttls else 60
    return float(max(30, min(600, ttl)))


class _UDPServer6(socketserver.UDPServer):
    address_family = socket.AF_INET6


class LocalDoHForwarder:
    """127.0.0.1:53 (ve mümkünse [::1]:53) üzerinde dinleyip Windows DNS sorgularını Şifreli Parçalı-DoH ile çözer.

    - Sınırlı iş parçacığı: her paket için thread açılmaz; sabit boyutlu havuz + bekleyen iş sınırı.
    - Aynı soru uçuştayken gelen kopyalar tek DoH isteğinde birleşir (yanıt herkese kendi txid'iyle gider).
    - LRU önbellek en fazla CACHE_MAX kayıt, TTL yanıttan.
    - Üst akış başarısızsa / kuyruk doluysa SERVFAIL döner.
    """

    MAX_WORKERS = 32
    MAX_PENDING = 512
    CACHE_MAX = 4096

    def __init__(self, doh: DoHResolver, bind_ip: str = "127.0.0.1", port: int = 53, bind_ipv6: bool = False) -> None:
        self.doh = doh
        self.bind_ip = bind_ip
        self.port = port
        self.bind_ipv6 = bind_ipv6
        self._servers: List[socketserver.UDPServer] = []
        self._wire_cache: "OrderedDict[Tuple[bytes, int], Tuple[bytes, float]]" = OrderedDict()
        self._inflight: Dict[Tuple[bytes, int], List[Tuple[bytes, object, socket.socket]]] = {}
        self._lock = threading.Lock()
        self._executor: Optional[ThreadPoolExecutor] = None

    @property
    def _udp_server(self) -> Optional[socketserver.UDPServer]:
        return self._servers[0] if self._servers else None

    @property
    def is_running(self) -> bool:
        return bool(self._servers)

    @property
    def ipv6_active(self) -> bool:
        return len(self._servers) > 1

    @staticmethod
    def _send(sock: socket.socket, txid: bytes, resp: bytes, addr: object) -> None:
        try:
            sock.sendto(txid + resp[2:], addr)
        except OSError:
            pass  # sunucu bu sırada durdurulduysa (stop) kapalı sokete yazma hatası beklenir

    def _cache_get(self, key: Tuple[bytes, int], now: float) -> Optional[bytes]:
        hit = self._wire_cache.get(key)
        if hit is None:
            return None
        if hit[1] <= now:
            del self._wire_cache[key]
            return None
        self._wire_cache.move_to_end(key)
        return hit[0]

    def _on_query(self, data: bytes, sock: socket.socket, addr: object) -> None:
        """Sunucu thread'inde çalışır: asla ağ beklemez, yalnızca önbelleğe bakar ve işi havuza bırakır."""
        if len(data) < 12 or data[2] & 0x80:  # kısa paket veya yanıt (QR=1) -> yok say
            return
        txid = data[:2]
        key = (data[12:], len(data))
        overloaded = False
        executor: Optional[ThreadPoolExecutor] = None
        with self._lock:
            cached = self._cache_get(key, time.monotonic())
            if cached is None:
                waiters = self._inflight.get(key)
                if waiters is not None:
                    waiters.append((txid, addr, sock))  # aynı soru zaten soruluyor: birleştir
                    return
                executor = self._executor
                overloaded = executor is None or len(self._inflight) >= self.MAX_PENDING
                if not overloaded:
                    self._inflight[key] = [(txid, addr, sock)]
        if cached is not None:
            self._send(sock, txid, cached, addr)
            return
        if overloaded or executor is None:
            fail = build_servfail(data)
            if fail:
                self._send(sock, txid, fail, addr)
            return
        try:
            executor.submit(self._resolve_job, key, data)
        except RuntimeError:  # stop() havuzu kapattı
            with self._lock:
                self._inflight.pop(key, None)

    def _resolve_job(self, key: Tuple[bytes, int], data: bytes) -> None:
        resp: Optional[bytes] = None
        try:
            resp = self.doh.resolve_wire(data)
        except Exception:
            resp = None
        if not resp or len(resp) < 12:
            resp = None
        with self._lock:
            waiters = self._inflight.pop(key, [])
            if resp is not None:
                ttl = _cache_ttl(resp)
                if ttl is not None:
                    self._wire_cache[key] = (resp, time.monotonic() + ttl)
                    self._wire_cache.move_to_end(key)
                    while len(self._wire_cache) > self.CACHE_MAX:
                        self._wire_cache.popitem(last=False)
        if resp is None:
            resp = build_servfail(data)
            if resp is None:
                return
        for txid, addr, sock in waiters:
            self._send(sock, txid, resp, addr)

    def _make_handler(self):
        outer = self

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                outer._on_query(data, sock, self.client_address)

        return _Handler

    def start(self) -> Tuple[bool, str]:
        if self._servers:
            return True, f"Yerel Şifreli DoH Sunucusu aktif ({self.bind_ip}:{self.port})."
        handler = self._make_handler()
        try:
            srv = socketserver.UDPServer((self.bind_ip, self.port), handler)
        except Exception as exc:
            return False, f"{self.bind_ip}:{self.port} açılamadı: {exc}"
        servers = [srv]
        if self.bind_ipv6:
            try:
                servers.append(_UDPServer6(("::1", self.port), handler))
            except Exception:
                pass  # IPv6 yoksa yalnızca IPv4 ile devam et
        self._executor = ThreadPoolExecutor(max_workers=self.MAX_WORKERS, thread_name_prefix="SuperDPI-DoH53")
        for s in servers:
            threading.Thread(target=s.serve_forever, name="SuperDPI-LocalDoH53", daemon=True).start()
        self._servers = servers
        v6 = " + [::1]" if self.ipv6_active else ""
        return True, f"Yerel Şifreli DoH Sunucusu ({self.bind_ip}{v6}:{self.port}) başlatıldı."

    def stop(self) -> None:
        servers, self._servers = self._servers, []
        for s in servers:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
        with self._lock:
            executor, self._executor = self._executor, None
            self._inflight.clear()
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)


DNS_RECOVERY_TASK_NAME = "SuperDPI_DNSRecovery"
# Uygulama çökerse / PC uygulama açılmadan yeniden başlarsa: açılışta SYSTEM olarak çalışır, yalnızca hâlâ
# 127.0.0.1 / ::1 gösteren bağdaştırıcıları DHCP'ye döndürür ve kendini siler. Diskte betik dosyası YOKTUR
# (SYSTEM'in çalıştıracağı, kullanıcının değiştirebileceği bir dosya olmasın diye komut satır içidir).
DNS_RECOVERY_COMMAND = (
    "powershell -NoP -NonI -C Get-DnsClientServerAddress|?{$_.ServerAddresses -match '^(127[.]0[.]0[.]1|::1)$'}"
    "|%{Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ResetServerAddresses};"
    "schtasks /Delete /TN " + DNS_RECOVERY_TASK_NAME + " /F"
)

_LOCAL_DNS = {"127.0.0.1", "::1"}
_GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")


def _parse_static_dns(raw: object) -> List[str]:
    """Kayıt defterindeki 'NameServer' değerini doğrulanmış IP listesine çevirir (betik enjeksiyonuna kapalı)."""
    if isinstance(raw, (list, tuple)):
        tokens = [str(t) for t in raw]
    else:
        tokens = re.split(r"[,\s]+", str(raw or ""))
    out: List[str] = []
    for tok in tokens:
        tok = tok.strip()
        if not tok:
            continue
        try:
            addr = str(ipaddress.ip_address(tok))
        except ValueError:
            continue
        if addr not in out:
            out.append(addr)
    return out


def build_restore_script(backup: List[Dict[str, object]], current: List[Dict[str, object]]) -> str:
    """Yedekteki statik DNS'leri geri yazan, diğerlerini DHCP'ye döndüren PowerShell betiği üretir.

    - Yedekteki bağdaştırıcı statik DNS kullanıyorduysa o adresler geri yazılır.
    - Statik değer zaten bizim ayarımızsa (127.0.0.1 / ::1) bayat yedek sayılır -> DHCP.
    - Yedekte olmayıp şu an 127.0.0.1 / ::1 gösteren bağdaştırıcılar da DHCP'ye döner.
    Betiğe yalnızca tam sayı indeksler, doğrulanmış GUID'ler ve ipaddress ile doğrulanmış IP'ler girer.
    """
    lines: List[str] = ["$ErrorActionPreference = 'SilentlyContinue'"]
    handled: set = set()

    def _emit(idx: int, guid: str, static: List[str]) -> None:
        if guid and _GUID_RE.match(guid):
            lines.append(
                f"$i = (Get-NetAdapter -IncludeHidden | Where-Object {{ $_.InterfaceGuid -eq '{guid}' }}).ifIndex; "
                f"if (-not $i) {{ $i = {idx} }}"
            )
        else:
            lines.append(f"$i = {idx}")
        lines.append("Set-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses")
        if static:
            addrs = ",".join(f"'{a}'" for a in static)
            lines.append(f"Set-DnsClientServerAddress -InterfaceIndex $i -ServerAddresses @({addrs})")

    for entry in backup:
        try:
            idx = int(entry.get("InterfaceIndex"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        static = _parse_static_dns(entry.get("StaticV4")) + _parse_static_dns(entry.get("StaticV6"))
        if any(a in _LOCAL_DNS for a in static):
            static = []
        _emit(idx, str(entry.get("InterfaceGuid") or ""), static)
        handled.add(idx)

    for entry in current:
        try:
            idx = int(entry.get("InterfaceIndex"))  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        addrs = _parse_static_dns(entry.get("ServerAddresses"))
        if idx not in handled and any(a in _LOCAL_DNS for a in addrs):
            _emit(idx, str(entry.get("InterfaceGuid") or ""), [])
            handled.add(idx)

    lines += ["Clear-DnsClientCache", 'Write-Output "RESTORED"']
    return "\n".join(lines)


class SystemDNSManager:
    """Windows aktif ağ bağdaştırıcısını Yerel Şifreli Parçalı-DoH (127.0.0.1) kalkanına bağlar ve sıfırlar."""

    _local_forwarder: Optional[LocalDoHForwarder] = None
    _lock = threading.RLock()

    @staticmethod
    def _run_ps(script: str, timeout: float = 60.0) -> Tuple[int, str]:
        utf8_script = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + script
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", utf8_script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired:
            return 1, "PowerShell zaman aşımı"
        except OSError as exc:
            return 1, f"PowerShell çalıştırılamadı: {exc}"
        out = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        return proc.returncode, out.strip()

    @staticmethod
    def _schtasks(args: List[str]) -> int:
        try:
            return subprocess.run(
                ["schtasks", *args],
                capture_output=True,
                timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).returncode
        except Exception:
            return 1

    @classmethod
    def get_active_adapters(cls) -> List[Dict[str, object]]:
        script = r"""
        Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface -eq $true } |
        ForEach-Object {
            $idx = $_.ifIndex
            $guid = $_.InterfaceGuid
            $dns = Get-DnsClientServerAddress -InterfaceIndex $idx
            $v4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$guid" -ErrorAction SilentlyContinue).NameServer
            $v6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$guid" -ErrorAction SilentlyContinue).NameServer
            [PSCustomObject]@{
                Name = $_.Name
                InterfaceIndex = $idx
                InterfaceGuid = "$guid"
                ServerAddresses = @($dns | ForEach-Object { $_.ServerAddresses })
                StaticV4 = "$v4"
                StaticV6 = "$v6"
            }
        } | ConvertTo-Json -Compress
        """
        code, out = cls._run_ps(script)
        if code != 0 or not out:
            return []
        try:
            data = json.loads(out)
            return data if isinstance(data, list) else [data]
        except Exception:
            return []

    @staticmethod
    def _load_backup() -> List[Dict[str, object]]:
        try:
            data = json.loads(DNS_BACKUP_FILE.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    @staticmethod
    def _write_backup(adapters: List[Dict[str, object]]) -> None:
        DNS_BACKUP_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = DNS_BACKUP_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(adapters, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, DNS_BACKUP_FILE)

    @classmethod
    def is_shield_applied(cls) -> bool:
        """Bu oturumda veya önceki (çökmüş) bir oturumda DNS kalkanı uygulandı mı?"""
        return DNS_BACKUP_FILE.exists() or bool(cls._local_forwarder and cls._local_forwarder.is_running)

    @classmethod
    def apply_cloudflare_doh(cls) -> Tuple[bool, str]:
        """Yerel Parçalı-TLS DoH sunucusunu (127.0.0.1:53) başlatıp aktif bağdaştırıcıyı ona yönlendirir."""
        with cls._lock:
            if not is_admin():
                return False, "Sistem DNS/DoH kalkanı için Yönetici yetkisi gereklidir."

            adapters = cls.get_active_adapters()
            if not adapters:
                return False, "Aktif fiziksel ağ bağdaştırıcısı bulunamadı."

            if cls._local_forwarder is None:
                cls._local_forwarder = LocalDoHForwarder(DoHResolver(timeout=3.0), bind_ipv6=True)
            ok_fwd, msg_fwd = cls._local_forwarder.start()
            if not ok_fwd:
                return False, msg_fwd

            # Yalnızca SuperDPI öncesi durumu sakla: yedek zaten varsa eski girdileri koru, yeni adaptör varsa ekle
            had_backup = DNS_BACKUP_FILE.exists()
            if not had_backup:
                cls._write_backup(adapters)
            else:
                existing = cls._load_backup()
                seen_idx = {entry.get("InterfaceIndex") for entry in existing}
                seen_guid = {str(entry.get("InterfaceGuid") or "") for entry in existing if entry.get("InterfaceGuid")}
                added = False
                for ad in adapters:
                    guid = str(ad.get("InterfaceGuid") or "")
                    if ad.get("InterfaceIndex") not in seen_idx and (not guid or guid not in seen_guid):
                        cur_addrs = _parse_static_dns(ad.get("ServerAddresses"))
                        if not any(ip in _LOCAL_DNS for ip in cur_addrs):
                            existing.append(ad)
                            added = True
                if added:
                    cls._write_backup(existing)

            # Çökme / yeniden başlatma emniyet kemeri (temiz geri yüklemede silinir)
            cls._schtasks(
                [
                    "/Create", "/TN", DNS_RECOVERY_TASK_NAME, "/TR", DNS_RECOVERY_COMMAND,
                    "/SC", "ONSTART", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F",
                ]
            )

            servers = ["'127.0.0.1'", "'8.8.8.8'"]
            if cls._local_forwarder.ipv6_active:
                servers.append("'::1'")
            indices = ",".join(str(int(a["InterfaceIndex"])) for a in adapters)  # type: ignore[arg-type]
            script = f"""
            $ErrorActionPreference = 'Stop'
            foreach ($idx in @({indices})) {{
                Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses @({','.join(servers)})
            }}
            Clear-DnsClientCache
            Write-Output "OK"
            """
            code, out = cls._run_ps(script)
            if code == 0 and "OK" in out:
                names = ", ".join(str(a["Name"]) for a in adapters)
                return True, f"Superonline Korumalı Yerel DoH Kalkanı (127.0.0.1 -> Parçalı Cloudflare DoH) aktif ({names})."

            # Kısmi hata: betik yarıda kaldıysa bazı bağdaştırıcılar zaten 127.0.0.1'e yönlenmiş olabilir. Yedekten
            # geri dön; restore_default_dns forwarder'ı, yedeği ve kurtarma görevini YALNIZCA başarıda kaldırır.
            # Geri dönüş de düşerse hepsi kalır: forwarder o bağdaştırıcıları DNS'siz bırakmaz, yedek/görev de
            # çıkışta ya da açılışta geri dönüşü tamamlar.
            restored, _msg = cls.restore_default_dns()
            if not restored:
                return False, f"DNS ayarlanamadı ve geri alınamadı (yedek korunuyor): {out}"
            return False, f"DNS ayarlanamadı (değişiklikler geri alındı): {out}"

    @classmethod
    def restore_default_dns(cls) -> Tuple[bool, str]:
        """DNS'i SuperDPI öncesi hâline döndürür (yedekteki statik DNS'ler korunur, diğerleri DHCP)."""
        with cls._lock:
            if not is_admin():
                return False, "Sistem DNS sıfırlama için Yönetici yetkisi gereklidir."

            backup = cls._load_backup()
            current = cls.get_active_adapters()
            script = build_restore_script(backup, current)
            if "Set-DnsClientServerAddress" not in script:
                if cls._local_forwarder is not None:
                    cls._local_forwarder.stop()
                    cls._local_forwarder = None
                cls._schtasks(["/Delete", "/TN", DNS_RECOVERY_TASK_NAME, "/F"])
                DNS_BACKUP_FILE.unlink(missing_ok=True)
                return True, "DNS ayarları zaten SuperDPI öncesi hâlinde."

            code, out = cls._run_ps(script)
            if code == 0 and "RESTORED" in out:
                if cls._local_forwarder is not None:
                    cls._local_forwarder.stop()
                    cls._local_forwarder = None
                cls._schtasks(["/Delete", "/TN", DNS_RECOVERY_TASK_NAME, "/F"])
                DNS_BACKUP_FILE.unlink(missing_ok=True)
                return True, "Ağ bağdaştırıcısı DNS ayarları SuperDPI öncesi hâline döndürüldü."
            return False, f"DNS sıfırlanamadı: {out}"

    @classmethod
    def recover_after_crash(cls) -> Optional[str]:
        """Açılışta: önceki oturumdan kalan DNS kalkanını geri alır. Yapacak bir şey yoksa None döner."""
        with cls._lock:
            if not DNS_BACKUP_FILE.exists() or (cls._local_forwarder and cls._local_forwarder.is_running):
                return None
            if not is_admin():
                return (
                    "Önceki oturumdan DNS kalkanı ayarı kalmış (127.0.0.1). Düzeltmek için uygulamayı Yönetici "
                    "olarak açın veya DNS sekmesindeki 'Varsayılan DNS'e Dön' butonunu kullanın."
                )
            ok, msg = cls.restore_default_dns()
            prefix = "Önceki oturumdan kalan DNS ayarı geri alındı" if ok else "Önceki oturumdan kalan DNS ayarı geri alınamadı"
            return f"{prefix}: {msg}"
