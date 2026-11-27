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
from concurrent.futures import ThreadPoolExecutor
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
_PAC_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")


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


# Kayıt "kökü" iki etiketli olan uzantılar (Public Suffix List'in sık kullanılan küçük bir alt kümesi).
# 2022'den beri .tr altına doğrudan kayıt yapılabildiği için "uzantı 3 harfse çifttir" sezgisi kullanılmaz.
_MULTI_PART_SUFFIXES = frozenset(
    """
    com.tr net.tr org.tr gov.tr edu.tr bel.tr pol.tr tsk.tr k12.tr gen.tr biz.tr info.tr web.tr av.tr dr.tr
    bbs.tr name.tr tel.tr mil.tr kep.tr
    co.uk org.uk gov.uk ac.uk me.uk ltd.uk plc.uk net.uk
    com.au net.au org.au edu.au gov.au
    co.jp ne.jp or.jp ac.jp go.jp
    com.br net.br org.br gov.br
    co.nz co.za co.kr co.in co.il com.cn com.mx com.sg com.hk com.tw com.ar com.ua
    github.io blogspot.com pages.dev netlify.app vercel.app herokuapp.com appspot.com web.app firebaseapp.com
    """.split()
)


def get_base_domain(host: str) -> str:
    """Alt alan adlarını (örn. www.instagram.com -> instagram.com, ei.phncdn.com -> phncdn.com) kök etki alanına indirger.

    IP adresleri olduğu gibi döner (192.168.1.10 -> 192.168.1.10, '1.10' değil).
    """
    h = host.strip().strip("[]").lower().rstrip(".")
    try:
        ipaddress.ip_address(h)
        return h
    except ValueError:
        pass
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    if ".".join(parts[-2:]) in _MULTI_PART_SUFFIXES:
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


def _read_der_tlv(buf: bytes, pos: int) -> Optional[Tuple[int, bytes, int]]:
    if pos + 2 > len(buf):
        return None
    tag = buf[pos]
    lb = buf[pos + 1]
    cur = pos + 2
    if lb < 0x80:
        length = lb
    else:
        n_bytes = lb & 0x7F
        if n_bytes == 0 or n_bytes > 4 or cur + n_bytes > len(buf):
            return None
        length = int.from_bytes(buf[cur : cur + n_bytes], "big")
        cur += n_bytes
    if cur + length > len(buf):
        return None
    return tag, buf[cur : cur + length], cur + length


def _cert_host_matches(pattern: str, host: str) -> bool:
    p = pattern.strip().lower().rstrip(".")
    h = host.strip().lower().rstrip(".")
    if not p or not h:
        return False
    if p == h:
        return True
    if p.startswith("*.") and p.count(".") >= 2:
        suffix = p[2:]
        return "." in h and h.split(".", 1)[1] == suffix
    return False


def _x509_der_is_mismatched_or_self_signed(cert_der: bytes, expected_host: str) -> bool:
    """Yaprak X.509 DER sertifikasının kendinden imzalı veya beklenen alan adıyla uyumsuz olup olmadığını sınar."""
    outer = _read_der_tlv(cert_der, 0)
    if outer is None or outer[0] != 0x30:
        return False
    tbs_tlv = _read_der_tlv(outer[1], 0)
    if tbs_tlv is None or tbs_tlv[0] != 0x30:
        return False
    tbs = tbs_tlv[1]
    pos = 0
    first = _read_der_tlv(tbs, pos)
    if first is None:
        return False
    if first[0] == 0xA0:  # [0] EXPLICIT Version
        pos = first[2]
    fields = []
    for _ in range(5):  # serial, signature, issuer, validity, subject
        item = _read_der_tlv(tbs, pos)
        if item is None:
            return False
        fields.append(item)
        pos = item[2]
    issuer_raw = fields[2][1]
    subject_raw = fields[4][1]
    if issuer_raw and issuer_raw == subject_raw:
        return True  # kendinden imzalı (self-signed) sertifika

    names: list[str] = []
    # SubjectAltName (OID 2.5.29.17 = 06 03 55 1d 11) içindeki dNSName [2] (0x82) alanları
    while pos < len(tbs):
        item = _read_der_tlv(tbs, pos)
        if item is None:
            break
        pos = item[2]
        if item[0] == 0xA3:  # extensions [3] EXPLICIT SEQUENCE OF Extension
            ext_seq = _read_der_tlv(item[1], 0)
            if ext_seq and ext_seq[0] == 0x30:
                ep = 0
                while ep < len(ext_seq[1]):
                    ext = _read_der_tlv(ext_seq[1], ep)
                    if ext is None:
                        break
                    ep = ext[2]
                    if ext[0] == 0x30 and ext[1].startswith(b"\x06\x03\x55\x1d\x11"):
                        # OID sonrası opsiyonel BOOLEAN + OCTET STRING (0x04)
                        op = 5
                        while op < len(ext[1]):
                            sub = _read_der_tlv(ext[1], op)
                            if sub is None:
                                break
                            op = sub[2]
                            if sub[0] == 0x04:
                                gn_seq = _read_der_tlv(sub[1], 0)
                                if gn_seq and gn_seq[0] == 0x30:
                                    gp = 0
                                    while gp < len(gn_seq[1]):
                                        gn = _read_der_tlv(gn_seq[1], gp)
                                        if gn is None:
                                            break
                                        gp = gn[2]
                                        if gn[0] == 0x82:  # dNSName IA5String
                                            names.append(gn[1].decode("ascii", errors="ignore"))

    # SAN yoksa Subject CommonName (OID 2.5.4.3 = 06 03 55 04 03) yedeği
    if not names:
        idx = subject_raw.find(b"\x06\x03\x55\x04\x03")
        if idx >= 0:
            cn_tlv = _read_der_tlv(subject_raw, idx + 5)
            if cn_tlv is not None:
                names.append(cn_tlv[1].decode("utf-8", errors="ignore"))

    if names and not any(_cert_host_matches(n, expected_host) for n in names):
        return True
    return False


def tls_flight_is_fake_block(data: bytes, expected_host: str) -> bool:
    """DIRECT yanıtta gelen 0x16 0x03 kaydının sahte engel sertifikası veya bozuk el sıkışma olup olmadığını denetler."""
    h = expected_host.strip().strip("[]").lower().rstrip(".")
    if not h or is_loopback_host(h):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass

    if len(data) >= 43 and data[0] == 0x16 and data[1] == 0x03 and data[5] != 0x02:
        return True

    # TLS 1.2 Handshake kayıtlarını yürüyerek açıkta gelen Certificate (0x0b) mesajını incele
    rec_buf = bytearray()
    rp = 0
    while rp + 5 <= len(data):
        ctype = data[rp]
        rlen = struct.unpack("!H", data[rp + 3 : rp + 5])[0]
        body = data[rp + 5 : min(len(data), rp + 5 + rlen)]
        if ctype == 0x16:
            rec_buf.extend(body)
        rp += 5 + rlen

    hp = 0
    while hp + 4 <= len(rec_buf):
        htype = rec_buf[hp]
        hlen = int.from_bytes(rec_buf[hp + 1 : hp + 4], "big")
        if hp + 4 + hlen > len(rec_buf):
            break  # yarım kalmış kayıt: yanlış pozitif vermemek için atla
        hbody = bytes(rec_buf[hp + 4 : hp + 4 + hlen])
        if htype == 0x0B and len(hbody) >= 6:  # Certificate: total_len(3) + first_cert_len(3) + der
            first_len = int.from_bytes(hbody[3:6], "big")
            if 0 < first_len <= len(hbody) - 6:
                leaf_der = hbody[6 : 6 + first_len]
                if _x509_der_is_mismatched_or_self_signed(leaf_der, h):
                    return True
        hp += 4 + hlen
    return False


class LearnedDomainStore:
    """Hangi sitenin normal açıldığını, hangisinin hangi DPI yöntemiyle açıldığını öğrenip diske kaydeder."""

    # Başlangıçta bilinen güvenli ve bilinen derin DPI siteleri
    DEFAULT_SAFE_SUFFIXES = (".gov.tr", ".edu.tr", ".bel.tr", ".pol.tr", ".tsk.tr", ".k12.tr")

    _blocked_file_lock = threading.Lock()

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._dirty = threading.Event()
        self._writer: Optional[threading.Thread] = None
        self._routes: Dict[str, str] = {}
        self._safe_bases: Set[str] = set()
        self._provisional: Set[str] = set()
        self._load()
        atexit.register(self.flush)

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
        """Kaydı arka plandaki TEK yazıcıya bırakır (ağ döngüsü disk yazımıyla bloklanmaz).

        Ardışık kayıtlar 200 ms içinde birleştirilir; dosya her zaman tmp + os.replace ile atomik yazılır,
        böylece eşzamanlı kayıtlar birbirinin üzerine yarım/eski içerik yazamaz.
        """
        self._dirty.set()
        with self._lock:
            if self._writer is None:
                self._writer = threading.Thread(
                    target=self._writer_loop, name="SuperDPI-LearnedWriter", daemon=True
                )
                self._writer.start()

    def _writer_loop(self) -> None:
        while True:
            if not self._dirty.wait(timeout=5.0):
                with self._lock:
                    if not self._dirty.is_set():
                        self._writer = None
                        return
                continue
            time.sleep(0.2)
            self._dirty.clear()
            self._write_now()

    def _write_now(self) -> None:
        with self._write_lock:
            with self._lock:
                # Kararı henüz kesinleşmemiş (provisional) kayıtlar diske yazılmaz
                payload = {k: v for k, v in self._routes.items() if k not in self._provisional}
            try:
                CONFIG_DIR.mkdir(parents=True, exist_ok=True)
                tmp = LEARNED_DOMAINS_FILE.with_name(LEARNED_DOMAINS_FILE.name + ".tmp")
                tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
                for attempt in range(5):
                    try:
                        os.replace(tmp, LEARNED_DOMAINS_FILE)
                        break
                    except PermissionError:  # antivirüs / başka okuyucu dosyayı anlık kilitlemiş olabilir
                        time.sleep(0.05 * (attempt + 1))
            except Exception:
                pass

    def flush(self) -> None:
        """Bekleyen kaydı hemen diske yazar (proxy durdurulurken / çıkışta)."""
        if self._dirty.is_set():
            self._dirty.clear()
            self._write_now()

    def get_strategy(self, host: str) -> Optional[str]:
        h = host.strip().lower().rstrip(".")
        if h.endswith(self.DEFAULT_SAFE_SUFFIXES):
            return STRATEGY_DIRECT
        base = get_base_domain(h)
        if base in self._safe_bases:
            return STRATEGY_DIRECT
        with self._lock:
            return self._routes.get(h) or self._routes.get(base)

    def record_strategy(self, host: str, strategy: str, provisional: bool = False) -> None:
        """Siteyi stratejiyle öğrenir. `provisional=True`: karar henüz kesin değil (yavaş DIRECT hâlâ sınanıyor) —
        strateji hemen kullanılır ama site, kesinleşene kadar motorun engelli listesine eklenmez."""
        h = host.strip().lower().rstrip(".")
        base = get_base_domain(h)
        with self._lock:
            base_prev = self._routes.get(base)
            was_provisional = base in self._provisional or h in self._provisional
            # Kök alan kesinleşmiş bir DPI aşma kuralına sahipse, engelsiz bir alt alanın (örn. cdn.)
            # DIRECT açılması kök alanı ezmemeli; yalnızca o alt alan DIRECT kaydedilir.
            if (
                strategy == STRATEGY_DIRECT
                and h != base
                and base_prev is not None
                and base_prev != STRATEGY_DIRECT
                and base not in self._provisional
            ):
                target_key = h
            else:
                target_key = base
                if strategy != STRATEGY_DIRECT and h != base:
                    self._routes.pop(h, None)
            prev = self._routes.get(target_key)
            self._routes[target_key] = strategy
            if provisional:
                self._provisional.add(target_key)
            else:
                self._provisional.discard(target_key)
                self._provisional.discard(base)
        changed = prev != strategy
        if not provisional and (changed or was_provisional):
            self.save()
        if (changed or was_provisional) and not provisional:
            # Eğer engelli bir site keşfedildiyse çekirdek Zapret listesine de ekle
            if strategy != STRATEGY_DIRECT:
                try:
                    with self._blocked_file_lock:
                        existing = set()
                        ensure_auto_blocked_file(AUTO_BLOCKED_FILE)
                        if AUTO_BLOCKED_FILE.exists():
                            existing = set(
                                AUTO_BLOCKED_FILE.read_text(encoding="utf-8", errors="ignore").splitlines()
                            )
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
    RUNONCE_VALUE = "SuperDPI_SafeProxyReset"
    PAC_DIRECT_SUFFIXES = (
        "gov.tr", "edu.tr", "com.tr", "net.tr", "org.tr", "bel.tr",
        "instagram.com", "cdninstagram.com", "fbcdn.net", "facebook.com", "whatsapp.com",
        "youtube.com", "googlevideo.com", "ytimg.com", "google.com", "gstatic.com", "googleapis.com",
        "speedtest.net", "ooklaserver.net", "hizinitestet.com", "fast.com", "nflxvideo.net", "netflix.com",
        "steampowered.com", "steamserver.net", "twitch.tv", "ttvnw.net", "chatgpt.com", "openai.com",
    )
    _ctrl_handler_ref = None
    _session_watcher: Optional[threading.Thread] = None
    _session_hwnd: Optional[int] = None
    _active_port: int = 8881
    _desired_port: Optional[int] = None
    _reg_lock = threading.RLock()

    @staticmethod
    def session_window_class() -> str:
        return f"SuperDPISessionEndWatcher_{os.getpid()}"

    @staticmethod
    def runonce_cleanup_command(port: int = 8881) -> str:
        """Uygulama zorla kapatılırsa (Görev Yöneticisi, elektrik) bir sonraki oturum açılışında çalışır.

        Yalnızca HÂLÂ bizim PAC adresimizi gösteren AutoConfigURL'i siler — aksi hâlde tarayıcılar ölü
        127.0.0.1 adresinden PAC indirmeye çalışıp her istekte ~2 sn bekler. RunOnce sınırı 260 karakter.
        """
        return (
            "powershell -NoP -NonI -W Hidden -C \"$k='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\"
            "Internet Settings';if((Get-ItemProperty $k).AutoConfigURL -like '*:"
            f"{int(port)}/proxy.pac'){{Remove-ItemProperty $k AutoConfigURL}}\""
        )

    @classmethod
    def build_pac_script(
        cls,
        host: str = "127.0.0.1",
        port: int = 8881,
        extra_direct_domains: Optional[Set[str]] = None,
    ) -> bytes:
        # Yüksek bant genişlikli hız testi, video CDN ve Türkiye siteleri Python proxy'ye HİÇ girmeden
        # %100 donanım hızıyla doğrudan (DIRECT) çıkar -> %0 CPU kullanımı, 0 kasma!
        # Her giriş "bu alan ve tüm alt alanları" demektir: 'fast.com' -> fast.com, www.fast.com (breakfast.com DEĞİL).
        direct = {d: 1 for d in cls.PAC_DIRECT_SUFFIXES}
        for d in sorted(extra_direct_domains or ())[:300]:
            d = str(d).strip().lower().rstrip(".")
            if "." in d and _PAC_DOMAIN_RE.match(d):
                direct[d] = 1
        # json.dumps yalnızca doğrulanmış [a-z0-9.-] adları görür; yine de JS dizgesi olarak güvenli kaçışlıdır
        direct_js = json.dumps(direct, separators=(",", ":"), sort_keys=True)
        proxy_js = json.dumps(f"PROXY {host}:{int(port)}; DIRECT")

        # Eski Windows PAC motoru (JScript/ES3) ile uyumlu: endsWith / let / ok fonksiyonu yok
        pac = (
            "function FindProxyForURL(url, host) {\n"
            "  host = host.toLowerCase();\n"
            "  if (isPlainHostName(host) ||\n"
            "      host === 'localhost' ||\n"
            "      shExpMatch(host, '*.local') ||\n"
            "      shExpMatch(host, '127.*') ||\n"
            "      shExpMatch(host, '10.*') ||\n"
            "      shExpMatch(host, '192.168.*')) {\n"
            "    return 'DIRECT';\n"
            "  }\n"
            f"  var directMap = {direct_js};\n"
            "  var h = host;\n"
            "  while (h) {\n"
            "    if (directMap.hasOwnProperty(h)) return 'DIRECT';\n"
            "    var dot = h.indexOf('.');\n"
            "    if (dot < 0) break;\n"
            "    h = h.substring(dot + 1);\n"
            "  }\n"
            f"  return {proxy_js};\n"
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
        cls._active_port = int(port)
        if os.name != "nt" or cls._ctrl_handler_ref is not None:
            return
        try:
            import ctypes

            handler_type = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint)

            def _on_ctrl(ctrl_type: int) -> int:
                # CTRL_CLOSE_EVENT(2), CTRL_LOGOFF_EVENT(5), CTRL_SHUTDOWN_EVENT(6)
                if ctrl_type in (0, 1, 2, 5, 6):
                    cls.disable_if_ours(cls._active_port)
                return 0

            cls._ctrl_handler_ref = handler_type(_on_ctrl)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(cls._ctrl_handler_ref, 1)
        except Exception:
            pass

    @classmethod
    def enable(cls, host: str = "127.0.0.1", port: int = 8881) -> bool:
        if os.name != "nt":
            return False
        with cls._reg_lock:
            try:
                import winreg

                cls._desired_port = int(port)
                pac_url = f"http://{host}:{port}/proxy.pac"
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_SET_VALUE) as key:
                    # Kritik: Sert ProxyEnable=0 tutulur, esnek PAC AutoConfigURL kullanılır!
                    winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
                    winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)

                # Ek emniyet kemeri: Ani kapanma sonrası bir sonraki oturum açılışında bizim PAC kaydımızı temizle
                try:
                    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, cls.RUNONCE_PATH, 0, winreg.KEY_SET_VALUE) as rkey:
                        winreg.SetValueEx(rkey, cls.RUNONCE_VALUE, 0, winreg.REG_SZ, cls.runonce_cleanup_command(port))
                except Exception:
                    pass

                cls._register_shutdown_handler(port)
                cls._start_session_end_watcher(port)
                cls._notify_wininet()
                return True
            except Exception:
                return False

    @classmethod
    def ensure_enabled(cls, host: str = "127.0.0.1", port: int = 8881) -> bool:
        """Proxy çalışırken PAC kaydı SİLİNMİŞSE (örn. oto-başlatma ile RunOnce aynı anda çalıştı) geri yazar.

        Kullanıcı ya da başka bir program farklı bir AutoConfigURL koyduysa veya ProxyEnable=1 açtıysa dokunulmaz.
        """
        if os.name != "nt":
            return False
        with cls._reg_lock:
            if cls._desired_port != int(port):
                return False
            try:
                import winreg

                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, cls.REG_PATH, 0, winreg.KEY_READ) as key:
                    try:
                        proxy_en, _ = winreg.QueryValueEx(key, "ProxyEnable")
                    except FileNotFoundError:
                        proxy_en = 0
                    if int(proxy_en or 0) != 0:
                        return False
                    try:
                        current, _ = winreg.QueryValueEx(key, "AutoConfigURL")
                    except FileNotFoundError:
                        current = ""
                if str(current).strip():
                    return False
                return cls.enable(host, port)
            except Exception:
                return False

    @classmethod
    def _start_session_end_watcher(cls, port: int) -> None:
        """Windows kapanırken / oturum kapanırken PAC kaydını temizler.

        GUI exe'nin konsolu olmadığından SetConsoleCtrlHandler kapanışta hiç çağrılmaz. Bunun yerine görünmez
        üst düzey bir pencere WM_ENDSESSION yayınını yakalar (HWND_MESSAGE pencereleri yayın almaz).
        Sınıf adına PID eklenir ki başka bir SuperDPI süreciyle FindWindowW / UIPI çakışması yaşanmasın.
        """
        cls._active_port = int(port)
        if os.name != "nt" or (cls._session_watcher is not None and cls._session_watcher.is_alive()):
            return
        ready = threading.Event()

        def _run() -> None:
            try:
                import ctypes
                from ctypes import wintypes

                user32 = ctypes.WinDLL("user32", use_last_error=True)
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                LRESULT = ctypes.c_ssize_t
                WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
                user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
                user32.DefWindowProcW.restype = LRESULT
                user32.CreateWindowExW.restype = wintypes.HWND
                user32.CreateWindowExW.argtypes = [
                    wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                    wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
                ]
                kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
                kernel32.GetModuleHandleW.restype = wintypes.HMODULE

                WM_ENDSESSION = 0x0016

                def _wndproc(hwnd, msg, wparam, lparam):  # type: ignore[no-untyped-def]
                    if msg == WM_ENDSESSION and wparam:
                        cls.disable_if_ours(cls._active_port)
                        return 0
                    return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

                class WNDCLASSW(ctypes.Structure):
                    _fields_ = [
                        ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                        ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                        ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
                    ]

                proc = WNDPROC(_wndproc)
                hinst = kernel32.GetModuleHandleW(None)
                cls_name = cls.session_window_class()
                wc = WNDCLASSW()
                wc.lpfnWndProc = proc
                wc.hInstance = hinst
                wc.lpszClassName = cls_name
                user32.RegisterClassW(ctypes.byref(wc))
                hwnd = user32.CreateWindowExW(0, cls_name, "SuperDPI", 0, 0, 0, 0, 0, None, None, hinst, None)
                if not hwnd:
                    ready.set()
                    return
                cls._session_proc_ref = proc  # GC'nin geri çağrıyı toplamasını engelle
                cls._session_hwnd = int(hwnd)
                ready.set()
                msg = wintypes.MSG()
                while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                    user32.TranslateMessage(ctypes.byref(msg))
                    user32.DispatchMessageW(ctypes.byref(msg))
            except Exception:
                ready.set()

        cls._session_watcher = threading.Thread(target=_run, name="SuperDPI-SessionEnd", daemon=True)
        cls._session_watcher.start()
        ready.wait(timeout=1.0)

    @classmethod
    def disable_if_ours(cls, port: int = 8881) -> bool:
        if os.name != "nt":
            return False
        with cls._reg_lock:
            if cls._desired_port == int(port):
                cls._desired_port = None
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

                # Temiz kapanışta yalnızca bu porta ait RunOnce temizliğini sil (başka porttaki örneğe dokunma)
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, cls.RUNONCE_PATH, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE
                    ) as rkey:
                        run_cmd, _ = winreg.QueryValueEx(rkey, cls.RUNONCE_VALUE)
                        if f":{int(port)}/proxy.pac" in str(run_cmd):
                            winreg.DeleteValue(rkey, cls.RUNONCE_VALUE)
                except OSError:
                    pass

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
        self.idle_timeout = self.IDLE_TIMEOUT
        # Aynı tam alan adı için eşzamanlı keşifler TEK uçuşta birleşir (host -> bulunan strateji veya None).
        # Taban alan yerine tam ad kullanılır ki kayıplı/ölü bir alt alan (örn. cdn.) ana siteyi kilitlemesin.
        self._discoveries: Dict[str, "asyncio.Future[Optional[str]]"] = {}
        self._failed_until: Dict[str, float] = {}
        self._doh_inflight: Dict[str, "asyncio.Future[list]"] = {}
        self._doh_executor: Optional[ThreadPoolExecutor] = None
        self._background: Set["asyncio.Future"] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._server: Optional[asyncio.AbstractServer] = None
        self._running = False
        atexit.register(self.stop)

    IDLE_TIMEOUT = 300.0  # iki yönde de bu kadar süre veri yoksa tünel kapanır (ölü bağlantı birikmesin)
    DIRECT_FAST_CHECK = 0.65  # DIRECT bu sürede yanıt vermezse paralel olarak DPI aşma da denenir
    FAILED_COOLDOWN = 10.0  # hiçbir yöntemle açılamayan site bu süre boyunca yeniden keşfedilmez
    # TCP kurulumu için süre. Windows kaybolan SYN'i 1. ve 3. saniyede yeniden gönderir; bazı sunuculara giden yolda
    # ara ara SYN kaybı oluyor. Süre 3 sn'nin altında olursa sağlam bir strateji "başarısız" sayılır ve site kopar.
    CONNECT_TIMEOUT = 4.5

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

        self._doh_executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="SuperDPI-DoH")

        def _runner() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            # getaddrinfo (open_connection) bu havuzda çalışır. Windows'ta çözülemeyen bir ad ~5 sn sürebilir;
            # varsayılan küçük havuz (CPU+4) birkaç yavaş adla dolup bilinen DIRECT siteleri de bekletmesin.
            resolve_executor = ThreadPoolExecutor(max_workers=64, thread_name_prefix="SuperDPI-Resolve")
            loop.set_default_executor(resolve_executor)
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
                    self._watchdog_task = loop.create_task(self._system_proxy_watchdog())
                ready.set()
                loop.run_forever()
            except Exception as exc:
                err_holder.append(exc)
                ready.set()
            finally:
                try:
                    loop.run_until_complete(asyncio.wait_for(self._shutdown(), timeout=2.0))
                except Exception:
                    pass
                resolve_executor.shutdown(wait=False, cancel_futures=True)
                loop.close()
                self._running = False

        self._thread = threading.Thread(target=_runner, name="SuperDPI-SmartAutoPilot", daemon=True)
        self._thread.start()
        ready.wait(timeout=4.0)
        if err_holder:
            raise err_holder[0]

    async def _shutdown(self) -> None:
        """Dinlemeyi bırakır ve AÇIK TÜM tünelleri kapatır (aksi hâlde soketler ve görevler sızar)."""
        if self._server is not None:
            self._server.close()
        current = asyncio.current_task()
        tasks = [t for t in asyncio.all_tasks() if t is not current and not t.done()]
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.wait(tasks, timeout=1.0)
        if self._server is not None:
            try:
                # Python 3.12+: wait_closed açık bağlantıları da bekler — yukarıda iptal edildiler
                await asyncio.wait_for(self._server.wait_closed(), timeout=0.5)
            except Exception:
                pass

    async def _system_proxy_watchdog(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            await asyncio.sleep(10.0)
            try:
                if await loop.run_in_executor(None, WindowsSystemProxyHelper.ensure_enabled, self.host, self.port):
                    self._log("[Sistem] Silinen proxy (PAC) ayarı geri yazıldı.")
            except Exception:
                pass

    def stop(self) -> None:
        atexit.unregister(self.stop)
        if self.set_system_proxy:
            with WindowsSystemProxyHelper._reg_lock:
                if WindowsSystemProxyHelper._desired_port == int(self.port):
                    WindowsSystemProxyHelper._desired_port = None
        self.store.flush()
        loop = self._loop
        was_running = self._running
        self._running = False
        if was_running and loop is not None:
            try:
                asyncio.run_coroutine_threadsafe(self._shutdown(), loop).result(timeout=3.0)
            except Exception:
                pass
            try:
                loop.call_soon_threadsafe(loop.stop)
            except Exception:
                pass
            if self._thread and self._thread.is_alive():
                self._thread.join(timeout=3.0)
        if self._doh_executor is not None:
            self._doh_executor.shutdown(wait=False, cancel_futures=True)
            self._doh_executor = None
        # PAC temizliği döngü ve bekçi durdurulduktan SONRA da yapılır ki uçuştaki bekçi kaydı geri bırakamasın
        if self.set_system_proxy:
            WindowsSystemProxyHelper.disable_if_ours(self.port)

    def _is_self_endpoint(self, host: str, port: int) -> bool:
        return int(port) == int(self.port) and is_loopback_host(str(host))

    async def _open_single_upstream(
        self, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self._is_self_endpoint(host, port):
            raise SelfLoopError(f"{host}:{port} proxy'nin kendisi")
        # Happy Eyeballs (RFC 8305): IPv6 adresi reddedilir/kara deliğe düşerse 250 ms sonra IPv4 de yarışır.
        reader, writer = await asyncio.open_connection(host, port, happy_eyeballs_delay=0.25)
        # DNS ile 127.0.0.1'e çözülen adlar (örn. localtest.me) için bağlantı sonrası kontrol
        peer = writer.get_extra_info("peername")
        if peer and self._is_self_endpoint(str(peer[0]), int(peer[1])):
            writer.close()
            raise SelfLoopError(f"{host}:{port} -> proxy'nin kendisi ({peer[0]})")
        return reader, writer

    async def _open_upstream(
        self, host: "str | Tuple[str, ...] | list[str]", port: int, timeout: float
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Tüm üst bağlantılar buradan açılır: proxy'nin kendine bağlanmasını (döngü) engeller ve
        çoklu DoH IP'si varsa Happy Eyeballs (300 ms kademeli yarış) ile sağlam IP'yi seçer."""
        if isinstance(host, str):
            return await asyncio.wait_for(self._open_single_upstream(host, port), timeout=timeout)
        candidates = [str(h) for h in host if h][:4]
        if not candidates:
            raise OSError("Üst bağlantı adresi boş")
        if len(candidates) == 1:
            return await asyncio.wait_for(self._open_single_upstream(candidates[0], port), timeout=timeout)

        async def _race_candidates() -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            pending: Set["asyncio.Task[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]"] = set()
            winner_pair: Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter]] = None
            last_exc: Optional[BaseException] = None
            idx = 0
            try:
                while idx < len(candidates) or pending:
                    if idx < len(candidates):
                        pending.add(asyncio.create_task(self._open_single_upstream(candidates[idx], port)))
                        idx += 1
                    wait_sec = 0.30 if idx < len(candidates) else None
                    done, pending = await asyncio.wait(
                        pending, timeout=wait_sec, return_when=asyncio.FIRST_COMPLETED
                    )
                    for d in done:
                        if d.cancelled():
                            continue
                        exc = d.exception()
                        if exc is None:
                            winner_pair = d.result()
                            return winner_pair
                        last_exc = exc
                        if isinstance(exc, SelfLoopError):
                            raise exc
                raise last_exc or OSError("Tüm DoH IP'lerine bağlantı başarısız")
            finally:
                for t in pending:
                    t.cancel()
                if pending:
                    leftovers = await asyncio.gather(*pending, return_exceptions=True)
                    for item in leftovers:
                        if isinstance(item, tuple) and len(item) == 2 and item is not winner_pair:
                            try:
                                item[1].close()
                            except Exception:
                                pass

        return await asyncio.wait_for(_race_candidates(), timeout=timeout)

    async def _resolve_doh_list(self, target_host: str) -> list[str]:
        """DoH ile tüm A kayıtlarını çözer; uçuştaki aynı ad sorgularını birleştirir."""
        loop = asyncio.get_running_loop()
        key = target_host.strip().lower().rstrip(".")
        fut = self._doh_inflight.get(key)
        created = False
        t_doh = time.perf_counter()
        if fut is None:
            created = True
            fut = loop.run_in_executor(self._doh_executor, self.doh.resolve_a, key, True)
            self._doh_inflight[key] = fut

            def _done(f: "asyncio.Future[list]", k: str = key) -> None:
                if self._doh_inflight.get(k) is f:
                    del self._doh_inflight[k]

            fut.add_done_callback(_done)
        try:
            ips = await asyncio.shield(fut)
        except asyncio.CancelledError:
            raise
        except Exception:
            ips = []
        if not ips and created:
            doh_ms = int((time.perf_counter() - t_doh) * 1000)
            self._log(f"[DoH] {key} -> doh_empty ({doh_ms} ms)")
        return list(ips) if ips else []

    async def _resolve_doh(self, target_host: str) -> str:
        """Geriye dönük uyumlu tek-adres DoH çözümleyici."""
        ips = await self._resolve_doh_list(target_host)
        return ips[0] if ips else target_host

    async def _resolve_doh_addrs(self, target_host: str) -> "str | Tuple[str, ...]":
        """Çoklu DoH IP'lerini döndürür (ilk IP ölü/kayıplı ise yedek IP'ler de yarışır)."""
        if "_resolve_doh" in self.__dict__:
            return await self._resolve_doh(target_host)
        ips = await self._resolve_doh_list(target_host)
        if not ips:
            return target_host
        return ips[0] if len(ips) == 1 else tuple(ips[:4])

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

    _TCP_CONNECT_FAIL_REASONS = ("connect_timeout", "dns_error", "connect_refused", "connect_error")

    async def _attempt_upstream_tls(
        self,
        connect_addr: "str | Tuple[str, ...] | list[str]",
        target_port: int,
        client_hello: bytes,
        strategy: str,
        timeout: float,
    ) -> Tuple[Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]], str]:
        """Belirtilen stratejiyle hedefe bağlanıp gerçek bir TLS ServerHello (0x16 0x03) gelip gelmediğini sınar;
        (bağlantı_üçlüsü, durum_nedeni) döndürür."""
        if "_try_upstream_tls" in self.__dict__:
            res = await self._try_upstream_tls(connect_addr, target_port, client_hello, strategy, timeout)
            return res, ("ok" if res is not None else "failed")

        remote_writer: Optional[asyncio.StreamWriter] = None
        ok = False
        try:
            # Kurulum süresi strateji sınamasından ayrı: `timeout` yalnızca ServerHello beklemesidir.
            try:
                remote_reader, remote_writer = await self._open_upstream(
                    connect_addr, target_port, timeout=self.CONNECT_TIMEOUT
                )
            except (asyncio.TimeoutError, TimeoutError):
                return None, "connect_timeout"
            except socket.gaierror:
                return None, "dns_error"
            except ConnectionRefusedError:
                return None, "connect_refused"
            except ConnectionResetError:
                return None, "connect_rst"
            except Exception:
                return None, "connect_error"

            sock = remote_writer.get_extra_info("socket")
            if sock is None:
                return None, "connect_error"

            def _classify_payload(buf: bytes) -> Optional[str]:
                if not buf:
                    return None
                if buf[0] == 0x15:
                    return "tls_alert"
                if buf.startswith(b"HTTP/") or b"<html" in buf[:256].lower():
                    return "fake_http"
                return None

            send_err = False
            try:
                await self._send_with_strategy(sock, remote_writer, client_hello, strategy)
            except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError):
                send_err = True

            try:
                first_resp = await asyncio.wait_for(
                    remote_reader.read(16384), timeout=0.05 if send_err else timeout
                )
            except (asyncio.TimeoutError, TimeoutError):
                early = _classify_payload(bytes(getattr(remote_reader, "_buffer", b"")))
                return None, (early or ("rst" if send_err else "server_hello_timeout"))
            except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, Exception):
                # DPI cihazları sıklıkla sahte HTTP yanıtı veya TLS Alert gönderip hemen arkasından RST basar;
                # StreamReader.read() tamponda veri varken bile önce istisna fırlattığı için tampona bakılır.
                early = _classify_payload(bytes(getattr(remote_reader, "_buffer", b"")))
                return None, (early or "rst")

            if not first_resp:
                return None, ("rst" if send_err else "eof")
            # Gerçek bir TLS Handshake yanıtı (0x16 0x03 ...) gelmeli!
            if len(first_resp) >= 5 and first_resp[0] == 0x16 and first_resp[1] == 0x03:
                if strategy == STRATEGY_DIRECT:
                    sni_bounds = find_tls_sni_bounds(client_hello)
                    sni_host = (
                        client_hello[sni_bounds[0] : sni_bounds[1]].decode("ascii", errors="ignore")
                        if sni_bounds is not None
                        else (connect_addr if isinstance(connect_addr, str) else "")
                    )
                    if tls_flight_is_fake_block(first_resp, sni_host):
                        return None, "fake_cert"
                ok = True
                return (remote_reader, remote_writer, first_resp), "ok"
            if first_resp[0] == 0x15:
                return None, "tls_alert"
            if first_resp.startswith(b"HTTP/") or b"<html" in first_resp[:256].lower():
                return None, "fake_http"
            return None, "invalid_tls"
        finally:
            # İptal (yarışı kaybetme, stop) dahil her başarısız çıkışta üst bağlantıyı kapat
            if not ok and remote_writer is not None:
                try:
                    remote_writer.close()
                except Exception:
                    pass

    async def _try_upstream_tls(
        self,
        connect_addr: "str | Tuple[str, ...] | list[str]",
        target_port: int,
        client_hello: bytes,
        strategy: str,
        timeout: float,
    ) -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
        """Belirtilen stratejiyle hedefe bağlanıp gerçek bir TLS ServerHello (0x16 0x03) gelip gelmediğini sınar."""
        res, _reason = await self._attempt_upstream_tls(
            connect_addr, target_port, client_hello, strategy, timeout
        )
        return res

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
        t_start = time.perf_counter()
        host_key = target_host.strip().lower().rstrip(".")

        def _log_fail(reason: str) -> None:
            ms = int((time.perf_counter() - t_start) * 1000)
            self._log(f"[Bağlantı] {host_key} -> {reason or 'failed'} ({ms} ms)")

        if not self.smart_autopilot:
            addrs = await self._resolve_doh_addrs(target_host)
            res, reason = await self._attempt_upstream_tls(
                addrs, target_port, client_hello, STRATEGY_MICRO_2B, timeout=4.5
            )
            if res is None:
                _log_fail(reason)
            return res

        known = self.store.get_strategy(target_host)
        skip_direct = False
        skip_doh_tcp = False
        known_reason = ""
        if known is not None:
            addr = target_host if known == STRATEGY_DIRECT else await self._resolve_doh_addrs(target_host)
            res, known_reason = await self._attempt_upstream_tls(
                addr,
                target_port,
                client_hello,
                known,
                timeout=3.5 if known != STRATEGY_DIRECT else 2.2,
            )
            if res is not None:
                return res
            # Önceden DIRECT sanılan bir site sonradan engellendiyse aynı DIRECT'i ikinci kez beklemeden keşfet;
            # DoH IP'sine TCP kurulumu hiç yapılamadıysa aynı ölü IP'ye tekrar TCP zaman aşımı ekleme.
            skip_direct = known == STRATEGY_DIRECT
            skip_doh_tcp = known != STRATEGY_DIRECT and known_reason in self._TCP_CONNECT_FAIL_REASONS

        base = get_base_domain(host_key)
        now = time.monotonic()
        if self._failed_until.get(host_key, 0.0) > now:
            _log_fail("cooldown")
            return None  # az önce hiçbir yöntemle açılamadı: sekmeler aynı ölü hedefi tekrar tekrar denemesin

        leader = self._discoveries.get(host_key)
        if leader is not None:
            # Aynı hedef için keşif zaten sürüyor: sıraya girip AYNI keşfi baştan yapmak yerine sonucunu bekle,
            # sonra kendi bağlantını bulunan yöntemle aç.
            strategy = await asyncio.shield(leader)
            if strategy is None:
                _log_fail("discovery_failed")
                return None
            addr = target_host if strategy == STRATEGY_DIRECT else await self._resolve_doh_addrs(target_host)
            res, fol_reason = await self._attempt_upstream_tls(addr, target_port, client_hello, strategy, timeout=4.0)
            if res is None:
                _log_fail(fol_reason)
            return res

        fut: "asyncio.Future[Optional[str]]" = asyncio.get_running_loop().create_future()
        self._discoveries[host_key] = fut
        strategy: Optional[str] = None
        reason_box = [known_reason]
        try:
            res, strategy = await self._discover(
                target_host,
                target_port,
                client_hello,
                base,
                skip_direct=skip_direct,
                skip_doh_tcp=skip_doh_tcp,
                reason_out=reason_box,
            )
            if strategy is None:
                if len(self._failed_until) > 2048:
                    self._failed_until = {k: v for k, v in self._failed_until.items() if v > now}
                self._failed_until[host_key] = time.monotonic() + self.FAILED_COOLDOWN
                _log_fail(reason_box[0] or known_reason or "failed")
            return res
        finally:
            if self._discoveries.get(host_key) is fut:
                del self._discoveries[host_key]
            if not fut.done():
                fut.set_result(strategy)

    async def _discover(
        self,
        target_host: str,
        target_port: int,
        client_hello: bytes,
        base: str,
        skip_direct: bool = False,
        skip_doh_tcp: bool = False,
        reason_out: Optional[list[str]] = None,
    ) -> Tuple[Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]], Optional[str]]:
        """Bilinmeyen siteyi canlı keşfeder: (bağlantı, kaydedilen strateji) döner."""
        t0 = time.perf_counter()
        doh_task: Optional["asyncio.Future"] = (
            None if skip_doh_tcp else asyncio.ensure_future(self._resolve_doh_addrs(target_host))
        )
        micro_reason = [""]
        direct_reason = [""]
        split_reason = [""]

        async def _direct() -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
            r, reason = await self._attempt_upstream_tls(
                target_host, target_port, client_hello, STRATEGY_DIRECT, timeout=3.5
            )
            direct_reason[0] = reason
            return r

        async def _micro() -> Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes]]:
            assert doh_task is not None
            r, reason = await self._attempt_upstream_tls(
                await doh_task, target_port, client_hello, STRATEGY_MICRO_2B, timeout=3.8
            )
            micro_reason[0] = reason
            return r

        winner: list = []

        def _win(res: Tuple[asyncio.StreamReader, asyncio.StreamWriter, bytes], strategy: str, label: str, t: float):
            winner.append(res)
            ms = int((time.perf_counter() - t) * 1000)
            self.store.record_strategy(target_host, strategy)
            self._log(f"[Oto-Pilot] {base} -> {label}, {ms} ms)")
            return res, strategy

        direct_task: Optional["asyncio.Future"] = None
        micro_task: Optional["asyncio.Future"] = None
        settle_later = False
        try:
            if skip_doh_tcp:
                # DoH IP'sine TCP hiç kurulamadıysa yalnızca sistem DNS üzerinden DIRECT şansını dene
                res = await _direct()
                if res is not None:
                    return _win(res, STRATEGY_DIRECT, "Açık (Normal İnternet — Dokunulmadı", t0)
                if reason_out is not None and not reason_out[0]:
                    reason_out[0] = direct_reason[0]
                return None, None

            if skip_direct:
                # DIRECT az önce zaten düştü: 0,65 sn beklemeden doğrudan DPI aşma yöntemlerini dene
                t2 = time.perf_counter()
                res = await _micro()
                if res is not None:
                    return _win(res, STRATEGY_MICRO_2B, "ENGEL AŞILDI! (2-Bayt Mikro-Parçalama", t2)
            else:
                # 1) Önce NORMAL İNTERNET (DIRECT). Sadece yavaşsa 0,65 sn sonra DPI aşma paralel yarışır.
                direct_task = asyncio.ensure_future(_direct())
                done, _ = await asyncio.wait({direct_task}, timeout=self.DIRECT_FAST_CHECK)
                if direct_task in done:
                    res = direct_task.result()
                    if res is not None:
                        if doh_task is not None:
                            doh_task.cancel()
                        return _win(res, STRATEGY_DIRECT, "Açık (Normal İnternet — Dokunulmadı", t0)
                    # DIRECT kesin başarısız: 2-Bayt Mikro-Parçalama
                    t2 = time.perf_counter()
                    res = await _micro()
                    if res is not None:
                        return _win(res, STRATEGY_MICRO_2B, "ENGEL AŞILDI! (2-Bayt Mikro-Parçalama", t2)
                else:
                    t2 = time.perf_counter()
                    micro_task = asyncio.ensure_future(_micro())
                    pending = {direct_task, micro_task}
                    while pending:
                        done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                        # Aynı anda bittiyse DIRECT öncelikli (siteye hiç dokunmamak daha iyi)
                        for task, strategy, label, t in (
                            (direct_task, STRATEGY_DIRECT, "Açık (Normal İnternet, yavaş — Dokunulmadı", t0),
                            (micro_task, STRATEGY_MICRO_2B, "ENGEL AŞILDI! (2-Bayt Mikro-Parçalama", t2),
                        ):
                            if task in done and task.result() is not None:
                                if task is micro_task and not direct_task.done():
                                    winner.append(task.result())
                                    settle_later = True
                                    self.store.record_strategy(target_host, STRATEGY_MICRO_2B, provisional=True)
                                    bg = asyncio.ensure_future(self._settle_slow_direct(direct_task, target_host, base))
                                    self._background.add(bg)
                                    bg.add_done_callback(self._background.discard)
                                    return task.result(), STRATEGY_MICRO_2B
                                return _win(task.result(), strategy, label, t)

            # 3) Yedek: Hızlı 3-Parça SNI Bölme (yalnızca DoH hedefine TCP kurulabildiyse anlamlıdır)
            if micro_reason[0] not in self._TCP_CONNECT_FAIL_REASONS and doh_task is not None:
                t1 = time.perf_counter()
                res, s_reason = await self._attempt_upstream_tls(
                    await doh_task, target_port, client_hello, STRATEGY_SPLIT_FAST, timeout=1.8
                )
                split_reason[0] = s_reason
                if res is not None:
                    return _win(res, STRATEGY_SPLIT_FAST, "ENGEL AŞILDI! (Hızlı SNI Bölme", t1)
            if reason_out is not None:
                reason_out[0] = micro_reason[0] or split_reason[0] or direct_reason[0] or reason_out[0]
            return None, None
        finally:
            for task in (direct_task, micro_task):
                if task is None or (task is direct_task and settle_later):
                    continue
                if not task.done():
                    task.cancel()  # _try_upstream_tls iptalde kendi bağlantısını kapatır
                elif not task.cancelled() and task.exception() is None:
                    loser = task.result()
                    if loser is not None and loser not in winner:
                        loser[1].close()  # yarışı kaybeden ama açılmış bağlantı
            if doh_task is not None and not doh_task.done():
                doh_task.cancel()

    async def _settle_slow_direct(self, direct_task: "asyncio.Future", target_host: str, base: str) -> None:
        """Yarışı DPI aşma kazandıysa: arkada süren DIRECT denemesinin sonucuna göre öğrenilecek stratejiyi seçer."""
        try:
            res = await direct_task
        except Exception:
            res = None
        if res is not None:
            try:
                res[1].close()  # kullanıcı zaten parçalanmış bağlantıyı kullanıyor; bu yalnızca bir sınamaydı
            except Exception:
                pass
            self.store.record_strategy(target_host, STRATEGY_DIRECT)
            self._log(f"[Oto-Pilot] {base} -> Açık (Normal İnternet, yavaş — Dokunulmadı)")
        else:
            self.store.record_strategy(target_host, STRATEGY_MICRO_2B)
            self._log(f"[Oto-Pilot] {base} -> ENGEL AŞILDI! (2-Bayt Mikro-Parçalama)")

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

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        remote_reader: asyncio.StreamReader,
        remote_writer: asyncio.StreamWriter,
    ) -> None:
        """İki yönlü tünel.

        - Yarım kapanış (half-close): bir taraf göndermeyi bitirince (FIN) karşıya yalnızca write_eof() iletilir;
          diğer yön akmaya devam eder (örn. istemci isteğini gönderip SHUT_WR yaptıktan sonra yanıt gelir).
        - Hata (RST vb.) olursa iki yön birden kapanır.
        - İki yönde de `idle_timeout` boyunca veri yoksa tünel kapanır.
        """
        last = [time.monotonic()]

        async def pump(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        break
                    last[0] = time.monotonic()
                    writer.write(data)
                    await writer.drain()
            except Exception:
                return False
            try:
                if writer.can_write_eof():
                    writer.write_eof()
                    return True
            except Exception:
                pass
            return False

        up = asyncio.ensure_future(pump(client_reader, remote_writer))
        down = asyncio.ensure_future(pump(remote_reader, client_writer))
        pending = {up, down}
        try:
            while pending:
                remaining = self.idle_timeout - (time.monotonic() - last[0])
                if remaining <= 0:
                    break  # boşta zaman aşımı
                done, pending = await asyncio.wait(
                    pending, timeout=min(remaining, 5.0), return_when=asyncio.FIRST_COMPLETED
                )
                if any(not t.result() for t in done):
                    break  # bir yönde hata: tüneli tümden kapat
        finally:
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            for w in (remote_writer, client_writer):
                try:
                    w.close()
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
            await self._relay(client_reader, client_writer, remote_reader, remote_writer)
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
                # Öğrenilmiş DIRECT siteler PAC'a gömülmez: sonradan engellenirlerse tarayıcı proxy'ye
                # hiç uğramayacağı için yeniden keşif çalışmaz. Yüksek trafikli siteler PAC_DIRECT_SUFFIXES'tedir.
                pac_body = WindowsSystemProxyHelper.build_pac_script(self.host, self.port)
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
                    await self._relay(client_reader, client_writer, remote_reader, remote_writer)
                    return

                established = await self._establish_smart_https(target_host, target_port, first_payload)
                if established is None:
                    client_writer.close()
                    return

                remote_reader, remote_writer, first_server_hello = established
                client_writer.write(first_server_hello)
                await client_writer.drain()

                await self._relay(client_reader, client_writer, remote_reader, remote_writer)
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
                    resolved_addrs = await self._resolve_doh_addrs(target_host)
                    remote_reader, remote_writer = await self._open_upstream(
                        resolved_addrs, target_port, timeout=5.0
                    )
                    remote_writer.write(rewrite_http_request_header(header, obfuscate_host=True))
                    await remote_writer.drain()

                await self._pipe_single_http_exchange(
                    header, client_reader, client_writer, remote_reader, remote_writer
                )
        except Exception:
            pass
        finally:
            # Normal bitiş, hata VE iptal (stop) — her durumda iki soket de kapanır
            for w in (client_writer, remote_writer):
                if w is not None:
                    try:
                        w.close()
                    except Exception:
                        pass
