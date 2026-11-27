"""Gemini 4 Carbon uçtan uca denetim (2026-11) regresyon testleri."""

from __future__ import annotations

import asyncio
import json
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import httpx
import pytest

import superdpi
import superdpi.doh_resolver as dr
import superdpi.engine_manager as em
import superdpi.game_guard as gg
import superdpi.native_fragmenter as nf
import superdpi.scanner as sc
import superdpi.settings as st
from superdpi.native_fragmenter import (
    STRATEGY_DIRECT,
    STRATEGY_MICRO_2B,
    STRATEGY_SPLIT_FAST,
    LearnedDomainStore,
    NativeSNIFragmenterProxy,
    WindowsSystemProxyHelper,
)
from tests.test_regressions_v1 import TCPServer, _pac_eval, connect_tunnel, mock_client_hello


@pytest.fixture(autouse=True)
def _isolated_audit_paths(tmp_path, monkeypatch):
    monkeypatch.setattr(nf, "LEARNED_DOMAINS_FILE", tmp_path / "learned_domains.json")
    monkeypatch.setattr(nf, "AUTO_BLOCKED_FILE", tmp_path / "auto_blocked_hosts.txt")
    monkeypatch.setattr(nf, "SAFE_HOSTS_FILE", tmp_path / "safe_direct_hosts.txt")
    monkeypatch.setattr(nf, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(dr, "DNS_BACKUP_FILE", tmp_path / "dns_backup.json")
    monkeypatch.setattr(superdpi, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(superdpi, "CONFIG_FILE", tmp_path / "settings.json")
    monkeypatch.setattr(st, "CONFIG_FILE", tmp_path / "settings.json")
    yield tmp_path


# ===========================================================================
# Bulgu 1 (Madde 2): Öğrenilmiş DIRECT alanlarının PAC'a gömülmesi ve alt alan ezmesi
# ===========================================================================
def test_pac_endpoint_does_not_bypass_proxy_for_learned_direct():
    """Bir site ilk gün açıkken DIRECT öğrenilip ertesi gün BTK tarafından engellendiğinde,
    /proxy.pac o site için 'DIRECT' dönerse tarayıcı proxy'ye hiç uğramaz ve yeniden keşif asla çalışmaz."""
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.store.record_strategy("mirror105.example", STRATEGY_DIRECT)
    proxy.start()
    try:
        resp = httpx.get(f"http://127.0.0.1:{proxy.port}/proxy.pac", timeout=3.0)
        assert resp.status_code == 200
        routes = _pac_eval(
            resp.text,
            ["mirror105.example", "www.mirror105.example", "instagram.com", "www.youtube.com"],
        )
        # Sabit yüksek bant genişlikli güvenli siteler PAC'ta DIRECT kalmalı
        assert routes["instagram.com"] == "DIRECT"
        assert routes["www.youtube.com"] == "DIRECT"
        # Dinamik öğrenilmiş DIRECT alan adı proxy üzerinden geçmeli ki sonradan engellenirse kurtarılabilsin
        assert routes["mirror105.example"].startswith("PROXY "), routes
        assert routes["www.mirror105.example"].startswith("PROXY "), routes
    finally:
        proxy.stop()


def test_unblocked_subdomain_does_not_downgrade_blocked_base_domain():
    """Ana site MICRO_2B olarak kesinleşmişken engelsiz bir alt alan (örn. cdn.) DIRECT açılırsa,
    ana sitenin ve diğer alt alanların MICRO_2B kuralı DIRECT'e düşürülmemeli."""
    store = LearnedDomainStore()
    store.record_strategy("blocked-site.example", STRATEGY_MICRO_2B, provisional=False)
    assert store.get_strategy("blocked-site.example") == STRATEGY_MICRO_2B

    # Engelsiz CDN alt alanı DIRECT ile açıldı
    store.record_strategy("cdn.blocked-site.example", STRATEGY_DIRECT, provisional=False)

    assert store.get_strategy("cdn.blocked-site.example") == STRATEGY_DIRECT
    assert store.get_strategy("blocked-site.example") == STRATEGY_MICRO_2B
    assert store.get_strategy("www.blocked-site.example") == STRATEGY_MICRO_2B


# ===========================================================================
# Bulgu 2 (Madde 4): Taban alan soğuması ve keşif liderinin kardeş alt alanları kilitlemesi
# ===========================================================================
def test_dead_subdomain_cooldown_does_not_block_main_domain():
    """Ölü bir alt alanın (cdn.) 10 sn'lik soğumaya girmesi sağlam ana siteyi kilitlememeli."""
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)

    class DummyWriter:
        def close(self):
            pass

    async def fake_doh(h):
        return h

    async def fake_try(addr, port, hello, strategy, timeout):
        if "cdn." in addr:
            return None
        if strategy == STRATEGY_MICRO_2B:
            return (None, DummyWriter(), b"\x16\x03\x03\x00\x02OK")
        return None

    proxy._resolve_doh = fake_doh
    proxy._try_upstream_tls = fake_try

    async def run():
        r_cdn = await proxy._establish_smart_https("cdn.cooldown-iso.example", 443, mock_client_hello("cdn.cooldown-iso.example"))
        assert r_cdn is None
        # Hemen ardından ana siteye istek: cdn. soğumada diye reddedilmemeli!
        r_main = await proxy._establish_smart_https("cooldown-iso.example", 443, mock_client_hello("cooldown-iso.example"))
        return r_main

    res = asyncio.run(run())
    assert res is not None and res[2].startswith(b"\x16\x03")


def test_failing_subdomain_leader_does_not_abort_sibling_follower():
    """Soğuk açılışta kayıplı alt alan (cdn.) keşif lideri olup None döndüğünde,
    aynı anda bekleyen sağlam ana site (www.) de düşmemeli."""
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)

    class DummyWriter:
        def close(self):
            pass

    async def fake_doh(h):
        return h

    async def fake_try(addr, port, hello, strategy, timeout):
        await asyncio.sleep(0.12)
        if "cdn." in addr:
            return None
        if strategy == STRATEGY_MICRO_2B:
            return (None, DummyWriter(), b"\x16\x03\x03\x00\x02OK")
        return None

    proxy._resolve_doh = fake_doh
    proxy._try_upstream_tls = fake_try

    async def run():
        t_cdn = asyncio.create_task(
            proxy._establish_smart_https("cdn.leader-iso.example", 443, mock_client_hello("cdn.leader-iso.example"))
        )
        await asyncio.sleep(0.03)
        t_www = asyncio.create_task(
            proxy._establish_smart_https("www.leader-iso.example", 443, mock_client_hello("www.leader-iso.example"))
        )
        return await asyncio.gather(t_cdn, t_www)

    r_cdn, r_www = asyncio.run(run())
    assert r_cdn is None
    assert r_www is not None and r_www[2].startswith(b"\x16\x03")


# ===========================================================================
# Bulgu 3 (Madde 3): Tek DoH IP'si (ips[0]) ölü/kayıplı olduğunda yedek IP'lerin denenmesi
# ===========================================================================
def test_doh_tries_secondary_ip_when_first_ip_is_dead(monkeypatch):
    """DoH birden fazla A kaydı döndürdüğünde (örn. discord.com 5 IP, wattpad.com 4 IP),
    ilk IP zaman aşımına düşer veya reddedilirse ikinci IP denenip bağlantı hızla kurulmalı."""
    hello = mock_client_hello("multi-ip.example")

    def healthy_tls(c):
        got = b""
        while len(got) < len(hello):
            d = c.recv(65536)
            if not d:
                return
            got += d
        c.sendall(b"\x16\x03\x03\x00\x02OK")
        time.sleep(0.2)

    srv = TCPServer(healthy_tls)
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.CONNECT_TIMEOUT = 1.2
    proxy.store.record_strategy("multi-ip.example", STRATEGY_MICRO_2B)
    proxy.doh.resolve_a = lambda host, use_cache=True: ["198.51.100.1", "127.0.0.1"]

    real_open = asyncio.open_connection

    async def routed_open(host, port, **kw):
        if host == "198.51.100.1":
            await asyncio.sleep(5.0)  # ilk IP kara delik / ölü
        return await real_open(host, srv.port, **kw)

    monkeypatch.setattr(nf.asyncio, "open_connection", routed_open)

    async def run():
        t0 = time.perf_counter()
        res = await proxy._establish_smart_https("multi-ip.example", srv.port, hello)
        dt = time.perf_counter() - t0
        if res is not None:
            res[1].close()
        return res, dt

    try:
        res, dt = asyncio.run(run())
    finally:
        srv.close()

    assert res is not None and res[2].startswith(b"\x16\x03"), "İkinci DoH IP'si hiç denenmedi"
    assert dt < 1.2, f"Yedek IP çok geç devreye girdi: {dt:.2f}s"


# ===========================================================================
# Bulgu 4 (Madde 5): En kötü durum bekleme zincirinde gereksiz tekrarların kesilmesi
# ===========================================================================
def test_dead_ip_chain_skips_redundant_split_fast_connect_timeout():
    """DoH hedefi daha TCP kurulumunda (SYN kara delik) zaman aşımına düştüğünde,
    SNI bölme yöntemi fark yaratamayacağı için aynı erişilemez IP'ye bir de SPLIT_FAST
    TCP zaman aşımı eklenmemeli; ayrıca bilinen DIRECT az önce düştüyse ikinci kez DIRECT beklenmemeli."""
    hello = mock_client_hello("dead-chain.example")
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.CONNECT_TIMEOUT = 0.8
    proxy.store.record_strategy("dead-chain.example", STRATEGY_MICRO_2B)

    attempts = []

    async def fake_doh(h):
        return "198.51.100.9"

    async def blackhole_open(host, port, timeout):
        attempts.append(host)
        await asyncio.sleep(timeout)
        raise TimeoutError("TCP SYN blackhole")

    proxy._resolve_doh = fake_doh
    proxy._open_upstream = blackhole_open

    t0 = time.perf_counter()
    res = asyncio.run(proxy._establish_smart_https("dead-chain.example", 443, hello))
    dt = time.perf_counter() - t0
    assert res is None
    # Eski kodda: known MICRO_2B (0.8s) + DIRECT/MICRO yarışı (0.65+0.8=1.45s) + SPLIT_FAST (0.8s) = ~3.05s (4 bağlantı)
    # SPLIT_FAST TCP kurulum tekrarını atlayınca <= 2.45s ve en fazla 3 bağlantı denemesi olmalı
    assert len(attempts) <= 3, f"Erişilemez IP için gereksiz SPLIT_FAST TCP denemesi yapıldı: {attempts}"
    assert dt < 2.55, f"Ölü hedef zinciri gereksiz uzadı: {dt:.2f}s"


def test_known_direct_failure_skips_second_direct_wait():
    """Önceden DIRECT öğrenilmiş bir site sonradan engellendiğinde, _establish_smart_https içinde
    DIRECT zaten düştükten sonra _discover içinde bir 0.65s daha DIRECT beklenmemeli."""
    hello = mock_client_hello("newly-blocked.example")
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.store.record_strategy("newly-blocked.example", STRATEGY_DIRECT)

    class DummyWriter:
        def close(self):
            pass

    direct_calls = 0

    async def fake_doh(h):
        return "203.0.113.5"

    async def fake_try(addr, port, hello, strategy, timeout):
        nonlocal direct_calls
        if strategy == STRATEGY_DIRECT:
            direct_calls += 1
            await asyncio.sleep(0.05)  # ilk DIRECT denemesi düştü; ikincisi çağrılırsa veya yavaşsa zaman kaybettirir
            return None
        if strategy == STRATEGY_MICRO_2B:
            return (None, DummyWriter(), b"\x16\x03\x03\x00\x02OK")
        return None

    proxy._resolve_doh = fake_doh
    proxy._try_upstream_tls = fake_try

    res = asyncio.run(proxy._establish_smart_https("newly-blocked.example", 443, hello))
    assert res is not None and res[2].startswith(b"\x16\x03")
    assert direct_calls == 1, f"Başarısız DIRECT keşifte tekrar denendi ({direct_calls} kez)"
    assert proxy.store.get_strategy("newly-blocked.example") == STRATEGY_MICRO_2B


# ===========================================================================
# Bulgu 5 (Madde 1): Başarısız bağlantıların gizlilik dostu neden + ms ile loglanması
# ===========================================================================
def test_failed_https_logs_distinct_reasons_and_respects_privacy(monkeypatch):
    """_establish_smart_https None döndüğünde ve DoH boş dönüp sistem DNS'ine düştüğünde,
    yalnızca (alan adı + neden + ms) loglanmalı; kurulum zaman aşımı, RST, TLS alert,
    sahte HTTP yanıtı, ServerHello zaman aşımı ve soğuma reddi birbirinden ayırt edilmeli."""
    logs: list[str] = []
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False, on_log=logs.append)
    proxy.CONNECT_TIMEOUT = 0.25
    proxy.DIRECT_FAST_CHECK = 0.05

    # 1) DoH boş dönüp sistem DNS'ine düşme + kurulum zaman aşımı
    proxy.doh.resolve_a = lambda host, use_cache=True: []

    async def timeout_open(host, port, timeout):
        await asyncio.sleep(timeout)
        raise TimeoutError("syn timeout")

    monkeypatch.setattr(proxy, "_open_upstream", timeout_open)
    res = asyncio.run(proxy._establish_smart_https("ct-host.example", 443, mock_client_hello("ct-host.example")))
    assert res is None
    assert any("ct-host.example" in ln and "doh_empty" in ln and "ms" in ln for ln in logs), logs
    assert any("ct-host.example" in ln and "connect_timeout" in ln and "ms" in ln for ln in logs), logs

    # 2) Soğuma reddi (aynı hedef hemen tekrar istendiğinde)
    logs.clear()
    res = asyncio.run(proxy._establish_smart_https("ct-host.example", 443, mock_client_hello("ct-host.example")))
    assert res is None
    assert any("ct-host.example" in ln and "cooldown" in ln and "ms" in ln for ln in logs), logs

    # 3) TLS Alert, Sahte HTTP, RST ve ServerHello zaman aşımı (gerçek yerel TCP sunucularıyla)
    proxy2_logs: list[str] = []
    proxy2 = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False, on_log=proxy2_logs.append)
    proxy2.DIRECT_FAST_CHECK = 0.05
    proxy2.doh.resolve_a = lambda host, use_cache=True: ["127.0.0.1"]

    cases = [
        ("alert-host.example", lambda c: (c.recv(4096), c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")), "tls_alert"),
        ("http-host.example", lambda c: (c.recv(4096), c.sendall(b"HTTP/1.1 451 Blocked\r\n\r\n")), "fake_http"),
        (
            "rst-host.example",
            lambda c: (
                c.recv(4096),
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\x00\x00\x00"),
                c.close(),
            ),
            "rst",
        ),
    ]
    for domain, handler, expected_reason in cases:
        proxy2_logs.clear()
        srv = TCPServer(handler)
        try:
            r = asyncio.run(proxy2._establish_smart_https(domain, srv.port, mock_client_hello(domain)))
        finally:
            srv.close()
        assert r is None
        assert any(domain in ln and expected_reason in ln and "ms" in ln for ln in proxy2_logs), (
            domain,
            expected_reason,
            proxy2_logs,
        )
        # Gizlilik: IP adresi (127.0.0.1) veya ham HTTP metni (451 Blocked) loga sızmamalı
        for ln in proxy2_logs:
            assert "127.0.0.1" not in ln and "451 Blocked" not in ln, ln

    # 4) ServerHello zaman aşımı (akıllı oto-pilot kapalıyken kısa timeout ile hızlı doğrula)
    proxy2.smart_autopilot = False
    proxy2_logs.clear()
    srv_silent = TCPServer(lambda c: (c.recv(4096), time.sleep(6.0)))
    try:
        orig_try = proxy2._attempt_upstream_tls

        async def fast_sh_try(addr, port, ch, strat, timeout):
            return await orig_try(addr, port, ch, strat, 0.25)

        monkeypatch.setattr(proxy2, "_attempt_upstream_tls", fast_sh_try)
        r = asyncio.run(proxy2._establish_smart_https("sh-timeout.example", srv_silent.port, mock_client_hello("sh-timeout.example")))
    finally:
        srv_silent.close()
    assert r is None
    assert any("sh-timeout.example" in ln and "server_hello_timeout" in ln and "ms" in ln for ln in proxy2_logs), proxy2_logs


# ===========================================================================
# Bulgu 6 (Madde 6): Geçici (provisional) kayıtların diske sızmaması ve sahte TLS engel sertifikası
# ===========================================================================
def _der_len(b: bytes) -> bytes:
    n = len(b)
    if n < 0x80:
        return bytes([n])
    enc = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(enc)]) + enc


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(body) + body


def _mock_x509_der(cn: str, san_dns: str, issuer_cn: str) -> bytes:
    """Test için geçerli ASN.1 DER yapısında minimal X.509 v3 sertifikası üretir."""
    def _name(common: str) -> bytes:
        oid_cn = _der_tlv(0x06, b"\x55\x04\x03")
        val = _der_tlv(0x0C, common.encode("utf-8"))
        return _der_tlv(0x30, _der_tlv(0x31, _der_tlv(0x30, oid_cn + val)))

    version = _der_tlv(0xA0, _der_tlv(0x02, b"\x02"))
    serial = _der_tlv(0x02, b"\x01")
    sig_alg = _der_tlv(0x30, _der_tlv(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"))
    issuer = _name(issuer_cn)
    validity = _der_tlv(0x30, _der_tlv(0x17, b"260101000000Z") + _der_tlv(0x17, b"270101000000Z"))
    subject = _name(cn)
    spki = _der_tlv(0x30, sig_alg + _der_tlv(0x03, b"\x00\x30\x00"))
    # SAN Extension (OID 2.5.29.17), GeneralNames -> dNSName [2] (0x82)
    san_val = _der_tlv(0x30, _der_tlv(0x82, san_dns.encode("ascii")))
    san_ext = _der_tlv(0x30, _der_tlv(0x06, b"\x55\x1d\x11") + _der_tlv(0x04, san_val))
    exts = _der_tlv(0xA3, _der_tlv(0x30, san_ext))
    tbs = _der_tlv(0x30, version + serial + sig_alg + issuer + validity + subject + spki + exts)
    return _der_tlv(0x30, tbs + sig_alg + _der_tlv(0x03, b"\x00\xAA\xBB"))


def _tls12_server_hello_with_cert(cert_der: bytes) -> bytes:
    sh_body = b"\x03\x03" + (b"\x22" * 32) + b"\x00" + b"\x13\x01" + b"\x00"
    sh_hs = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
    cert_entry = len(cert_der).to_bytes(3, "big") + cert_der
    cert_list = len(cert_entry).to_bytes(3, "big") + cert_entry
    cert_hs = b"\x0b" + len(cert_list).to_bytes(3, "big") + cert_list
    payload = sh_hs + cert_hs
    return b"\x16\x03\x03" + len(payload).to_bytes(2, "big") + payload


def test_provisional_strategy_not_persisted_to_disk_if_stopped_early(tmp_path):
    """Yavaş DIRECT sınaması bitmeden proxy kapatılırsa geçici (provisional) MICRO_2B kaydı
    learned_domains.json dosyasına yazılmamalı."""
    store = LearnedDomainStore()
    store.record_strategy("slow-open.example", STRATEGY_MICRO_2B, provisional=True)
    store.flush()
    disk = nf.LEARNED_DOMAINS_FILE
    saved = json.loads(disk.read_text(encoding="utf-8")) if disk.exists() else {}
    assert "slow-open.example" not in saved, f"Geçici strateji diske sızdı: {saved}"

    # Karar kesinleşince diske yazılmalı
    store.record_strategy("slow-open.example", STRATEGY_DIRECT, provisional=False)
    store.flush()
    saved2 = json.loads(disk.read_text(encoding="utf-8"))
    assert saved2.get("slow-open.example") == STRATEGY_DIRECT


def test_fake_cert_tls_block_page_is_not_learned_as_direct(monkeypatch):
    """İSS engel sunucusu DIRECT bağlantıda 0x16 0x03 ServerHello + alakasız/sahte sertifika
    ('uyari.btk.local') döndürdüğünde (hem hızlı hem yavaş _settle_slow_direct yolunda)
    site yanlışlıkla DIRECT öğrenilmemeli, MICRO_2B ile açılmalı."""
    hello = mock_client_hello("blocked-target.example")
    fake_block_flight = _tls12_server_hello_with_cert(
        _mock_x509_der("uyari.btk.local", "uyari.btk.local", "BTK Uyari Root")
    )
    real_cert_flight = _tls12_server_hello_with_cert(
        _mock_x509_der("blocked-target.example", "*.example", "DigiCert Global G2")
    )
    # Düzeltme: geçerli örnekte tam eşleşen SAN kullanalım
    real_cert_flight = _tls12_server_hello_with_cert(
        _mock_x509_der("blocked-target.example", "blocked-target.example", "DigiCert Global G2")
    )

    def block_page_srv(c):
        c.recv(4096)
        time.sleep(0.20)  # yavaş DIRECT (_settle_slow_direct yolunu da tetikler)
        c.sendall(fake_block_flight)
        time.sleep(0.2)

    def real_origin_srv(c):
        got = b""
        while len(got) < len(hello):
            d = c.recv(65536)
            if not d:
                return
            got += d
        c.sendall(real_cert_flight)
        time.sleep(0.2)

    srv_block = TCPServer(block_page_srv)
    srv_real = TCPServer(real_origin_srv)
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.DIRECT_FAST_CHECK = 0.05
    proxy.doh.resolve_a = lambda host, use_cache=True: ["203.0.113.77"]

    real_open = asyncio.open_connection

    async def routed_open(host, port, **kw):
        if host == "blocked-target.example":
            return await real_open("127.0.0.1", srv_block.port, **kw)
        return await real_open("127.0.0.1", srv_real.port, **kw)

    monkeypatch.setattr(nf.asyncio, "open_connection", routed_open)

    async def run():
        res = await proxy._establish_smart_https("blocked-target.example", 443, hello)
        await asyncio.sleep(0.35)  # arka plandaki _settle_slow_direct tamamlansın
        if res is not None:
            res[1].close()
        return res

    try:
        res = asyncio.run(run())
    finally:
        srv_block.close()
        srv_real.close()

    assert res is not None and res[2] == real_cert_flight
    assert proxy.store.get_strategy("blocked-target.example") == STRATEGY_MICRO_2B


# ===========================================================================
# Bulgu 7 (Madde 8): WM_ENDSESSION pencere çakışması, port closure kilidi ve RunOnce port kontrolü
# ===========================================================================
@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_session_end_watcher_isolated_from_foreign_window_and_tracks_port(monkeypatch):
    """1) Başka bir süreçte eski sabit 'SuperDPISessionEndWatcher' penceresi açıkken bile
    bu sürecin kendi kapanış penceresi bulunmalı (UIPI / canlı exe çakışması olmamalı).
    2) İzleyici başlatıldıktan sonra port değişirse (örn. 9999 -> 8881), WM_ENDSESSION güncel portu temizlemeli."""
    import ctypes
    import sys

    foreign_code = (
        "import ctypes, sys\n"
        "from ctypes import wintypes\n"
        "u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32\n"
        "LRESULT = ctypes.c_ssize_t\n"
        "WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)\n"
        "u32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]\n"
        "u32.DefWindowProcW.restype = LRESULT\n"
        "u32.CreateWindowExW.restype = wintypes.HWND\n"
        "u32.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,"
        " ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID]\n"
        "k32.GetModuleHandleW.restype = wintypes.HMODULE\n"
        "class WC(ctypes.Structure):\n"
        "    _fields_ = [('style', wintypes.UINT), ('lpfnWndProc', WNDPROC), ('cbClsExtra', ctypes.c_int),"
        " ('cbWndExtra', ctypes.c_int), ('hInstance', wintypes.HINSTANCE), ('hIcon', wintypes.HICON),"
        " ('hCursor', wintypes.HANDLE), ('hbrBackground', wintypes.HBRUSH), ('lpszMenuName', wintypes.LPCWSTR), ('lpszClassName', wintypes.LPCWSTR)]\n"
        "proc = WNDPROC(lambda h, m, w, l: u32.DefWindowProcW(h, m, w, l))\n"
        "wc = WC(); wc.lpfnWndProc = proc; wc.hInstance = k32.GetModuleHandleW(None); wc.lpszClassName = 'SuperDPISessionEndWatcher'\n"
        "u32.RegisterClassW(ctypes.byref(wc))\n"
        "hwnd = u32.CreateWindowExW(0, wc.lpszClassName, 'Foreign', 0, 0, 0, 0, 0, None, None, wc.hInstance, None)\n"
        "sys.stdout.write(f'{hwnd}\\n'); sys.stdout.flush()\n"
        "msg = wintypes.MSG()\n"
        "while u32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0: u32.DispatchMessageW(ctypes.byref(msg))\n"
    )
    foreign_proc = subprocess.Popen([sys.executable, "-c", foreign_code], stdout=subprocess.PIPE, text=True)
    try:
        foreign_line = foreign_proc.stdout.readline().strip()
        assert foreign_line and int(foreign_line) != 0

        calls = []
        monkeypatch.setattr(
            WindowsSystemProxyHelper, "disable_if_ours", classmethod(lambda cls, port=8881: calls.append(port))
        )
        # Önce 9999, ardından 8881 ile çağrıldığında güncel port (8881) korunmalı
        WindowsSystemProxyHelper._start_session_end_watcher(9999)
        WindowsSystemProxyHelper._start_session_end_watcher(8881)

        user32 = ctypes.windll.user32
        user32.FindWindowW.restype = ctypes.c_void_p
        cls_name = getattr(WindowsSystemProxyHelper, "session_window_class", lambda: "SuperDPISessionEndWatcher")()
        hwnd = None
        for _ in range(50):
            hwnd = user32.FindWindowW(cls_name, None)
            if hwnd:
                break
            time.sleep(0.05)
        assert hwnd, "kapanış penceresi bulunamadı"
        user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        user32.SendMessageW.restype = ctypes.c_ssize_t
        user32.SendMessageW(hwnd, 0x0016, 1, 0)
        assert calls == [8881], f"Yanlış pencere veya eski port tetiklendi: {calls}"
    finally:
        foreign_proc.kill()
        foreign_proc.wait(timeout=5)


@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_disable_if_ours_preserves_other_ports_runonce(monkeypatch):
    """Farklı bir portta (9999) çalışan SuperDPI örneğinin RunOnce kurtarma kaydı,
    disable_if_ours(8881) çağrıldığında silinmemeli."""
    import winreg

    reg_store = {
        (WindowsSystemProxyHelper.REG_PATH, "AutoConfigURL"): ("http://127.0.0.1:9999/proxy.pac", 1),
        (WindowsSystemProxyHelper.REG_PATH, "ProxyEnable"): (0, 4),
        (
            WindowsSystemProxyHelper.RUNONCE_PATH,
            WindowsSystemProxyHelper.RUNONCE_VALUE,
        ): (WindowsSystemProxyHelper.runonce_cleanup_command(9999), 1),
    }

    class FakeKey:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_open(root, path, reserved=0, access=0):
        return FakeKey(path)

    def fake_query(key, name):
        if (key.path, name) not in reg_store:
            raise FileNotFoundError(name)
        return reg_store[(key.path, name)]

    def fake_delete(key, name):
        if (key.path, name) not in reg_store:
            raise FileNotFoundError(name)
        del reg_store[(key.path, name)]

    monkeypatch.setattr(winreg, "OpenKey", fake_open)
    monkeypatch.setattr(winreg, "QueryValueEx", fake_query)
    monkeypatch.setattr(winreg, "DeleteValue", fake_delete)
    monkeypatch.setattr(WindowsSystemProxyHelper, "_notify_wininet", classmethod(lambda cls: None))

    WindowsSystemProxyHelper.disable_if_ours(8881)
    assert (WindowsSystemProxyHelper.RUNONCE_PATH, WindowsSystemProxyHelper.RUNONCE_VALUE) in reg_store


# ===========================================================================
# Bulgu 8A (Madde 7): PAC bekçisi stop() yarışı ve manuel ProxyEnable=1 korunması
# ===========================================================================
@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_ensure_enabled_does_not_clobber_manual_proxy_enable(monkeypatch):
    """Kullanıcı veya VPN (örn. Clash/Fiddler) AutoConfigURL'i kaldırıp ProxyEnable=1 açtıysa,
    10 sn'lik PAC bekçisi ProxyEnable=0 yazarak kullanıcının proxy ayarını ezmemeli."""
    import winreg

    reg_store = {
        (WindowsSystemProxyHelper.REG_PATH, "ProxyEnable"): (1, 4),
        (WindowsSystemProxyHelper.REG_PATH, "ProxyServer"): ("127.0.0.1:7890", 1),
    }

    class FakeKey:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(winreg, "OpenKey", lambda root, path, res=0, acc=0: FakeKey(path))
    monkeypatch.setattr(winreg, "CreateKeyEx", lambda root, path, res=0, acc=0: FakeKey(path))
    monkeypatch.setattr(
        winreg,
        "QueryValueEx",
        lambda k, n: reg_store[(k.path, n)] if (k.path, n) in reg_store else (_ for _ in ()).throw(FileNotFoundError(n)),
    )
    monkeypatch.setattr(winreg, "SetValueEx", lambda k, n, r, t, v: reg_store.__setitem__((k.path, n), (v, t)))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_notify_wininet", classmethod(lambda cls: None))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_register_shutdown_handler", classmethod(lambda cls, p=8881: None))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_start_session_end_watcher", classmethod(lambda cls, p=8881: None))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_desired_port", 8881)

    rewrote = WindowsSystemProxyHelper.ensure_enabled("127.0.0.1", 8881)
    assert not rewrote
    assert reg_store[(WindowsSystemProxyHelper.REG_PATH, "ProxyEnable")][0] == 1
    assert (WindowsSystemProxyHelper.REG_PATH, "AutoConfigURL") not in reg_store


@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_stop_never_leaves_pac_reenabled_by_inflight_watchdog(monkeypatch):
    """stop() çağrıldığında, arka planda çalışmakta olan _system_proxy_watchdog iş parçacığı
    az önce silinen AutoConfigURL kaydını kapanıştan sonra geri yazamamalı."""
    import winreg

    reg_store = {}
    entered_check = threading.Event()
    allow_write = threading.Event()

    class FakeKey:
        def __init__(self, path):
            self.path = path

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(winreg, "OpenKey", lambda root, path, res=0, acc=0: FakeKey(path))
    monkeypatch.setattr(winreg, "CreateKeyEx", lambda root, path, res=0, acc=0: FakeKey(path))

    def fake_query(key, name):
        if (key.path, name) not in reg_store:
            raise FileNotFoundError(name)
        return reg_store[(key.path, name)]

    def fake_set(key, name, reserved, rtype, value):
        reg_store[(key.path, name)] = (value, rtype)

    def fake_delete(key, name):
        reg_store.pop((key.path, name), None)

    monkeypatch.setattr(winreg, "QueryValueEx", fake_query)
    monkeypatch.setattr(winreg, "SetValueEx", fake_set)
    monkeypatch.setattr(winreg, "DeleteValue", fake_delete)
    monkeypatch.setattr(WindowsSystemProxyHelper, "_notify_wininet", classmethod(lambda cls: None))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_register_shutdown_handler", classmethod(lambda cls, p=8881: None))
    monkeypatch.setattr(WindowsSystemProxyHelper, "_start_session_end_watcher", classmethod(lambda cls, p=8881: None))

    orig_ensure = WindowsSystemProxyHelper.ensure_enabled

    finished_ensure = threading.Event()

    def racing_ensure(host="127.0.0.1", port=8881):
        entered_check.set()
        allow_write.wait(timeout=1.5)
        try:
            return orig_ensure(host, port)
        finally:
            finished_ensure.set()

    monkeypatch.setattr(WindowsSystemProxyHelper, "ensure_enabled", staticmethod(racing_ensure))

    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=True)
    proxy.WATCHDOG_INTERVAL = 0.05
    # Eski kodda WATCHDOG_INTERVAL sabiti yoksa _system_proxy_watchdog'u hızlı tetiklemek için sleep'i kısaltalım:
    orig_watchdog = proxy._system_proxy_watchdog

    async def fast_watchdog():
        loop = asyncio.get_running_loop()
        await asyncio.sleep(0.03)
        await loop.run_in_executor(None, WindowsSystemProxyHelper.ensure_enabled, proxy.host, proxy.port)

    monkeypatch.setattr(proxy, "_system_proxy_watchdog", fast_watchdog)
    proxy.start()
    assert entered_check.wait(timeout=1.5)

    # stop() paralel başlasın; disable_if_ours çalıştıktan hemen sonra bekçi devam etsin
    stop_thread = threading.Thread(target=proxy.stop)
    stop_thread.start()
    time.sleep(0.05)
    allow_write.set()
    stop_thread.join(timeout=5.0)
    finished_ensure.wait(timeout=1.5)

    assert (WindowsSystemProxyHelper.REG_PATH, "AutoConfigURL") not in reg_store, (
        f"stop() sonrasında PAC kaydı geri yazıldı: {reg_store}"
    )


# ===========================================================================
# Bulgu 8B (Madde 7): DNS kalkanı geri alma, Türkçe CP857 kod çözme ve Port 443 NODATA
# ===========================================================================
@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_run_ps_decodes_turkish_adapter_names_under_create_no_window():
    """CREATE_NO_WINDOW altında PowerShell Türkçe karakterleri CP857 bastığında
    _run_ps UnicodeDecodeError ile boş dizge döndürmemeli."""
    code, out = dr.SystemDNSManager._run_ps(
        '[PSCustomObject]@{Name="Yerel Ağ Bağlantısı"} | ConvertTo-Json -Compress'
    )
    assert code == 0 and out, f"Türkçe PowerShell çıktısı kayboldu: code={code}, out={out!r}"
    assert json.loads(out)["Name"] == "Yerel Ağ Bağlantısı"


def _dns_apply_fixture(monkeypatch, restore_ok: bool):
    schtasks_calls, scripts = [], []
    adapters = [
        {
            "Name": "Wi-Fi",
            "InterfaceIndex": 12,
            "InterfaceGuid": "{11111111-2222-3333-4444-555555555555}",
            "ServerAddresses": ["192.168.1.1"],
            "StaticV4": "",
            "StaticV6": "",
        },
        {
            "Name": "Ethernet",
            "InterfaceIndex": 7,
            "InterfaceGuid": "{66666666-7777-8888-9999-000000000000}",
            "ServerAddresses": ["192.168.1.1"],
            "StaticV4": "",
            "StaticV6": "",
        },
    ]

    def fake_ps(script, timeout=60.0):
        scripts.append(script)
        if "ConvertTo-Json" in script:
            return 0, json.dumps(adapters)
        if "RESTORED" in script:
            return (0, "RESTORED") if restore_ok else (1, "CIM PermissionDenied")
        # Kalkan betiği: ilk bağdaştırıcı değişti, ikincisinde hata (kısmi uygulama)
        return 1, "CIM PermissionDenied"

    class FakeFwd:
        def __init__(self, *a, **k):
            self.is_running = False
            self.ipv6_active = True

        def start(self):
            self.is_running = True
            return True, "ok"

        def stop(self):
            self.is_running = False

    monkeypatch.setattr(dr, "is_admin", lambda: True)
    monkeypatch.setattr(dr.SystemDNSManager, "_run_ps", staticmethod(fake_ps))
    monkeypatch.setattr(dr.SystemDNSManager, "_schtasks", staticmethod(lambda a: schtasks_calls.append(a) or 0))
    monkeypatch.setattr(dr, "LocalDoHForwarder", FakeFwd)
    monkeypatch.setattr(dr.SystemDNSManager, "_local_forwarder", None)
    return schtasks_calls, scripts


def test_apply_doh_failure_restores_adapters_then_cleans_up(monkeypatch):
    """Kalkan betiği yarıda düşerse (bazı bağdaştırıcılar değişmiş olabilir) önce yedekten geri dönülmeli;
    yerel forwarder, yedek dosyası ve kurtarma görevi ancak geri dönüş başarılıysa kaldırılmalı."""
    schtasks_calls, scripts = _dns_apply_fixture(monkeypatch, restore_ok=True)
    ok, _msg = dr.SystemDNSManager.apply_cloudflare_doh()
    assert not ok
    assert any("RESTORED" in sc for sc in scripts), "kısmi hatadan sonra bağdaştırıcılar geri döndürülmedi"
    assert dr.SystemDNSManager._local_forwarder is None or not dr.SystemDNSManager._local_forwarder.is_running
    assert not dr.DNS_BACKUP_FILE.exists()
    assert ["/Delete", "/TN", dr.DNS_RECOVERY_TASK_NAME, "/F"] in schtasks_calls


def test_apply_doh_failure_keeps_backup_when_restore_also_fails(monkeypatch):
    """Geri dönüş de başarısızsa yedek ve kurtarma görevi SİLİNMEMELİ (yoksa değişmiş bağdaştırıcının asıl DNS'i
    kaybolur) ve forwarder çalışmaya devam etmeli (127.0.0.1'e yönlenmiş bağdaştırıcı DNS'siz kalmasın)."""
    schtasks_calls, _scripts = _dns_apply_fixture(monkeypatch, restore_ok=False)
    ok, _msg = dr.SystemDNSManager.apply_cloudflare_doh()
    assert not ok
    assert dr.DNS_BACKUP_FILE.exists(), "geri dönülemeyen durumda DNS yedeği silindi"
    assert ["/Delete", "/TN", dr.DNS_RECOVERY_TASK_NAME, "/F"] not in schtasks_calls
    assert dr.SystemDNSManager._local_forwarder is not None and dr.SystemDNSManager._local_forwarder.is_running


def test_restore_dns_keeps_backup_and_forwarder_when_not_admin_or_ps_fails(monkeypatch):
    """Yetkisiz çağrıda aktif yerel DNS sunucusu kapatılmamalı (aksi hâlde adaptör 127.0.0.1'de kalıp
    internet kesilir); PowerShell sıfırlaması hata verirse de yedek dosyası silinmemeli."""
    class FakeFwd:
        is_running = True
        ipv6_active = True

        def stop(self):
            self.is_running = False

    fwd = FakeFwd()
    dr.DNS_BACKUP_FILE.write_text(json.dumps([{"InterfaceIndex": 12, "StaticV4": "1.1.1.1"}]), encoding="utf-8")
    monkeypatch.setattr(dr.SystemDNSManager, "_local_forwarder", fwd)
    monkeypatch.setattr(dr, "is_admin", lambda: False)

    ok, _ = dr.SystemDNSManager.restore_default_dns()
    assert not ok
    assert fwd.is_running, "Yönetici değilken DNS sıfırlanamayacağı hâlde yerel forwarder kapatıldı"
    assert dr.DNS_BACKUP_FILE.exists()

    # Yöneticiyken ama PowerShell hata döndüğünde yedek korunmalı
    monkeypatch.setattr(dr, "is_admin", lambda: True)
    monkeypatch.setattr(dr.SystemDNSManager, "get_active_adapters", classmethod(lambda cls: []))
    monkeypatch.setattr(dr.SystemDNSManager, "_run_ps", staticmethod(lambda script, timeout=60.0: (1, "PS Failed")))
    monkeypatch.setattr(dr.SystemDNSManager, "_schtasks", staticmethod(lambda a: 0))

    ok2, _ = dr.SystemDNSManager.restore_default_dns()
    assert not ok2
    assert dr.DNS_BACKUP_FILE.exists(), "Başarısız geri yüklemede DNS yedeği silindi"


def test_port443_fallback_preserves_nodata_and_nxdomain(monkeypatch):
    """Port 443 yedek DNS çözücüsü geçerli NODATA (boş answer, örn. AAAA sorgusu) ve NXDOMAIN
    yanıtlarını None'a çevirip SERVFAIL + İSS DNS sızıntısına yol açmamalı."""
    import dns.message
    import dns.rcode

    monkeypatch.setattr(dr, "query_doh_fragmented_tls", lambda *a, **k: (_ for _ in ()).throw(TimeoutError()))

    def fake_udp(q_msg, where, port=443, timeout=1.5):
        r = dns.message.make_response(q_msg)
        r.set_rcode(dns.rcode.NOERROR)  # geçerli NODATA (answer boş)
        return r

    monkeypatch.setattr(dr.dns.query, "udp", fake_udp)
    doh = dr.DoHResolver(timeout=0.5)
    q = dns.message.make_query("ipv4-only.example", "AAAA").to_wire()
    raw = doh.resolve_wire(q)
    assert raw is not None, "Geçerli NODATA yanıtı düşürüldü"
    parsed = dns.message.from_wire(raw)
    assert parsed.rcode() == dns.rcode.NOERROR


# ===========================================================================
# Bulgu 9 (Alan C): CLI giriş noktası, 64-bit GameGuard, Hibrit geri alma, Salt-okunur ayarlar
# ===========================================================================
def test_cli_entry_point_resolves_without_import_error():
    """pyproject.toml [project.scripts] içindeki 'superdpi' konsol giriş noktası hatasız yüklenmeli."""
    import importlib.metadata
    import tomllib

    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    target = pyproject["project"]["scripts"]["superdpi"]
    mod_name, attr_name = target.split(":", 1)
    mod = __import__(mod_name, fromlist=[attr_name])
    assert callable(getattr(mod, attr_name, None)), f"{target} çağrılabilir değil"

    eps = [e for e in importlib.metadata.entry_points(group="console_scripts") if e.name == "superdpi"]
    if eps:
        assert callable(eps[0].load())


@pytest.mark.skipif(nf.os.name != "nt", reason="Windows'a özgü")
def test_game_guard_handles_invalid_and_64bit_snapshot_handles(monkeypatch):
    """64-bit Windows'ta CreateToolhelp32Snapshot restype/argtypes tanımlı olmalı:
    1) INVALID_HANDLE_VALUE döndüğünde CloseHandle(-1) çağrılmamalı.
    2) 0x7FFFFFFF üstündeki 64-bit HANDLE değerleri kesilmeden Process32FirstW / CloseHandle'a iletilmeli."""
    import ctypes

    closed_handles = []
    seen_first_handles = []

    class FakeFn:
        def __init__(self, impl):
            self._impl = impl
            self.argtypes = None
            self.restype = ctypes.c_int  # ctypes varsayılanı: işaretli 32-bit c_int!

        def __call__(self, *args):
            if self.argtypes is None:
                # argtypes yoksa ctypes 64-bit tam sayıları 32-bit c_int'e sığdırmaya çalışır (OverflowError / kesilme)
                conv = [ctypes.c_int(a).value if isinstance(a, int) else a for a in args]
            else:
                conv = list(args)
            raw = self._impl(*conv)
            if self.restype is ctypes.c_int and isinstance(raw, int):
                return ctypes.c_int(raw & 0xFFFFFFFF).value
            return raw

    mode = {"fail": True}
    big_handle = 0x0000000180000104  # > 32-bit signed max

    def fake_snap(flags, pid):
        return gg.INVALID_HANDLE_VALUE if mode["fail"] else big_handle

    def fake_first(h, entry_ptr):
        seen_first_handles.append(h)
        entry = ctypes.cast(entry_ptr, ctypes.POINTER(gg.PROCESSENTRY32W)).contents
        entry.szExeFile = "cs2.exe"
        return 1

    class FakeKernel32:
        CreateToolhelp32Snapshot = FakeFn(fake_snap)
        Process32FirstW = FakeFn(fake_first)
        Process32NextW = FakeFn(lambda h, p: 0)
        CloseHandle = FakeFn(lambda h: closed_handles.append(h) or 1)

    fake_k32 = FakeKernel32()
    monkeypatch.setattr(gg.ctypes, "WinDLL", lambda name, **kw: fake_k32)
    monkeypatch.setattr(gg.ctypes.windll, "kernel32", fake_k32, raising=False)

    # 1) INVALID_HANDLE_VALUE durumunda Process32FirstW / CloseHandle hiç çağrılmamalı
    assert gg.find_running_protected_game() is None
    assert closed_handles == [], f"Geçersiz handle kapatılmaya çalışıldı: {closed_handles}"

    # 2) 64-bit büyük HANDLE bozulmadan kullanılmalı ve kapatılmalı
    mode["fail"] = False
    assert gg.find_running_protected_game() == "Counter-Strike 2"
    assert seen_first_handles == [big_handle]
    assert closed_handles == [big_handle]


def test_hybrid_profile_stops_native_proxy_when_kernel_engine_fails(monkeypatch):
    """Hibrit profilde (smart_autopilot_plus_voice) önce yerel proxy başlar; ardından winws.exe
    başlatılamazsa yerel proxy kapatılmalı ve is_running False dönmeli."""
    monkeypatch.setattr(em, "is_admin", lambda: True)
    monkeypatch.setattr(em.EngineManager, "engines_installed", staticmethod(lambda: (True, "ok")))
    monkeypatch.setattr(em.EngineManager, "verify_profile_integrity", staticmethod(lambda prof: (True, "ok")))
    monkeypatch.setattr(em.EngineManager, "cleanup_conflicting_services", lambda self, unload_driver=False: None)
    monkeypatch.setattr(em.WindowsSystemProxyHelper, "disable_if_ours", classmethod(lambda cls, port=8881: True))

    orig_init = em.NativeSNIFragmenterProxy.__init__

    def port0_init(self, host="127.0.0.1", port=8881, **kw):
        orig_init(self, host=host, port=0, **kw)

    monkeypatch.setattr(em.NativeSNIFragmenterProxy, "__init__", port0_init)
    monkeypatch.setattr(em.subprocess, "Popen", lambda *a, **k: (_ for _ in ()).throw(OSError("WinError 225")))

    mgr = em.EngineManager()
    ok, _msg = mgr.start_profile("smart_autopilot_plus_voice", set_system_proxy=False, quiet=True)
    try:
        assert not ok
        assert not mgr.is_running, "Başarısız hibrit başlatma sonrasında yerel proxy açık kaldı"
        assert mgr._native_proxy is None
    finally:
        mgr.stop_all(quiet=True)


def test_cancelled_scan_does_not_activate_profile(monkeypatch):
    """Kullanıcı taramayı iptal ettiğinde (scanner.cancel()), daha önce denenen profillerden biri
    başarılı olmuş olsa bile tarayıcı sonunda profili ve sistem proxy'sini başlatmamalı."""
    started_with_sys_proxy = []

    class FakeEngine:
        def stop_all(self, unload_driver=False, quiet=False):
            pass

        def start_profile(self, pid, set_system_proxy=True, quiet=False):
            if set_system_proxy:
                started_with_sys_proxy.append(pid)
            return True, "ok"

    class FakeDoH:
        def check_dns_hijacking(self, domain="discord.com"):
            return dr.DNSCheckResult(domain=domain, doh_ips=["1.2.3.4"], system_ips=["1.2.3.4"], hijacked=False, detail="ok")

    scanner = sc.StrategyScanner(FakeEngine(), FakeDoH())
    monkeypatch.setattr(sc, "is_admin", lambda: False)
    monkeypatch.setattr(sc.time, "sleep", lambda s: None)

    calls = {"n": 0}

    def fake_test_conn(domains, use_doh_fallback=False, proxy_url=None):
        calls["n"] += 1
        if calls["n"] >= 2:
            # İlk profilin hedef testi biterken kullanıcı iptal etti
            scanner.cancel()
        return [sc.SiteProbeResult(domain=d, reachable=True, latency_ms=50.0, detail="HTTP 200") for d in domains]

    monkeypatch.setattr(scanner, "test_current_connection", fake_test_conn)
    best, _all = scanner.run_auto_scan(["discord.com"], auto_apply_doh=False, stop_on_perfect=False)
    assert best is None, f"İptal edilen tarama kazanan profil döndürdü: {best}"
    assert started_with_sys_proxy == [], f"İptal edilen tarama sistem proxy'sini açtı: {started_with_sys_proxy}"


def test_settings_load_and_save_survive_readonly_dir_and_null_fields(tmp_path, monkeypatch):
    """Uygulama Program Files altında standart kullanıcıyla açıldığında (config/ yazma izni yokken)
    AppSettings.load() ve save() PermissionError ile çökmemeli; bozuk null alanlar da list/dict olmalı."""
    cfg = tmp_path / "settings.json"
    monkeypatch.setattr(st, "CONFIG_FILE", cfg)

    orig_write = Path.write_text

    def deny_write(self, *a, **k):
        raise PermissionError("Access is denied (Program Files)")

    monkeypatch.setattr(Path, "write_text", deny_write)
    loaded = st.AppSettings.load()
    loaded.save()
    assert loaded.active_profile_id == "smart_autopilot_proxy"

    monkeypatch.setattr(Path, "write_text", orig_write)
    cfg.write_text('{"custom_domains": null, "profile_scores": null}', encoding="utf-8")
    loaded2 = st.AppSettings.load()
    assert isinstance(loaded2.all_test_domains, list) and len(loaded2.all_test_domains) >= 5
    assert isinstance(loaded2.profile_scores, dict)














def test_known_micro_retries_after_transient_connect_timeout(monkeypatch):
    """Bilinen MICRO_2B sitede ilk TCP kurulumu geçici olarak kaybolursa (3 SYN kaybı) keşif MICRO_2B'yi YENİ bir
    bağlantıyla yeniden denemeli. 984b095'te açılıyordu; 04e13b8'in `skip_doh_tcp` kısayolu yalnızca DIRECT'e bakıp
    engelli siteyi kapatıyordu — kullanıcının "bir açılıp sonra açılmıyor" şikâyetinin ta kendisi."""
    hello = mock_client_hello("blocked.example")

    def dpi_like(c):
        got, parts = b"", 0
        while len(got) < len(hello):
            d = c.recv(65536)
            if not d:
                return
            got, parts = got + d, parts + 1
        if parts == 1:
            return  # tek parça ClientHello: DPI yakalar, bağlantı kapanır
        c.sendall(b"\x16\x03\x03\x00\x02\x02\x00")
        c.recv(1)

    srv = TCPServer(dpi_like)
    real_open = asyncio.open_connection
    calls = {"n": 0}

    async def lossy_open(host, port, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            await asyncio.sleep(30)  # yalnızca ilk kurulum kaybolur
        return await real_open(host, port, **k)

    monkeypatch.setattr(nf.asyncio, "open_connection", lossy_open)
    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.CONNECT_TIMEOUT = 0.8
    proxy.store.record_strategy("blocked.example", STRATEGY_MICRO_2B)

    async def fake_doh(h):
        return "127.0.0.1"

    proxy._resolve_doh = fake_doh

    async def main():
        res = await proxy._establish_smart_https("blocked.example", srv.port, hello)
        if res is None:
            return None
        res[1].close()
        return res[2]

    first = asyncio.run(main())
    srv.close()
    assert first is not None and first.startswith(b"\x16\x03"), "geçici kurulum kaybından sonra MICRO_2B yeniden denenmedi"
