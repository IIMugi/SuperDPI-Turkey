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


