"""SuperDPI-Turkey v1.0 kapsamlı birim ve canlı entegrasyon testleri."""

from __future__ import annotations

import struct
from pathlib import Path

from superdpi.doh_resolver import DoHResolver
from superdpi.engine_manager import EngineManager
from superdpi.game_guard import WATCHED_GAME_PROCESSES, find_running_protected_game
from superdpi.isp_detector import classify_isp_text, detect_isp
from superdpi.modem_exporter import generate_keenetic_entware_script, generate_openwrt_uci_script
from superdpi.native_fragmenter import (
    STRATEGY_DIRECT,
    STRATEGY_MICRO_2B,
    LearnedDomainStore,
    NativeSNIFragmenterProxy,
    find_tls_sni_split_offsets,
)
from superdpi.profiles import PROFILES
from superdpi.scanner import probe_https_sni
from superdpi.tray_icon import create_shield_icon


def _build_mock_client_hello(hostname: str) -> bytes:
    host_bytes = hostname.encode("ascii")
    sni_list = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
    sni_ext_payload = struct.pack("!H", len(sni_list)) + sni_list
    ext_header = struct.pack("!HH", 0x0000, len(sni_ext_payload)) + sni_ext_payload
    extensions = struct.pack("!H", len(ext_header)) + ext_header

    body = (
        b"\x03\x03"
        + (b"\x11" * 32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def test_engines_and_profiles_valid() -> None:
    ok, msg = EngineManager.engines_installed()
    assert ok, msg
    assert len(PROFILES) >= 8

    for prof in PROFILES:
        specs = prof.build_commands()
        if prof.uses_native_proxy and not specs:
            continue
        assert len(specs) >= 1, f"{prof.id} komut üretmedi"
        for spec in specs:
            assert spec.executable.exists(), f"Eksik yürütülebilir dosya: {spec.executable}"
            assert spec.cwd.exists(), f"Eksik çalışma dizini: {spec.cwd}"
            for arg in spec.args:
                if arg.startswith("--wf-raw-part=@"):
                    flt_path = Path(arg.split("@", 1)[1])
                    assert flt_path.exists(), f"Eksik WinDivert filtre dosyası: {flt_path}"
                elif arg.startswith("--dpi-desync-fake-quic="):
                    q_path = Path(arg.split("=", 1)[1])
                    assert q_path.exists(), f"Eksik sahte QUIC dosyası: {q_path}"
                elif arg.startswith("--hostlist-exclude="):
                    h_path = Path(arg.split("=", 1)[1])
                    assert h_path.exists(), f"Eksik güvenli host listesi: {h_path}"


def test_tls_sni_split_lands_inside_hostname() -> None:
    domain = "discord.com"
    pkt = _build_mock_client_hello(domain)
    splits = find_tls_sni_split_offsets(pkt)
    assert splits is not None
    p1, p2 = splits
    assert p1 == 2
    seg1, seg2, seg3 = pkt[:p1], pkt[p1:p2], pkt[p2:]
    assert seg1 + seg2 + seg3 == pkt
    assert domain.encode() not in seg1
    assert domain.encode() not in seg2
    assert domain.encode() not in seg3


def test_isp_classifier_and_modem_exporter() -> None:
    so = classify_isp_text("Superonline Iletisim Hizmetleri", "Turkcell Superonline", "AS34984")
    assert so.display_name == "Turkcell Superonline"
    assert so.asn == "AS34984"

    tt = classify_isp_text("TTNet A.S.", "Turk Telekom", "AS9121")
    assert tt.display_name == "Türk Telekom"

    keen = generate_keenetic_entware_script(["discord.com", "roblox.com"], ["instagram.com"])
    assert "multidisorder" in keen
    assert "discord.com" in keen
    assert "instagram.com" in keen

    owrt = generate_openwrt_uci_script(["discord.com"], ["instagram.com"])
    assert "uci set zapret.config" in owrt


def test_game_guard_and_tray_icons() -> None:
    assert "valorant-win64-shipping.exe" in WATCHED_GAME_PROCESSES
    _ = find_running_protected_game()

    ic_idle = create_shield_icon(active=False, scanning=False)
    ic_act = create_shield_icon(active=True, scanning=False)
    ic_scan = create_shield_icon(active=False, scanning=True)
    assert ic_idle.size == (64, 64)
    assert ic_act.size == (64, 64)
    assert ic_scan.size == (64, 64)


def test_pac_endpoint_has_direct_fallback() -> None:
    import httpx

    proxy = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    proxy.start()
    try:
        resp = httpx.get(f"http://127.0.0.1:{proxy.port}/proxy.pac", timeout=3.0)
        assert resp.status_code == 200
        assert f"PROXY 127.0.0.1:{proxy.port}; DIRECT" in resp.text
        assert "instagram.com" in resp.text
    finally:
        proxy.stop()


def test_doh_and_isp_live() -> None:
    info = detect_isp(timeout=3.5)
    assert info.display_name != ""

    doh = DoHResolver(timeout=3.5)
    try:
        ips = doh.resolve_a("www.roblox.com", use_cache=False)
        assert len(ips) >= 1, "Parçalı-TLS DoH üzerinden www.roblox.com çözümlenemedi"
    finally:
        doh.close()


def test_smart_autopilot_live() -> None:
    """Akıllı Oto-Pilot'un Instagram'ı DIRECT geçirdiğini ve engelli siteleri otomatik keşfettiğini doğrular."""
    proxy = NativeSNIFragmenterProxy(
        host="127.0.0.1",
        port=0,
        set_system_proxy=False,
        smart_autopilot=True,
    )
    proxy.store.delete_domain("www.wattpad.com")
    proxy.start()
    try:
        proxy_url = f"http://127.0.0.1:{proxy.port}"

        insta = probe_https_sni("www.instagram.com", proxy_url=proxy_url, timeout=6.0)
        assert insta.reachable, f"Instagram açılamadı: {insta.detail}"
        assert proxy.store.get_strategy("www.instagram.com") == STRATEGY_DIRECT

        wattpad = probe_https_sni("www.wattpad.com", proxy_url=proxy_url, timeout=8.0)
        assert wattpad.reachable, f"Engelli www.wattpad.com açılamadı: {wattpad.detail}"
        assert proxy.store.get_strategy("www.wattpad.com") in ("SPLIT_FAST", STRATEGY_MICRO_2B)
    finally:
        proxy.stop()
