"""v1.0.0 öncesi denetim (2026-11-26) regresyon ve stres testleri.

- Normal testler: düzeltilen 7 bulgunun bir daha geri gelmemesini sağlar.
- v1.0.1: denetimde kalan 14 bilinen hata (eskiden xfail) düzeltildi; artık hepsi normal test.
- Gerçek config/ klasörüne dokunulmaz (tmp_path'e yönlendirilir).
- Adında "live" geçen testler gerçek ağ kullanır (CI'da -k "not live" ile atlanır).
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest

import superdpi
import superdpi.doh_resolver as dr
import superdpi.engine_manager as em
import superdpi.native_fragmenter as nf
import superdpi.profiles as profiles
from superdpi.native_fragmenter import (
    STRATEGY_DIRECT,
    STRATEGY_MICRO_2B,
    LearnedDomainStore,
    NativeSNIFragmenterProxy,
    WindowsSystemProxyHelper,
    find_tls_sni_bounds,
    find_tls_sni_split_offsets,
    get_base_domain,
    is_loopback_host,
    rewrite_http_request_header,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# =========================================================================== yardımcılar
def mock_client_hello(hostname: str) -> bytes:
    hb = hostname.encode("ascii")
    sni_list = struct.pack("!BH", 0x00, len(hb)) + hb
    sni_ext = struct.pack("!H", len(sni_list)) + sni_list
    ext = struct.pack("!HH", 0x0000, len(sni_ext)) + sni_ext
    exts = struct.pack("!H", len(ext)) + ext
    body = b"\x03\x03" + b"\x11" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00" + exts
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    monkeypatch.setattr(nf, "LEARNED_DOMAINS_FILE", tmp_path / "learned_domains.json")
    monkeypatch.setattr(nf, "AUTO_BLOCKED_FILE", tmp_path / "auto_blocked_hosts.txt")
    monkeypatch.setattr(nf, "SAFE_HOSTS_FILE", tmp_path / "safe_direct_hosts.txt")
    monkeypatch.setattr(nf, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(dr, "DNS_BACKUP_FILE", tmp_path / "dns_backup.json")
    yield tmp_path


@pytest.fixture
def proxy():
    p = NativeSNIFragmenterProxy(host="127.0.0.1", port=0, set_system_proxy=False)
    yield p
    p.stop()


def start_counting(p: NativeSNIFragmenterProxy) -> dict:
    stats = {"n": 0}
    orig = p._handle_client

    async def counting(r, w):
        stats["n"] += 1
        await orig(r, w)

    p._handle_client = counting
    p.start()
    return stats


def connect_tunnel(port: int, target: str) -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(1024)
        if not chunk:
            break
        buf += chunk
    assert b"200" in buf, buf
    return s


class TCPServer:
    """Thread'li küçük test sunucusu; handler(conn) her bağlantıda çağrılır."""

    def __init__(self, handler):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(512)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._wrap, args=(c,), daemon=True).start()

    def _wrap(self, c):
        try:
            self.handler(c)
        except Exception:
            pass
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        self.sock.close()


def _free_udp_port() -> int:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    p = u.getsockname()[1]
    u.close()
    return p


def _q(name: str) -> bytes:
    return dns.message.make_query(name, "A").to_wire()


class StubDoH:
    def __init__(self, delay=0.0, fail=False):
        self.delay, self.fail, self.calls = delay, fail, 0
        self._l = threading.Lock()

    def resolve_wire(self, wire):
        with self._l:
            self.calls += 1
        time.sleep(self.delay)
        if self.fail:
            return None
        q = dns.message.from_wire(wire)
        r = dns.message.make_response(q)
        r.answer.append(dns.rrset.from_text(q.question[0].name, 60, "IN", "A", "93.184.216.34"))
        return r.to_wire()


PAC_STUBS = r"""
function isPlainHostName(h){return h.indexOf('.')<0}
function shExpMatch(s,p){var re=new RegExp('^'+p.replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$');return re.test(s)}
"""


def _pac_eval(pac: str, hosts):
    node = shutil.which("node")
    if not node:
        pytest.skip("node yok")
    js = PAC_STUBS + pac + "\nconsole.log(JSON.stringify(%s.map(h=>FindProxyForURL('https://'+h+'/',h))))" % json.dumps(hosts)
    r = subprocess.run([node, "-e", js], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return dict(zip(hosts, json.loads(r.stdout)))


# =========================================================================== 1) Kendine döngü (DÜZELTİLDİ)
def test_listens_only_on_loopback(proxy):
    proxy.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.connect(("8.8.8.8", 53))
        lan_ip = u.getsockname()[0]
    except OSError:
        pytest.skip("ağ arayüzü yok")
    finally:
        u.close()
    if lan_ip.startswith("127."):
        pytest.skip("LAN IP yok")
    with pytest.raises(OSError):
        socket.create_connection((lan_ip, proxy.port), timeout=1.5)


def test_http_request_to_proxy_itself_does_not_loop(proxy):
    stats = start_counting(proxy)
    s = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)
    s.sendall(f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:{proxy.port}\r\n\r\n".encode())
    time.sleep(1.0)
    s.close()
    assert stats["n"] <= 2, f"Tek istek proxy'ye {stats['n']} kez geri bağlandı (döngü)"


@pytest.mark.parametrize("target_host", ["localhost", "127.0.0.1", "127.0.0.2"])
def test_connect_to_proxy_itself_does_not_loop(proxy, target_host):
    stats = start_counting(proxy)
    s = connect_tunnel(proxy.port, f"{target_host}:{proxy.port}")
    s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")  # TLS dışı yük -> doğrudan aktarım yolu
    time.sleep(1.0)
    s.close()
    assert stats["n"] <= 2, f"CONNECT {target_host} proxy'ye {stats['n']} kez geri bağlandı"


def test_loopback_host_classifier():
    for h in ("localhost", "LOCALHOST.", "a.localhost", "127.0.0.1", "127.9.9.9", "::1", "[::1]", "0.0.0.0"):
        assert is_loopback_host(h), h
    for h in ("example.com", "8.8.8.8", "192.168.1.1", "localhost.example.com"):
        assert not is_loopback_host(h), h


def test_tunnels_to_other_local_ports_still_work(proxy):
    def echo(c):
        while True:
            d = c.recv(4096)
            if not d:
                return
            c.sendall(d)

    srv = TCPServer(echo)
    proxy.start()
    s = connect_tunnel(proxy.port, f"127.0.0.1:{srv.port}")
    s.sendall(b"ping")
    s.settimeout(3)
    assert s.recv(10) == b"ping"
    s.close()
    srv.close()


# =========================================================================== 2) HTTP keep-alive (DÜZELTİLDİ)
def test_rewrite_forces_connection_close_and_strips_hop_by_hop():
    hdr = (
        b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nProxy-Connection: keep-alive\r\n"
        b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\nAccept: */*\r\n\r\n"
    )
    out = rewrite_http_request_header(hdr, obfuscate_host=False)
    low = out.lower()
    assert out.endswith(b"\r\n\r\n")
    assert low.count(b"connection:") == 1 and b"\r\nconnection: close\r\n" in low
    assert b"proxy-connection" not in low and b"keep-alive" not in low
    assert b"\r\nHost: a.example\r\n" in out and b"\r\nAccept: */*\r\n" in out


def test_rewrite_obfuscates_host_only_when_asked():
    hdr = b"GET / HTTP/1.1\r\nhost: b.example\r\n\r\n"
    assert b"\r\nhoSt: b.example\r\n" in rewrite_http_request_header(hdr, obfuscate_host=True)
    assert b"\r\nhost: b.example\r\n" in rewrite_http_request_header(hdr, obfuscate_host=False)


def test_rewrite_keeps_websocket_upgrade_intact():
    hdr = b"GET /ws HTTP/1.1\r\nHost: c.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    out = rewrite_http_request_header(hdr, obfuscate_host=False)
    assert b"Connection: Upgrade" in out and b"Connection: close" not in out


@pytest.mark.parametrize("server_honors_close", [True, False], ids=["rfc-uyumlu-sunucu", "close-yok-sayan-sunucu"])
def test_second_http_request_never_reaches_first_host(proxy, server_honors_close):
    seen_headers = []
    responses = []

    def make_srv(tag: bytes):
        def h(c):
            buf = b""
            while True:
                d = c.recv(4096)
                if not d:
                    return
                buf += d
                while b"\r\n\r\n" in buf:
                    head, buf = buf.split(b"\r\n\r\n", 1)
                    seen_headers.append(head)
                    c.sendall(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\n" + tag)
                    if server_honors_close and b"connection: close" in head.lower():
                        return

        return TCPServer(h)

    a, b = make_srv(b"A"), make_srv(b"B")
    proxy.start()
    s = socket.create_connection(("127.0.0.1", proxy.port), timeout=3)

    def req(port):
        s.sendall(f"GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nProxy-Connection: keep-alive\r\n\r\n".encode())
        buf = b""
        try:
            while not buf.endswith((b"\r\n\r\nA", b"\r\n\r\nB")):
                d = s.recv(4096)
                if not d:
                    break
                buf += d
        except OSError:
            pass
        responses.append(buf)
        return buf[-1:]

    r1 = req(a.port)
    try:
        r2 = req(b.port)
    except OSError:
        r2 = b""
    s.close()
    a.close()
    b.close()
    assert r1 == b"A"
    assert r2 != b"A", "İkinci site için istek ilk sitenin yanıtını aldı"
    assert len(seen_headers) == 1, "İkinci istek ilk siteye iletildi"
    assert b"connection: close" in seen_headers[0].lower()
    # Tarayıcıya da bağlantıyı yeniden kullanmaması söylenir
    assert b"\r\nconnection: close\r\n" in responses[0].lower() and b"keep-alive" not in responses[0].lower()


# =========================================================================== 3) Arayüz kilidi (DÜZELTİLDİ)
def test_engine_is_running_does_not_block_during_start(monkeypatch):
    orig_start = em.NativeSNIFragmenterProxy.start

    def slow_start(self):
        time.sleep(2.0)  # gerçek start() 4 sn'ye kadar bekleyebilir
        self.port = 0
        orig_start(self)

    monkeypatch.setattr(em.NativeSNIFragmenterProxy, "start", slow_start)
    monkeypatch.setattr(em.WindowsSystemProxyHelper, "disable_if_ours", classmethod(lambda cls, port=8881: True))
    eng = em.EngineManager()
    th = threading.Thread(target=eng.start_profile, args=("smart_autopilot_proxy", False, True), daemon=True)
    th.start()
    time.sleep(0.2)
    t0 = time.perf_counter()
    _ = eng.is_running  # GUI her 2 sn'de ana iş parçacığında çağırır
    dt = time.perf_counter() - t0
    th.join(10)
    assert eng.is_running
    eng.stop_all(quiet=True)
    assert not eng.is_running
    assert dt < 0.1, f"is_running {dt:.2f} sn blokladı"


# =========================================================================== 4) Tedarik zinciri (DÜZELTİLDİ)
def test_installed_engines_match_pinned_manifest():
    if not em.get_winws_exe().exists():
        pytest.skip("motorlar indirilmemiş")
    assert em.verify_files(em.ZAPRET_DIR, em.ZAPRET_FILES)[0]
    assert em.verify_files(em.GOODBYEDPI_DIR, em.GOODBYEDPI_FILES)[0]


def test_download_sources_are_pinned():
    assert "latest" not in em.GOODBYEDPI_ZIP_URL and em.GOODBYEDPI_TAG in em.GOODBYEDPI_ZIP_URL
    assert len(em.ZAPRET_COMMIT) == 40 and em.ZAPRET_COMMIT in em.ZAPRET_RAW_BASE
    for h in list(em.ZAPRET_FILES.values()) + list(em.GOODBYEDPI_FILES.values()) + [em.GOODBYEDPI_ZIP_SHA256]:
        assert len(h) == 64 and int(h, 16) >= 0
    src = (REPO_ROOT / "src" / "superdpi" / "engine_manager.py").read_text(encoding="utf-8")
    assert "git clone" not in src and '"git"' not in src


def test_tampered_zapret_download_installs_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(em, "http_get_bytes", lambda url: b"MZ-tampered-binary")
    target = tmp_path / "zapret"
    with pytest.raises(ValueError, match="SHA256"):
        em.install_zapret(target)
    assert not target.exists() or not any(target.rglob("*"))


def test_tampered_goodbyedpi_zip_installs_nothing(tmp_path, monkeypatch):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("x86_64/goodbyedpi.exe", b"evil")
    monkeypatch.setattr(em, "http_get_bytes", lambda url: buf.getvalue())
    target = tmp_path / "gdpi"
    with pytest.raises(ValueError, match="SHA256"):
        em.install_goodbyedpi(target)
    assert not target.exists()


def test_valid_zapret_download_installs_and_verifies(tmp_path, monkeypatch):
    if not em.get_winws_exe().exists():
        pytest.skip("motorlar indirilmemiş")
    local = {em.ZAPRET_RAW_BASE + rel: (em.ZAPRET_DIR / rel).read_bytes() for rel in em.ZAPRET_FILES}
    monkeypatch.setattr(em, "http_get_bytes", lambda url: local[url])
    target = tmp_path / "zapret"
    em.install_zapret(target)
    assert em.verify_files(target, em.ZAPRET_FILES)[0]


def test_tampered_installed_engine_is_refused_before_launch(tmp_path, monkeypatch):
    if not em.get_winws_exe().exists():
        pytest.skip("motorlar indirilmemiş")
    fake_zapret = tmp_path / "engines" / "zapret"
    for rel in em.ZAPRET_FILES:
        dst = fake_zapret / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(em.ZAPRET_DIR / rel, dst)
    monkeypatch.setattr(em, "ZAPRET_DIR", fake_zapret)
    monkeypatch.setattr(profiles, "ZAPRET_DIR", fake_zapret)
    prof = profiles.get_profile("zapret_universal_multisplit")
    assert em.EngineManager.verify_profile_integrity(prof)[0]
    exe = fake_zapret / "winws.exe"
    data = bytearray(exe.read_bytes())
    data[-1] ^= 0xFF
    exe.write_bytes(bytes(data))
    ok, msg = em.EngineManager.verify_profile_integrity(prof)
    assert not ok and "winws.exe" in msg


# =========================================================================== 5) DNS kalkanı geri alma (DÜZELTİLDİ)
GUID = "{11111111-2222-3333-4444-555555555555}"


def test_restore_script_restores_static_dns_and_resets_dhcp():
    backup = [
        {"InterfaceIndex": 12, "InterfaceGuid": GUID, "StaticV4": "1.1.1.1,9.9.9.9", "StaticV6": "2606:4700::1111"},
        {"InterfaceIndex": 7, "InterfaceGuid": "", "StaticV4": "", "StaticV6": ""},
    ]
    script = dr.build_restore_script(backup, [])
    assert f"'{GUID}'" in script and "if (-not $i) { $i = 12 }" in script
    assert "-ServerAddresses @('1.1.1.1','9.9.9.9','2606:4700::1111')" in script
    assert "$i = 7\nSet-DnsClientServerAddress -InterfaceIndex $i -ResetServerAddresses\nClear" in script
    assert script.rstrip().endswith('Write-Output "RESTORED"')


def test_restore_script_treats_our_own_settings_as_dhcp_and_catches_leftovers():
    backup = [{"InterfaceIndex": 3, "StaticV4": "127.0.0.1,8.8.8.8"}]  # bayat yedek (bizim ayarımız)
    current = [
        {"InterfaceIndex": 3, "ServerAddresses": ["127.0.0.1", "8.8.8.8"]},
        {"InterfaceIndex": 9, "ServerAddresses": ["127.0.0.1", "8.8.8.8", "::1"]},  # yedekte yok
        {"InterfaceIndex": 4, "ServerAddresses": ["192.168.1.1"]},  # bize ait değil -> dokunma
    ]
    script = dr.build_restore_script(backup, current)
    assert "-ServerAddresses" not in script
    assert "$i = 3" in script and "$i = 9" in script and "$i = 4" not in script


def test_restore_script_is_injection_safe():
    backup = [
        {"InterfaceIndex": "7; Remove-Item C:\\ -Recurse", "StaticV4": "1.1.1.1"},
        {"InterfaceIndex": 5, "InterfaceGuid": "{x}'; evil; '", "StaticV4": "1.1.1.1'; evil; '8.8.8.8,9.9.9.9"},
    ]
    script = dr.build_restore_script(backup, [])
    assert "evil" not in script and "Remove-Item" not in script
    assert "$i = 5" in script and "@('9.9.9.9')" in script


def test_recovery_task_command_fits_schtasks_limit_and_only_touches_our_dns():
    cmd = dr.DNS_RECOVERY_COMMAND
    assert len(cmd) <= 261, len(cmd)
    assert '"' not in cmd
    assert "127[.]0[.]0[.]1" in cmd and "::1" in cmd and "-ResetServerAddresses" in cmd
    assert f"/Delete /TN {dr.DNS_RECOVERY_TASK_NAME} /F" in cmd


@pytest.fixture
def fake_dns_env(monkeypatch):
    calls = {"ps": [], "schtasks": []}
    adapters = [
        {"Name": "Wi-Fi", "InterfaceIndex": 12, "InterfaceGuid": GUID, "ServerAddresses": ["1.1.1.1"], "StaticV4": "1.1.1.1", "StaticV6": ""}
    ]

    def fake_ps(script, timeout=60.0):
        calls["ps"].append(script)
        if "ConvertTo-Json" in script:
            return 0, json.dumps(adapters)
        return 0, "RESTORED" if "RESTORED" in script else "OK"

    class FakeFwd:
        is_running = True
        ipv6_active = True

        def __init__(self, *a, **k):
            pass

        def start(self):
            return True, "ok"

        def stop(self):
            self.is_running = False

    monkeypatch.setattr(dr, "is_admin", lambda: True)
    monkeypatch.setattr(dr.SystemDNSManager, "_run_ps", staticmethod(fake_ps))
    monkeypatch.setattr(dr.SystemDNSManager, "_schtasks", staticmethod(lambda args: calls["schtasks"].append(args) or 0))
    monkeypatch.setattr(dr, "LocalDoHForwarder", FakeFwd)
    monkeypatch.setattr(dr.SystemDNSManager, "_local_forwarder", None)
    return calls


def test_apply_writes_backup_and_recovery_task_then_restore_cleans_up(fake_dns_env):
    ok, _ = dr.SystemDNSManager.apply_cloudflare_doh()
    assert ok
    backup = json.loads(dr.DNS_BACKUP_FILE.read_text(encoding="utf-8"))
    assert backup[0]["StaticV4"] == "1.1.1.1" and backup[0]["InterfaceGuid"] == GUID
    create = [a for a in fake_dns_env["schtasks"] if a[0] == "/Create"]
    assert create and "ONSTART" in create[0] and "SYSTEM" in create[0]
    apply_script = [s for s in fake_dns_env["ps"] if "Set-DnsClientServerAddress" in s][-1]
    assert "'127.0.0.1','8.8.8.8','::1'" in apply_script

    ok, _ = dr.SystemDNSManager.restore_default_dns()
    assert ok
    restore_script = fake_dns_env["ps"][-1]
    assert "-ServerAddresses @('1.1.1.1')" in restore_script
    assert not dr.DNS_BACKUP_FILE.exists()
    assert ["/Delete", "/TN", dr.DNS_RECOVERY_TASK_NAME, "/F"] in fake_dns_env["schtasks"]


def test_apply_does_not_overwrite_pre_superdpi_backup(fake_dns_env):
    original = [{"InterfaceIndex": 12, "StaticV4": "9.9.9.9"}]
    dr.DNS_BACKUP_FILE.write_text(json.dumps(original), encoding="utf-8")
    dr.SystemDNSManager.apply_cloudflare_doh()
    assert json.loads(dr.DNS_BACKUP_FILE.read_text(encoding="utf-8")) == original


def test_recover_after_crash(fake_dns_env, monkeypatch):
    assert dr.SystemDNSManager.recover_after_crash() is None  # yedek yok -> yapacak bir şey yok
    dr.DNS_BACKUP_FILE.write_text(json.dumps([{"InterfaceIndex": 12, "StaticV4": ""}]), encoding="utf-8")
    monkeypatch.setattr(dr, "is_admin", lambda: False)
    msg = dr.SystemDNSManager.recover_after_crash()
    assert msg and "Yönetici" in msg and dr.DNS_BACKUP_FILE.exists()
    monkeypatch.setattr(dr, "is_admin", lambda: True)
    msg = dr.SystemDNSManager.recover_after_crash()
    assert msg and "geri alındı" in msg and not dr.DNS_BACKUP_FILE.exists()


def test_forwarder_serves_ipv4_and_ipv6():
    fwd = dr.LocalDoHForwarder(StubDoH(), port=_free_udp_port(), bind_ipv6=True)
    ok, msg = fwd.start()
    assert ok, msg
    try:
        r4 = dns.query.udp(dns.message.make_query("v4.example", "A"), "127.0.0.1", port=fwd.port, timeout=3)
        assert r4.answer
        if fwd.ipv6_active:
            r6 = dns.query.udp(dns.message.make_query("v6.example", "A"), "::1", port=fwd.port, timeout=3)
            assert r6.answer
    finally:
        fwd.stop()
    assert not fwd.is_running


# =========================================================================== 6) Gizlilik (DÜZELTİLDİ)
def _git(*args):
    if not shutil.which("git") or not (REPO_ROOT / ".git").exists():
        pytest.skip("git deposu yok")
    return subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True)


@pytest.mark.parametrize(
    "path",
    ["config/auto_blocked_hosts.txt", "config/learned_domains.json", "config/settings.json", "config/dns_backup.json"],
)
def test_personal_files_are_gitignored(path):
    assert _git("check-ignore", "-q", path).returncode == 0, f"{path} .gitignore kapsamında değil"


def test_personal_files_are_not_tracked():
    tracked = _git("ls-files", "config").stdout.split()
    for name in ("auto_blocked_hosts.txt", "learned_domains.json", "settings.json", "dns_backup.json"):
        assert f"config/{name}" not in tracked
    assert "config/auto_blocked_hosts.default.txt" in tracked or (REPO_ROOT / "config/auto_blocked_hosts.default.txt").exists()


def test_auto_blocked_file_seeded_from_default(tmp_path):
    target = tmp_path / "sub" / "auto_blocked_hosts.txt"
    superdpi.ensure_auto_blocked_file(target)
    lines = target.read_text(encoding="utf-8").split()
    assert "discord.com" in lines
    assert not any("porn" in d or "phncdn" in d for d in lines)
    target.write_text("kendi.com\n", encoding="utf-8")
    superdpi.ensure_auto_blocked_file(target)  # mevcut kullanıcı listesinin üzerine yazmaz
    assert target.read_text(encoding="utf-8") == "kendi.com\n"


def test_pyproject_has_no_email():
    assert "@" not in (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")


def test_isp_detection_uses_https_only(monkeypatch):
    import httpx

    import superdpi.isp_detector as isp

    urls = []

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, *a, **k):
            urls.append(url)
            raise httpx.ConnectError("offline")

    monkeypatch.setattr(isp.httpx, "Client", FakeClient)
    isp.detect_isp(timeout=0.1)
    assert urls and all(u.startswith("https://") for u in urls), urls


# =========================================================================== 7) Otomatik başlatma (DÜZELTİLDİ)
def test_autostart_method_selection(monkeypatch, tmp_path):
    pf = tmp_path / "Program Files"
    monkeypatch.setenv("ProgramFiles", str(pf))
    monkeypatch.delenv("ProgramFiles(x86)", raising=False)
    monkeypatch.delenv("ProgramW6432", raising=False)
    user_dir = tmp_path / "Users" / "me" / "Downloads" / "SuperDPI-Turkey"
    assert em.EngineManager.choose_autostart_method(True, pf / "SuperDPI-Turkey") == "task"
    assert em.EngineManager.choose_autostart_method(True, user_dir) == "run"
    assert em.EngineManager.choose_autostart_method(False, pf / "SuperDPI-Turkey") == "run"
    assert not em.is_protected_install_location(tmp_path / "Program Files Evil" / "x")


def test_elevated_autostart_from_user_folder_never_creates_highest_task(monkeypatch, tmp_path):
    if os.name != "nt":
        pytest.skip("Windows")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "Program Files"))
    monkeypatch.setattr(em, "PROJECT_ROOT", tmp_path / "Downloads" / "SuperDPI-Turkey")
    run_values = []
    schtasks_calls = []
    monkeypatch.setattr(em.EngineManager, "_set_run_value", staticmethod(lambda cmd: run_values.append(cmd)))
    monkeypatch.setattr(em.EngineManager, "_task_exists", staticmethod(lambda: False))
    monkeypatch.setattr(em, "is_admin", lambda: True)
    monkeypatch.setattr(em.subprocess, "run", lambda args, **k: schtasks_calls.append(args) or subprocess.CompletedProcess(args, 0, "", ""))
    ok, msg = em.EngineManager.set_autostart(True, elevated=True)
    assert ok and run_values and run_values[-1]
    assert not any("/Create" in c for c in schtasks_calls)
    assert "Program Files" in msg
    ok, _ = em.EngineManager.set_autostart(False)
    assert ok and run_values[-1] is None


# =========================================================================== v1.0.1: denetimden kalan hatalar (DÜZELTİLDİ)
def test_sni_parser_fuzz_never_raises():
    rng = random.Random(1337)
    base = mock_client_hello("discord.com")
    for i in range(20000):
        b = bytearray(base)
        for _ in range(rng.randint(1, 8)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        b = bytes(b[: rng.randint(0, len(b))]) if i % 3 == 0 else bytes(b)
        find_tls_sni_bounds(b)
        find_tls_sni_split_offsets(b)


def test_pac_learned_domain_escaped_and_valid_js():
    pac = WindowsSystemProxyHelper.build_pac_script(extra_direct_domains={"good.com", "evil'}; var z={'a"}).decode()
    node = shutil.which("node")
    if not node:
        pytest.skip("node yok")
    r = subprocess.run([node, "--check", "-"], input=pac, capture_output=True, text=True)
    assert r.returncode == 0


def test_pac_learned_direct_applies_to_subdomains():
    pac = WindowsSystemProxyHelper.build_pac_script(extra_direct_domains={"learned-site.org"}).decode()
    assert _pac_eval(pac, ["www.learned-site.org"])["www.learned-site.org"] == "DIRECT"


def test_pac_wildcards_do_not_overmatch():
    res = _pac_eval(WindowsSystemProxyHelper.build_pac_script().decode(), ["breakfast.com", "notgoogle.com"])
    assert res["breakfast.com"] != "DIRECT" and res["notgoogle.com"] != "DIRECT"


def test_base_domain_keeps_ip_addresses():
    assert get_base_domain("192.168.1.10") == "192.168.1.10"


def test_learned_store_concurrent_saves_lose_nothing(isolated_config):
    store = LearnedDomainStore()
    with ThreadPoolExecutor(32) as ex:
        list(ex.map(lambda i: store.record_strategy(f"site{i}.com", STRATEGY_MICRO_2B), range(400)))
    time.sleep(3.0)
    data = json.loads((isolated_config / "learned_domains.json").read_text(encoding="utf-8"))
    assert len(data) == 400


def test_parallel_discovery_not_serialized_by_domain_lock(proxy):
    async def fake_try(*a, **k):
        await asyncio.sleep(0.5)
        return None

    async def fake_doh(h):
        return "127.0.0.1"

    proxy._try_upstream_tls = fake_try
    proxy._resolve_doh = fake_doh
    proxy.start()
    hello = mock_client_hello("www.down-site.example")

    def one(_):
        t0 = time.perf_counter()
        s = connect_tunnel(proxy.port, "www.down-site.example:443")
        s.sendall(hello)
        s.settimeout(20)
        try:
            s.recv(10)
        except OSError:
            pass
        s.close()
        return time.perf_counter() - t0

    with ThreadPoolExecutor(5) as ex:
        times = list(ex.map(one, range(5)))
    assert max(times) < 3.0


def test_half_close_preserves_response(proxy):
    def handler(c):
        data = b""
        while True:
            d = c.recv(4096)
            if not d:
                break
            data += d
        time.sleep(0.1)
        c.sendall(b"RESPONSE:" + data)

    srv = TCPServer(handler)
    proxy.start()
    s = connect_tunnel(proxy.port, f"127.0.0.1:{srv.port}")
    s.sendall(b"hello")
    s.shutdown(socket.SHUT_WR)
    s.settimeout(3)
    got = b""
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            got += d
    except OSError:
        pass
    s.close()
    srv.close()
    assert got == b"RESPONSE:hello"


def test_stop_closes_live_tunnels(proxy):
    def echo(c):
        while True:
            d = c.recv(4096)
            if not d:
                return
            c.sendall(d)

    srv = TCPServer(echo)
    proxy.start()
    socks = []
    for _ in range(5):
        s = connect_tunnel(proxy.port, f"127.0.0.1:{srv.port}")
        s.sendall(b"ping")
        s.settimeout(3)
        assert s.recv(10) == b"ping"
        socks.append(s)
    proxy.stop()
    still_open = 0
    for s in socks:
        s.settimeout(1.5)
        try:
            if s.recv(10):
                still_open += 1
        except socket.timeout:
            still_open += 1
        except OSError:
            pass
        s.close()
    srv.close()
    assert still_open == 0


def test_default_executor_starvation_delays_known_direct_sites(proxy):
    def tls_like(c):
        c.recv(4096)
        c.sendall(b"\x16\x03\x03\x00\x02\x02\x00")
        time.sleep(3)

    srv = TCPServer(tls_like)
    proxy.store.record_strategy("localhost", STRATEGY_DIRECT)
    proxy.doh.resolve_a = lambda host, use_cache=True: (time.sleep(3.0), [])[1]
    proxy.start()
    flood = []
    for i in range(48):
        s = connect_tunnel(proxy.port, f"u{i}.audit-flood.invalid:443")
        s.sendall(mock_client_hello(f"u{i}.audit-flood.invalid"))
        flood.append(s)
    time.sleep(0.8)
    t0 = time.perf_counter()
    s = connect_tunnel(proxy.port, f"localhost:{srv.port}")
    s.sendall(mock_client_hello("localhost"))
    s.settimeout(15)
    s.recv(16)
    dt = time.perf_counter() - t0
    s.close()
    for f in flood:
        f.close()
    srv.close()
    assert dt < 1.0


def test_forwarder_thread_count_is_bounded():
    fwd = dr.LocalDoHForwarder(StubDoH(delay=1.5), port=_free_udp_port())
    fwd.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    base = threading.active_count()
    for i in range(300):
        u.sendto(_q(f"t{i}.example"), ("127.0.0.1", fwd.port))
    peak = 0
    t_end = time.time() + 1.2
    while time.time() < t_end:
        peak = max(peak, threading.active_count() - base)
        time.sleep(0.02)
    fwd.stop()
    u.close()
    assert peak <= 64


def test_forwarder_dedups_identical_inflight_queries():
    stub = StubDoH(delay=0.8)
    fwd = dr.LocalDoHForwarder(stub, port=_free_udp_port())
    fwd.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(50):
        u.sendto(_q("same.example"), ("127.0.0.1", fwd.port))
    time.sleep(1.5)
    fwd.stop()
    u.close()
    assert stub.calls <= 2


def test_forwarder_cache_is_bounded():
    fwd = dr.LocalDoHForwarder(StubDoH(), port=_free_udp_port())
    fwd.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    for i in range(5000):
        u.sendto(_q(f"c{i}.example"), ("127.0.0.1", fwd.port))
        if i % 50 == 0:
            time.sleep(0.01)
    time.sleep(2.0)
    size = len(fwd._wire_cache)
    fwd.stop()
    u.close()
    assert size <= 4096


def test_forwarder_answers_servfail_on_upstream_failure():
    fwd = dr.LocalDoHForwarder(StubDoH(fail=True), port=_free_udp_port())
    fwd.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    u.sendto(_q("fail.example"), ("127.0.0.1", fwd.port))
    try:
        resp = u.recv(4096)
    except socket.timeout:
        resp = None
    fwd.stop()
    u.close()
    assert resp is not None


def test_doh_fragmented_tls_has_total_deadline(monkeypatch):
    stop = threading.Event()

    def slowloris(c):
        c.sendall(b"\x16\x03\x03\x40\x00")
        while not stop.is_set():
            time.sleep(0.4)
            try:
                c.sendall(b"\x00")
            except OSError:
                return

    srv = TCPServer(slowloris)
    orig = socket.create_connection
    monkeypatch.setattr(dr.socket, "create_connection", lambda addr, timeout=None: orig(("127.0.0.1", srv.port), timeout=timeout))
    th = threading.Thread(
        target=lambda: _swallow(lambda: dr.query_doh_fragmented_tls(_q("x.example"), "127.0.0.1", "mozilla.cloudflare-dns.com", timeout=1.0)),
        daemon=True,
    )
    th.start()
    th.join(5.0)
    alive = th.is_alive()
    stop.set()
    srv.close()
    assert not alive


def _swallow(fn):
    try:
        fn()
    except Exception:
        pass


# =========================================================================== v1.0.1: testsiz kalan maddeler + ek korumalar
def test_slow_but_open_site_is_learned_as_direct(proxy):
    """DIRECT 0,65 sn'de cevap vermedi diye iptal edilmez; yavaş ama açık site 'engelli' diye öğrenilmez."""

    def slow_tls(c):
        c.recv(4096)
        time.sleep(1.2)
        c.sendall(b"\x16\x03\x03\x00\x02\x02\x00")
        time.sleep(1.0)

    srv = TCPServer(slow_tls)

    async def dead_doh(h):
        return "127.0.0.2"  # DPI aşma yolu da açılamasın: tek doğru cevap DIRECT

    proxy._resolve_doh = dead_doh
    proxy.start()
    s = connect_tunnel(proxy.port, f"localhost:{srv.port}")
    s.sendall(mock_client_hello("localhost"))
    s.settimeout(8)
    got = s.recv(16)
    s.close()
    srv.close()
    assert got.startswith(b"\x16\x03")
    assert proxy.store.get_strategy("localhost") == STRATEGY_DIRECT


def test_micro_wins_race_but_slow_direct_still_decides_learning(proxy):
    """Soğuk DNS yüzünden DIRECT geç kaldı ve DPI aşma önce açtı: kullanıcı parçalı bağlantıyı alır,
    ama DIRECT sonradan açılırsa site DIRECT öğrenilir (engelli sanılmaz) ve sınama bağlantısı kapanır."""

    class W:
        closed = False

        def close(self):
            self.closed = True

    direct_w, micro_w = W(), W()

    async def fake_try(addr, port, hello, strategy, timeout):
        if strategy == STRATEGY_DIRECT:
            await asyncio.sleep(1.0)
            return (None, direct_w, b"\x16\x03D")
        if strategy == STRATEGY_MICRO_2B:
            await asyncio.sleep(0.1)
            return (None, micro_w, b"\x16\x03M")
        return None

    async def fake_doh(h):
        return "127.0.0.1"

    proxy._try_upstream_tls = fake_try
    proxy._resolve_doh = fake_doh

    async def main():
        res, strategy = await proxy._discover("slow-dns.example", 443, b"hello", "slow-dns.example")
        assert res[2] == b"\x16\x03M" and strategy == STRATEGY_MICRO_2B
        await asyncio.sleep(1.3)

    asyncio.run(main())
    assert proxy.store.get_strategy("slow-dns.example") == STRATEGY_DIRECT
    assert direct_w.closed and not micro_w.closed
    blocked = nf.AUTO_BLOCKED_FILE.read_text(encoding="utf-8") if nf.AUTO_BLOCKED_FILE.exists() else ""
    assert "slow-dns.example" not in blocked  # geçici karar motorun engelli listesine sızmaz


def test_idle_tunnel_is_closed(proxy):
    def echo(c):
        while True:
            d = c.recv(4096)
            if not d:
                return
            c.sendall(d)

    srv = TCPServer(echo)
    proxy.idle_timeout = 0.5
    proxy.start()
    s = connect_tunnel(proxy.port, f"127.0.0.1:{srv.port}")
    s.sendall(b"ping")
    s.settimeout(3)
    assert s.recv(10) == b"ping"
    s.settimeout(6)
    t0 = time.perf_counter()
    try:
        closed = s.recv(10) == b""
    except ConnectionError:
        closed = True
    dt = time.perf_counter() - t0
    s.close()
    srv.close()
    assert closed and dt < 5.0


def test_base_domain_suffixes_and_ipv6():
    assert get_base_domain("www.xyz.tr") == "xyz.tr"  # .tr'ye doğrudan kayıt (3 harfli ad)
    assert get_base_domain("a.b.com.tr") == "b.com.tr"
    assert get_base_domain("static.bbc.co.uk") == "bbc.co.uk"
    assert get_base_domain("me.github.io") == "me.github.io"
    assert get_base_domain("[::1]") == "::1"
    assert get_base_domain("2001:db8::1") == "2001:db8::1"
    assert get_base_domain("www.instagram.com") == "instagram.com"


def test_pac_static_suffixes_cover_bare_and_subdomains():
    hosts = ["google.com", "www.google.com", "rr1.googlevideo.com", "example.org", "evil.com.attacker.net"]
    res = _pac_eval(WindowsSystemProxyHelper.build_pac_script().decode(), hosts)
    assert res["google.com"] == res["www.google.com"] == res["rr1.googlevideo.com"] == "DIRECT"
    assert res["example.org"].startswith("PROXY") and res["evil.com.attacker.net"].startswith("PROXY")


def test_runonce_cleanup_removes_only_our_pac():
    cmd = WindowsSystemProxyHelper.runonce_cleanup_command(8881)
    assert "AutoConfigURL" in cmd and ":8881/proxy.pac" in cmd and "Remove-ItemProperty" in cmd
    assert len(cmd) <= 260  # RunOnce komut satırı sınırı


@pytest.mark.skipif(os.name != "nt", reason="Windows'a özgü")
def test_windows_shutdown_message_removes_pac(monkeypatch):
    """GUI exe'nin konsolu yok: kapanışta temizliği gizli pencere WM_ENDSESSION ile yapmalı."""
    import ctypes

    calls = []
    monkeypatch.setattr(WindowsSystemProxyHelper, "disable_if_ours", classmethod(lambda cls, port=8881: calls.append(port)))
    WindowsSystemProxyHelper._start_session_end_watcher(8881)
    user32 = ctypes.windll.user32
    user32.FindWindowW.restype = ctypes.c_void_p
    hwnd = None
    cls_name = WindowsSystemProxyHelper.session_window_class()
    for _ in range(50):
        hwnd = user32.FindWindowW(cls_name, None)
        if hwnd:
            break
        time.sleep(0.05)
    assert hwnd, "gizli kapanış penceresi oluşmadı"
    user32.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
    user32.SendMessageW(hwnd, 0x0016, 0, 0)  # WM_ENDSESSION, kapanış İPTAL edildi -> dokunma
    assert calls == []
    user32.SendMessageW(hwnd, 0x0016, 1, 0)  # WM_ENDSESSION, oturum gerçekten kapanıyor
    assert calls == [8881]


def test_engine_stderr_is_drained_so_engine_never_blocks():
    """Okunmayan stderr borusu dolunca motor bloklanırdı; 2 MB yazan süreç takılmadan bitmeli."""
    code = "import sys\nfor i in range(20000): sys.stderr.write('x'*100+'\\n')\nsys.stderr.write('SON SATIR\\n')"
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    th, tail = em.start_stderr_drain(proc)
    try:
        proc.wait(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
    th.join(5)
    assert tail and tail[-1] == "SON SATIR"


def test_forwarder_does_not_cache_servfail():
    stub = StubDoH(fail=True)
    fwd = dr.LocalDoHForwarder(stub, port=_free_udp_port())
    fwd.start()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(2.0)
    try:
        for _ in range(2):
            u.sendto(_q("fail2.example"), ("127.0.0.1", fwd.port))
            r = dns.message.from_wire(u.recv(4096))
            assert r.rcode() == dns.rcode.SERVFAIL
    finally:
        fwd.stop()
        u.close()
    assert stub.calls == 2 and len(fwd._wire_cache) == 0


def test_forwarder_reply_keeps_each_clients_txid():
    fwd = dr.LocalDoHForwarder(StubDoH(delay=0.3), port=_free_udp_port())
    fwd.start()
    socks = []
    try:
        for i in range(5):
            u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            u.settimeout(3.0)
            q = dns.message.make_query("same-txid.example", "A")
            q.id = 1000 + i
            u.sendto(q.to_wire(), ("127.0.0.1", fwd.port))
            socks.append((u, q.id))
        for u, qid in socks:
            r = dns.message.from_wire(u.recv(4096))
            assert r.id == qid and r.answer
    finally:
        fwd.stop()
        for u, _ in socks:
            u.close()


# =========================================================================== canlı (CI'da atlanır)
def test_live_forwarder_resolves_through_fragmented_doh():
    fwd = dr.LocalDoHForwarder(dr.DoHResolver(timeout=3.0), port=_free_udp_port())
    fwd.start()
    try:
        for name in ("example.com", "wikipedia.org", "github.com"):
            r = dns.query.udp(dns.message.make_query(name, "A"), "127.0.0.1", port=fwd.port, timeout=8)
            assert r.answer, name
    finally:
        fwd.stop()


# =========================================================================== v1.0.2: kayıplı SYN
def test_upstream_survives_two_lost_syns(proxy, monkeypatch):
    """Sunucuya giden ilk iki SYN kaybolursa Windows üçüncüsünü ~3. saniyede gönderir (0 / 1 / 3 sn).
    Canlıda görüldü (cdn.turkifsahub.com): bağlantı 2,2 sn'de kesilince sağlam strateji 'başarısız' sayılıyor,
    yeniden keşif de düşerse site 10 sn reddediliyordu. Gecikmeli ama kurulan bağlantı açılmalı."""

    hello = mock_client_hello("cdn.example")

    def tls_like(c):
        got = b""
        while len(got) < len(hello):  # MICRO_2B 2'şer bayt yollar: ClientHello'nun tamamını bekle
            d = c.recv(65536)
            if not d:
                return
            got += d
        c.sendall(b"\x16\x03\x03\x00\x02OK")
        c.recv(1)

    srv = TCPServer(tls_like)
    real_open = asyncio.open_connection

    async def lossy_open(*a, **k):
        await asyncio.sleep(3.05)  # iki SYN kaybı
        return await real_open(*a, **k)

    monkeypatch.setattr(nf.asyncio, "open_connection", lossy_open)

    async def main():
        res = await proxy._try_upstream_tls("127.0.0.1", srv.port, hello, STRATEGY_MICRO_2B, timeout=3.5)
        if res is None:
            return None
        res[1].close()
        return res[2]

    first = asyncio.run(main())
    srv.close()
    assert first is not None and first.startswith(b"\x16\x03")
