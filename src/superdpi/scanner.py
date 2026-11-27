"""Superonline Otomatik Strateji Tarayıcı (Auto-Probe / Blockcheck Motoru).

Her strateji profilini sırayla başlatır, engelli hedef sitelere gerçek TLS SNI
el sıkışması + HTTP isteği gönderir, aynı zamanda normal sitelerin (kontrol grubu)
TTL nedeniyle bozulmadığını doğrular ve en yüksek başarı + en düşük gecikmeli
profili otomatik seçer.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

import httpx

from superdpi import is_admin
from superdpi.doh_resolver import DoHResolver, SystemDNSManager
from superdpi.engine_manager import EngineManager
from superdpi.profiles import PROFILES, DPIProfile
from superdpi.settings import CONTROL_DOMAINS


@dataclass
class SiteProbeResult:
    domain: str
    reachable: bool
    latency_ms: float
    detail: str


@dataclass
class ProfileScanResult:
    profile: DPIProfile
    passed_targets: int
    total_targets: int
    control_ok: bool
    avg_latency_ms: float
    site_results: List[SiteProbeResult] = field(default_factory=list)
    skipped_reason: str = ""

    @property
    def success_ratio(self) -> float:
        if not self.control_ok or self.total_targets == 0:
            return 0.0
        return self.passed_targets / self.total_targets


def probe_https_sni(
    domain: str,
    connect_ip: Optional[str] = None,
    proxy_url: Optional[str] = None,
    timeout: float = 3.2,
) -> SiteProbeResult:
    """Hedef alan adına gerçek TLS SNI başlığıyla bağlanıp HTTP yanıt başlığı alarak DPI engelini test eder."""
    t0 = time.perf_counter()

    if proxy_url:
        try:
            with httpx.Client(
                proxy=proxy_url,
                timeout=httpx.Timeout(timeout, connect=min(timeout, 5.5)),
                follow_redirects=False,
                verify=True,
            ) as client:
                resp = client.head(f"https://{domain}/", headers={"User-Agent": "Mozilla/5.0 SuperDPIProbe/1.0"})
                elapsed = (time.perf_counter() - t0) * 1000.0
                return SiteProbeResult(domain=domain, reachable=True, latency_ms=elapsed, detail=f"HTTP {resp.status_code}")
        except Exception as exc:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return SiteProbeResult(domain=domain, reachable=False, latency_ms=elapsed, detail=type(exc).__name__)

    target_addr = connect_ip or domain
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2

    sock: Optional[socket.socket] = None
    ssock: Optional[ssl.SSLSocket] = None
    try:
        sock = socket.create_connection((target_addr, 443), timeout=timeout)
        sock.settimeout(timeout)
        # Kritik: connect_ip doğrudan IP olsa bile server_hostname=domain sayesinde gerçek SNI gönderilir!
        ssock = ctx.wrap_socket(sock, server_hostname=domain)
        req = (
            f"HEAD / HTTP/1.1\r\n"
            f"Host: {domain}\r\n"
            f"User-Agent: Mozilla/5.0 SuperDPIProbe/1.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii", errors="ignore")
        ssock.sendall(req)
        data = ssock.recv(256)
        elapsed = (time.perf_counter() - t0) * 1000.0
        if not data or not data.startswith(b"HTTP/"):
            return SiteProbeResult(domain=domain, reachable=False, latency_ms=elapsed, detail="Boş/Geçersiz yanıt")
        status_line = data.split(b"\r\n", 1)[0].decode("latin-1", errors="ignore")
        return SiteProbeResult(domain=domain, reachable=True, latency_ms=elapsed, detail=status_line)
    except ssl.SSLCertVerificationError as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return SiteProbeResult(
            domain=domain,
            reachable=False,
            latency_ms=elapsed,
            detail=f"Sahte Sertifika / ISS Engeli ({exc.verify_message})",
        )
    except Exception as exc:
        elapsed = (time.perf_counter() - t0) * 1000.0
        return SiteProbeResult(domain=domain, reachable=False, latency_ms=elapsed, detail=type(exc).__name__)
    finally:
        if ssock is not None:
            try:
                ssock.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass


class StrategyScanner:
    """Superonline hattında en hızlı ve eksiksiz çalışan stratejiyi otomatik bulan tarayıcı."""

    def __init__(
        self,
        engine_manager: EngineManager,
        doh: DoHResolver,
        on_log: Optional[Callable[[str], None]] = None,
        on_progress: Optional[Callable[[int, int, str], None]] = None,
    ) -> None:
        self.engine = engine_manager
        self.doh = doh
        self._on_log = on_log
        self._on_progress = on_progress
        self._cancel_event = threading.Event()

    def cancel(self) -> None:
        self._cancel_event.set()

    def _log(self, msg: str) -> None:
        if self._on_log:
            self._on_log(msg)

    def _progress(self, idx: int, total: int, label: str) -> None:
        if self._on_progress:
            self._on_progress(idx, total, label)

    def test_current_connection(
        self, domains: List[str], use_doh_fallback: bool = False, proxy_url: Optional[str] = None
    ) -> List[SiteProbeResult]:
        """Verilen alan adlarını paralel olarak test eder."""
        ip_map: Dict[str, Optional[str]] = {}
        if use_doh_fallback and not proxy_url:
            for d in domains:
                ips = self.doh.resolve_a(d)
                ip_map[d] = ips[0] if ips else None
        else:
            for d in domains:
                ip_map[d] = None

        probe_timeout = 6.5 if proxy_url else 3.2
        results_by_domain: Dict[str, SiteProbeResult] = {}
        with ThreadPoolExecutor(max_workers=min(6, max(1, len(domains)))) as pool:
            futs = {
                pool.submit(probe_https_sni, d, ip_map.get(d), proxy_url, probe_timeout): d
                for d in domains
            }
            for fut in as_completed(futs):
                d = futs[fut]
                results_by_domain[d] = fut.result()

        return [results_by_domain[d] for d in domains]

    def run_auto_scan(
        self,
        target_domains: List[str],
        auto_apply_doh: bool = True,
        stop_on_perfect: bool = True,
    ) -> Tuple[Optional[ProfileScanResult], List[ProfileScanResult]]:
        """Tüm Superonline profillerini test eder, en iyisini seçer ve aktif bırakır."""
        self._cancel_event.clear()
        all_results: List[ProfileScanResult] = []
        admin = is_admin()

        self._log("=== SUPERONLINE OTOMATİK STRATEJİ TARAMASI BAŞLADI ===")
        self.engine.stop_all(unload_driver=True, quiet=True)

        # Adım 1: DNS Zehirlenmesi kontrolü ve gerekirse otomatik DoH etkinleştirme
        dns_check = self.doh.check_dns_hijacking(target_domains[0] if target_domains else "discord.com")
        self._log(f"[DNS Analizi] {dns_check.detail}")

        if dns_check.hijacked and auto_apply_doh and admin:
            self._log("[Otomatik Onarım] Superonline DNS müdahalesi tespit edildi, Windows Şifreli DNS (DoH) uygulanıyor...")
            ok_dns, msg_dns = SystemDNSManager.apply_cloudflare_doh()
            self._log(f"[DoH] {msg_dns}")
            if ok_dns:
                dns_check = self.doh.check_dns_hijacking(target_domains[0] if target_domains else "discord.com")

        ordered_profiles = sorted(PROFILES, key=lambda p: p.priority)
        total = len(ordered_profiles)

        for idx, profile in enumerate(ordered_profiles, start=1):
            if self._cancel_event.is_set():
                self._log("[İPTAL] Tarama kullanıcı tarafından durduruldu.")
                break

            self._progress(idx, total, f"Test ediliyor ({idx}/{total}): {profile.name}")

            if profile.requires_admin and not admin:
                res = ProfileScanResult(
                    profile=profile,
                    passed_targets=0,
                    total_targets=len(target_domains),
                    control_ok=False,
                    avg_latency_ms=9999.0,
                    skipped_reason="Yönetici yetkisi gerekli",
                )
                all_results.append(res)
                self._log(f"[-] Atlandı ({profile.name}): Yönetici yetkisi yok.")
                continue

            # Sürücüsüz proxy modunu tarama sırasında sistem proxy'sine dokunmadan doğrudan porttan test et
            ok_start, start_msg = self.engine.start_profile(
                profile.id, set_system_proxy=False, quiet=True
            )
            if not ok_start:
                res = ProfileScanResult(
                    profile=profile,
                    passed_targets=0,
                    total_targets=len(target_domains),
                    control_ok=False,
                    avg_latency_ms=9999.0,
                    skipped_reason=start_msg,
                )
                all_results.append(res)
                self._log(f"[X] Başlatılamadı ({profile.name}): {start_msg}")
                continue

            # WinDivert filtresinin oturması için kısa bekleme
            time.sleep(0.45)

            proxy_url = "http://127.0.0.1:8881" if profile.uses_native_proxy else None
            # Eğer sistem DNS hala zehirliyse ve profil kendi DNS yönlendirmesini içermiyorsa DoH IP ile SNI testi yap
            use_doh_ip = bool(dns_check.hijacked and profile.needs_clean_dns and not proxy_url)

            # Önce kontrol sitesini (normal internet bozuldu mu?) test et
            ctrl_probes = self.test_current_connection(CONTROL_DOMAINS, use_doh_fallback=False, proxy_url=proxy_url)
            control_ok = all(c.reachable for c in ctrl_probes)

            if not control_ok:
                self._log(f"[!] {profile.name}: Normal internet erişimini bozdu (TTL düşük geldi), elendi.")
                self.engine.stop_all(quiet=True)
                all_results.append(
                    ProfileScanResult(
                        profile=profile,
                        passed_targets=0,
                        total_targets=len(target_domains),
                        control_ok=False,
                        avg_latency_ms=9999.0,
                        skipped_reason="Kontrol sitesi başarısız (TTL uyumsuz)",
                    )
                )
                continue

            site_probes = self.test_current_connection(target_domains, use_doh_fallback=use_doh_ip, proxy_url=proxy_url)
            passed = [s for s in site_probes if s.reachable]
            avg_ms = (
                sum(s.latency_ms for s in passed) / len(passed)
                if passed
                else 9999.0
            )

            scan_item = ProfileScanResult(
                profile=profile,
                passed_targets=len(passed),
                total_targets=len(target_domains),
                control_ok=True,
                avg_latency_ms=round(avg_ms, 1),
                site_results=site_probes,
            )
            all_results.append(scan_item)

            detail_str = ", ".join(
                f"{s.domain}:{'AÇIK' if s.reachable else 'KAPALI'}({int(s.latency_ms)}ms)"
                for s in site_probes
            )
            self._log(
                f"[{len(passed)}/{len(target_domains)}] {profile.name} — Ort: {scan_item.avg_latency_ms} ms | {detail_str}"
            )

            self.engine.stop_all(quiet=True)

            # İlk 2 hibrit/zapret profilinden biri %100 başarı ve <450ms gecikme verdiyse vakit kaybetmeden seç!
            if (
                stop_on_perfect
                and len(passed) == len(target_domains)
                and len(target_domains) > 0
                and idx >= 2
                and avg_ms < 450.0
            ):
                # Halihazırda %100 açan adaylar arasından en hızlısını seçmek için en az 2 üst profil denendiyse bitirebiliriz
                perfects = [r for r in all_results if r.passed_targets == r.total_targets and r.control_ok]
                if len(perfects) >= 2:
                    self._log("[HIZLI EŞLEŞME] İki tam başarılı Superonline profili doğrulandı, en hızlısı seçiliyor...")
                    break

        if self._cancel_event.is_set():
            self.engine.stop_all(quiet=True)
            self._progress(total, total, "Tarama iptal edildi.")
            return None, all_results

        valid = [r for r in all_results if r.control_ok and r.passed_targets > 0]
        if not valid:
            self._progress(total, total, "Tarama tamamlandı — uygun profil bulunamadı.")
            if not admin:
                self._log("[UYARI] Yönetici yetkisi olmadığı için çekirdek motorları (Zapret/GoodbyeDPI) denenemedi!")
            return None, all_results

        # Sıralama: Önce en çok site açan, eşitlikte en düşük gecikme (ms) ve hibrit önceliği
        valid.sort(key=lambda r: (-r.passed_targets, r.avg_latency_ms, r.profile.priority))
        best = valid[0]

        self._log(
            f"=== KAZANAN PROFİL: {best.profile.name} ({best.passed_targets}/{best.total_targets} site, {best.avg_latency_ms} ms) ==="
        )
        if best.profile.needs_clean_dns and dns_check.hijacked and not admin:
            self._log(
                "[NOT] Seçilen profil için tarayıcınızda Güvenli DNS (DoH - Cloudflare 1.1.1.1) açık olmalıdır."
            )

        # Kazanan profili gerçek modda (proxy ise sistem proxy dahil) etkinleştir
        self.engine.start_profile(best.profile.id, set_system_proxy=True, quiet=False)
        self._progress(total, total, f"Aktif: {best.profile.name} ({best.avg_latency_ms} ms)")
        return best, all_results
