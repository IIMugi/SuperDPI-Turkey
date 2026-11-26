"""Superonline ve Türkiye ISS'leri için Akıllı Oto-Pilot, Oto-Hostlist Çekirdek ve Hibrit Profiller."""

from __future__ import annotations

import platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List

from superdpi import CONFIG_DIR, GOODBYEDPI_DIR, ZAPRET_DIR

SUPERONLINE_DNSREDIR_443 = [
    "--dns-addr",
    "208.67.222.222",
    "--dns-port",
    "443",
    "--dnsv6-addr",
    "2620:119:35::35",
    "--dnsv6-port",
    "443",
]

SAFE_HOSTS_PATH = CONFIG_DIR / "safe_direct_hosts.txt"
AUTO_BLOCKED_PATH = CONFIG_DIR / "auto_blocked_hosts.txt"


@dataclass(frozen=True)
class CommandSpec:
    executable: Path
    args: List[str]
    cwd: Path


@dataclass(frozen=True)
class DPIProfile:
    id: str
    name: str
    badge: str  # "OTO-PİLOT", "HİBRİT", "ZAPRET", "GOODBYEDPI", "SÜRÜCÜSÜZ"
    description: str
    requires_admin: bool
    needs_clean_dns: bool
    uses_native_proxy: bool = False
    smart_autopilot: bool = False
    priority: int = 100
    build_commands: Callable[[], List[CommandSpec]] = field(default=lambda: [])


def get_goodbyedpi_exe() -> Path:
    arch = "x86_64" if platform.machine().endswith("64") else "x86"
    candidate = GOODBYEDPI_DIR / arch / "goodbyedpi.exe"
    if candidate.exists():
        return candidate
    return GOODBYEDPI_DIR / "x86_64" / "goodbyedpi.exe"


def get_winws_exe() -> Path:
    return ZAPRET_DIR / "winws.exe"


def _ensure_hostlist_files() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not SAFE_HOSTS_PATH.exists():
        SAFE_HOSTS_PATH.write_text("instagram.com\ncdninstagram.com\nfbcdn.net\nyoutube.com\ngoogle.com\n", encoding="utf-8")
    if not AUTO_BLOCKED_PATH.exists():
        AUTO_BLOCKED_PATH.write_text("discord.com\nroblox.com\npornhub.com\nphncdn.com\nwattpad.com\npastebin.com\n", encoding="utf-8")


def _zapret_udp_companion_spec() -> CommandSpec:
    winws = get_winws_exe()
    flt_dir = ZAPRET_DIR / "windivert.filter"
    quic_bin = ZAPRET_DIR / "files" / "quic_initial_www_google_com.bin"

    args: List[str] = [
        f"--wf-raw-part=@{flt_dir / 'windivert_part.discord_media.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.stun.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.quic_initial_ietf.txt'}",
        "--filter-l7=quic",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--dpi-desync=fake",
        "--dpi-desync-repeats=6",
    ]
    if quic_bin.exists():
        args.append(f"--dpi-desync-fake-quic={quic_bin}")
    args.extend(
        [
            "--new",
            "--filter-l7=stun,discord",
            "--dpi-desync=fake",
            "--dpi-desync-repeats=2",
        ]
    )
    return CommandSpec(executable=winws, args=args, cwd=ZAPRET_DIR)


def _build_kernel_smart_autohostlist() -> List[CommandSpec]:
    """Çekirdek Seviyesi Akıllı Oto-Hostlist: Instagram/YouTube vb. güvenli sitelere HİÇ dokunmaz; sadece engelli siteleri otomatik tespit edip açar!"""
    _ensure_hostlist_files()
    winws = get_winws_exe()
    flt_dir = ZAPRET_DIR / "windivert.filter"
    quic_bin = ZAPRET_DIR / "files" / "quic_initial_www_google_com.bin"

    args: List[str] = [
        "--wf-tcp=80,443",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.discord_media.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.stun.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.quic_initial_ietf.txt'}",
        "--filter-tcp=80",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        f"--hostlist-auto={AUTO_BLOCKED_PATH}",
        "--hostlist-auto-fail-threshold=2",
        "--hostlist-auto-retrans-threshold=2",
        "--hostcase",
        "--methodeol",
        "--dpi-desync=multidisorder",
        "--dpi-desync-split-pos=1,host+1,midsld",
        "--new",
        "--filter-tcp=443",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        f"--hostlist-auto={AUTO_BLOCKED_PATH}",
        "--hostlist-auto-fail-threshold=2",
        "--hostlist-auto-retrans-threshold=2",
        "--dpi-desync=multidisorder",
        "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
        "--new",
        "--filter-l7=quic",
        f"--hostlist={AUTO_BLOCKED_PATH}",
        "--dpi-desync=fake",
        "--dpi-desync-repeats=6",
    ]
    if quic_bin.exists():
        args.append(f"--dpi-desync-fake-quic={quic_bin}")
    args.extend(
        [
            "--new",
            "--filter-l7=stun,discord",
            "--dpi-desync=fake",
            "--dpi-desync-repeats=2",
        ]
    )
    return [CommandSpec(executable=winws, args=args, cwd=ZAPRET_DIR)]


def _build_hybrid_autopilot_plus_discord_udp() -> List[CommandSpec]:
    """Tam Hibrit Oto-Pilot: Web sitelerinde Akıllı Oto-Pilot Proxy çalışırken arkada SADECE Discord Ses/STUN UDP filtresi çalışır (Instagram TCP/QUIC'e sıfır müdahale!)."""
    winws = get_winws_exe()
    flt_dir = ZAPRET_DIR / "windivert.filter"
    args: List[str] = [
        f"--wf-raw-part=@{flt_dir / 'windivert_part.discord_media.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.stun.txt'}",
        "--filter-l7=stun,discord",
        "--dpi-desync=fake",
        "--dpi-desync-repeats=2",
    ]
    return [CommandSpec(executable=winws, args=args, cwd=ZAPRET_DIR)]


def _build_hybrid_universal_multidisorder() -> List[CommandSpec]:
    _ensure_hostlist_files()
    winws = get_winws_exe()
    flt_dir = ZAPRET_DIR / "windivert.filter"
    quic_bin = ZAPRET_DIR / "files" / "quic_initial_www_google_com.bin"

    args: List[str] = [
        "--wf-tcp=80,443",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.discord_media.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.stun.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.quic_initial_ietf.txt'}",
        "--filter-tcp=80",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--hostcase",
        "--methodeol",
        "--dpi-desync=multidisorder",
        "--dpi-desync-split-pos=1,host+1,midsld",
        "--new",
        "--filter-tcp=443",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--dpi-desync=multidisorder",
        "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
        "--new",
        "--filter-l7=quic",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--dpi-desync=fake",
        "--dpi-desync-repeats=6",
    ]
    if quic_bin.exists():
        args.append(f"--dpi-desync-fake-quic={quic_bin}")
    args.extend(
        [
            "--new",
            "--filter-l7=stun,discord",
            "--dpi-desync=fake",
            "--dpi-desync-repeats=2",
        ]
    )
    return [CommandSpec(executable=winws, args=args, cwd=ZAPRET_DIR)]


def _build_hybrid_dual_nativefrag() -> List[CommandSpec]:
    _ensure_hostlist_files()
    gdpi = get_goodbyedpi_exe()
    gdpi_spec = CommandSpec(
        executable=gdpi,
        args=[
            "-f",
            "2",
            "-e",
            "2",
            "--native-frag",
            "--reverse-frag",
            "--frag-by-sni",
            "--max-payload",
            "1200",
        ]
        + SUPERONLINE_DNSREDIR_443,
        cwd=gdpi.parent,
    )
    return [gdpi_spec, _zapret_udp_companion_spec()]


def _build_zapret_universal_multisplit() -> List[CommandSpec]:
    _ensure_hostlist_files()
    winws = get_winws_exe()
    flt_dir = ZAPRET_DIR / "windivert.filter"
    args: List[str] = [
        "--wf-tcp=80,443",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.discord_media.txt'}",
        f"--wf-raw-part=@{flt_dir / 'windivert_part.stun.txt'}",
        "--filter-tcp=80",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--hostcase",
        "--dpi-desync=multisplit",
        "--dpi-desync-split-pos=1,host+1,midsld",
        "--new",
        "--filter-tcp=443",
        f"--hostlist-exclude={SAFE_HOSTS_PATH}",
        "--dpi-desync=multisplit",
        "--dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1",
        "--dpi-desync-split-seqovl=1",
        "--new",
        "--filter-l7=stun,discord",
        "--dpi-desync=fake",
        "--dpi-desync-repeats=2",
    ]
    return [CommandSpec(executable=winws, args=args, cwd=ZAPRET_DIR)]


def _build_gdpi(extra_args: List[str]) -> Callable[[], List[CommandSpec]]:
    def _builder() -> List[CommandSpec]:
        gdpi = get_goodbyedpi_exe()
        return [CommandSpec(executable=gdpi, args=list(extra_args), cwd=gdpi.parent)]

    return _builder


PROFILES: List[DPIProfile] = [
    DPIProfile(
        id="smart_autopilot_proxy",
        name="🧠 Akıllı Oto-Pilot (Sadece Engelli Siteleri Otomatik Bulur & Yöntem Seçer)",
        badge="OTO-PİLOT",
        description=(
            "HAYAL ETTİĞİN MOD! Instagram, YouTube, Google ve tüm normal sitelere HİÇ DOKUNMAZ (%100 ham hız). "
            "Açılmayan bir siteye girdiğinde engeli anında algılar, hangi yöntemle (Hızlı Bölme vs 2-Bayt Mikro) "
            "açıldığını kendi bulup hafızaya alır! Yönetici izni ve sürücü bile gerektirmez."
        ),
        requires_admin=False,
        needs_clean_dns=False,
        uses_native_proxy=True,
        smart_autopilot=True,
        priority=1,
    ),
    DPIProfile(
        id="smart_autopilot_plus_voice",
        name="🧠 Akıllı Oto-Pilot Pro + Discord Ses UDP (Web Oto-Pilot + Çekirdek Ses)",
        badge="OTO-PİLOT",
        description=(
            "Web trafiğinde Akıllı Oto-Pilot (Instagram/normal sitelere sıfır müdahale, engelli sitede otomatik yöntem seçimi) "
            "çalışırken, arka planda Zapret YALNIZCA Discord ses paketlerini (UDP) açar!"
        ),
        requires_admin=True,
        needs_clean_dns=False,
        uses_native_proxy=True,
        smart_autopilot=True,
        priority=2,
        build_commands=_build_hybrid_autopilot_plus_discord_udp,
    ),
    DPIProfile(
        id="kernel_smart_autohostlist",
        name="🛡️ Çekirdek Akıllı Oto-Liste (Zapret Auto-Hostlist — Instagram Korumalı)",
        badge="HİBRİT",
        description=(
            "Çekirdek seviyesinde çalışır ama Instagram, YouTube, Bankalar ve normal siteleri dışarıda tutar; "
            "sadece engelli listedeki veya bağlantı hatası veren yeni sitelere otomatik müdahale eder."
        ),
        requires_admin=True,
        needs_clean_dns=True,
        priority=3,
        build_commands=_build_kernel_smart_autohostlist,
    ),
    DPIProfile(
        id="hybrid_universal_multidisorder",
        name="Hibrit Evrensel Sıfır-Hata (Zapret 6-Parça Multidisorder — Sosyal Medya Hariç)",
        badge="HİBRİT",
        description=(
            "Instagram/YouTube hariç tüm trafiğe sahte paketsiz 6-parça ters SNI bölme ve Discord Ses/QUIC uygular."
        ),
        requires_admin=True,
        needs_clean_dns=True,
        priority=4,
        build_commands=_build_hybrid_universal_multidisorder,
    ),
    DPIProfile(
        id="hybrid_dual_nativefrag",
        name="Hibrit Çift Motor Evrensel (GoodbyeDPI Saf Ters-SNI + Zapret Ses/QUIC)",
        badge="HİBRİT",
        description=(
            "GoodbyeDPI saf ters-SNI parçalama (--native-frag --reverse-frag) + Port 443 DNSRedir ile "
            "Zapret UDP ses/QUIC motorunu aynı anda çalıştırır."
        ),
        requires_admin=True,
        needs_clean_dns=False,
        priority=5,
        build_commands=_build_hybrid_dual_nativefrag,
    ),
    DPIProfile(
        id="zapret_universal_multisplit",
        name="Zapret Evrensel Mikro-Bölme (6-Parça Multisplit — Sosyal Medya Hariç)",
        badge="ZAPRET",
        description="Instagram/YouTube gibi siteleri hariç tutarak 6 noktadan düz TCP parçalama uygular.",
        requires_admin=True,
        needs_clean_dns=True,
        priority=6,
        build_commands=_build_zapret_universal_multisplit,
    ),
    DPIProfile(
        id="gdpi_so_nativefrag",
        name="GoodbyeDPI Saf Ters-SNI (Sahte Paketsiz + Port 443 DNS)",
        badge="GOODBYEDPI",
        description="Sadece web siteleri için sıfır sahte paketli saf TCP ters parçalama + OpenDNS Port 443.",
        requires_admin=True,
        needs_clean_dns=False,
        priority=7,
        build_commands=_build_gdpi(
            ["-f", "2", "-e", "2", "--native-frag", "--reverse-frag", "--frag-by-sni", "--max-payload", "1200"]
            + SUPERONLINE_DNSREDIR_443
        ),
    ),
    DPIProfile(
        id="native_anticheat_proxy",
        name="Sürücüsüz Tüm-Trafik Modu (Her Siteyi 2-Bayt Parçalar)",
        badge="SÜRÜCÜSÜZ",
        description="Oto-pilot olmadan tüm siteleri doğrudan 2-bayt mikro parçalama ile açar.",
        requires_admin=False,
        needs_clean_dns=False,
        uses_native_proxy=True,
        smart_autopilot=False,
        priority=8,
    ),
]

PROFILE_MAP = {p.id: p for p in PROFILES}


def get_profile(profile_id: str) -> DPIProfile:
    return PROFILE_MAP.get(profile_id, PROFILES[0])
