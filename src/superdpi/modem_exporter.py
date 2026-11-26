"""Keenetic (OPKG Entware) ve OpenWrt Modemler İçin Otomatik Yapılandırma Üretici.

Kullanıcının bilgisayarında Akıllı Oto-Pilot'un keşfettiği tüm engelli alan adlarını
ve Superonline/Türkiye için doğrulanmış Sıfır-SSL-Hatalı 'multidisorder' parametrelerini
doğrudan modeme yapıştırılabilir tek komutluk kurulum betiğine dönüştürür!
"""

from __future__ import annotations

from typing import Iterable, List, Set

from superdpi.native_fragmenter import (
    AUTO_BLOCKED_FILE,
    SAFE_HOSTS_FILE,
    STRATEGY_DIRECT,
    LearnedDomainStore,
    get_base_domain,
)

DEFAULT_BLOCKED_SEEDS = [
    "discord.com",
    "discordapp.com",
    "discordapp.net",
    "discord.gg",
    "discord.media",
    "roblox.com",
    "rbxcdn.com",
    "wattpad.com",
    "pastebin.com",
    "imgur.com",
    "newgrounds.com",
]

DEFAULT_SAFE_SEEDS = [
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "facebook.com",
    "whatsapp.com",
    "youtube.com",
    "googlevideo.com",
    "google.com",
    "google.com.tr",
    "gstatic.com",
    "steampowered.com",
    "riotgames.com",
    "netflix.com",
    "trendyol.com",
    "hepsiburada.com",
    "sahibinden.com",
    "turkiye.gov.tr",
]


def collect_export_domains(store: LearnedDomainStore | None = None) -> tuple[List[str], List[str]]:
    """Hem öğrenilen siteleri hem de yapılandırma dosyalarındaki engelli/güvenli alan adlarını birleştirir."""
    blocked: Set[str] = {get_base_domain(d) for d in DEFAULT_BLOCKED_SEEDS}
    safe: Set[str] = {get_base_domain(d) for d in DEFAULT_SAFE_SEEDS}

    if SAFE_HOSTS_FILE.exists():
        for line in SAFE_HOSTS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip().lower()
            if clean and not clean.startswith("#"):
                safe.add(get_base_domain(clean))

    if AUTO_BLOCKED_FILE.exists():
        for line in AUTO_BLOCKED_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            clean = line.strip().lower()
            if clean and not clean.startswith("#"):
                blocked.add(get_base_domain(clean))

    active_store = store or LearnedDomainStore()
    for dom, strat in active_store.summary_dict().items():
        base = get_base_domain(dom)
        if strat == STRATEGY_DIRECT:
            safe.add(base)
            blocked.discard(base)
        else:
            blocked.add(base)
            safe.discard(base)

    return sorted(blocked), sorted(safe)


def generate_keenetic_entware_script(
    blocked_domains: Iterable[str] | None = None,
    safe_domains: Iterable[str] | None = None,
) -> str:
    """Keenetic OPKG (Entware) + Zapret nfqws için tam otomatik Superonline/Türkiye betiği üretir."""
    if blocked_domains is None or safe_domains is None:
        b_list, s_list = collect_export_domains()
    else:
        b_list, s_list = sorted(set(blocked_domains)), sorted(set(safe_domains))

    blocked_txt = "\n".join(b_list)
    safe_txt = "\n".join(s_list)

    return f"""#!/bin/sh
# ==============================================================================
# SuperDPI-Turkey v1.0 — Keenetic (OPKG Entware) Otomatik Kurulum & Ayar Betiği
# Tüm Ev Ağı (Telefon, TV, Konsol, PC) İçin Sıfır-SSL-Hatalı Akıllı Oto-Liste
# ==============================================================================
# ÖN HAZIRLIK (Keenetic Web Arayüzü - 192.168.1.1):
# 1. Yönetim -> Sistem Ayarları -> Bileşen Seçenekleri:
#    [x] Açık Paket Desteği (OPKG)  [x] DNS-over-HTTPS (DoH)  [x] DNS-over-TLS (DoT)
# 2. İnternet -> Ethernet/Fiber Bağlantısı:
#    [x] İSS'den gelen DNSv4 yoksay   [x] İSS'den gelen DNSv6 yoksay
# 3. İnternet Güvenliği -> DNS Yapılandırması -> DoT/DoH Sunucusu Ekle:
#    TLS (DoT): 1.1.1.1 (cloudflare-dns.com) ve 9.9.9.9 (dns.quad9.net)
# ==============================================================================

set -e
echo "[1/4] Entware paket listesi guncelleniyor ve bagimliliklar kuruluyor..."
opkg update
opkg install curl ca-bundle iptables ipset kmod_ndms || true

mkdir -p /opt/zapret/ipset

echo "[2/4] Bilgisayarda kesfedilen engelli siteler aktariliyor ({len(b_list)} alan adi)..."
cat << 'EOF' > /opt/zapret/ipset/zapret-hosts-user.txt
{blocked_txt}
EOF

echo "[3/4] Sosyal medya / banka koruma listesi yaziliyor ({len(s_list)} alan adi)..."
cat << 'EOF' > /opt/zapret/ipset/zapret-hosts-user-exclude.txt
{safe_txt}
EOF

echo "[4/4] Superonline & Turkiye Sifir-SSL-Hatali nfqws parametreleri yaziliyor..."
cat << 'EOF' > /opt/zapret/superdpi_nfqws_opts.conf
# SuperDPI-Turkey Tarafindan Uretilmistir (md5sig icermez -> ERR_SSL_PROTOCOL_ERROR yapmaz!)
NFQWS_ENABLE=1
NFQWS_PORTS_TCP=80,443
NFQWS_PORTS_UDP=443,50000-50099
NFQWS_TCP_PKT_OUT=9
NFQWS_UDP_PKT_OUT=6
NFQWS_OPT="
--filter-tcp=80 --hostlist-exclude=/opt/zapret/ipset/zapret-hosts-user-exclude.txt --hostlist-auto=/opt/zapret/ipset/zapret-hosts-user.txt --hostcase --methodeol --dpi-desync=multidisorder --dpi-desync-split-pos=1,host+1,midsld --new
--filter-tcp=443 --hostlist-exclude=/opt/zapret/ipset/zapret-hosts-user-exclude.txt --hostlist-auto=/opt/zapret/ipset/zapret-hosts-user.txt --dpi-desync=multidisorder --dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1 --new
--filter-udp=443 --hostlist=/opt/zapret/ipset/zapret-hosts-user.txt --dpi-desync=fake --dpi-desync-repeats=6 --new
--filter-udp=50000-50099 --filter-l7=discord,stun --dpi-desync=fake --dpi-desync-repeats=2
"
EOF

if [ -f /opt/zapret/config ]; then
    cp /opt/zapret/config /opt/zapret/config.bak
    echo "Mevcut /opt/zapret/config yedeklendi (/opt/zapret/config.bak)."
fi

if [ -x /opt/etc/init.d/S90zapret ]; then
    /opt/etc/init.d/S90zapret restart
    echo "Basarili! Zapret servisi yeni SuperDPI-Turkey kurallariyla yeniden baslatildi."
else
    echo "Not: Hazir listeler /opt/zapret/ altina yazildi. Zapret henüz kurulu degilse:"
    echo "sh -c \"$(curl -fsSL https://raw.githubusercontent.com/bol-van/zapret/master/install_easy.sh)\""
    echo "komutuyla kurup /opt/zapret/superdpi_nfqws_opts.conf ayarlarini kullanabilirsiniz."
fi
"""


def generate_openwrt_uci_script(
    blocked_domains: Iterable[str] | None = None,
    safe_domains: Iterable[str] | None = None,
) -> str:
    """OpenWrt router'lar için hazır Zapret UCI yapılandırma betiği üretir."""
    if blocked_domains is None or safe_domains is None:
        b_list, s_list = collect_export_domains()
    else:
        b_list, s_list = sorted(set(blocked_domains)), sorted(set(safe_domains))

    blocked_txt = "\n".join(b_list)
    safe_txt = "\n".join(s_list)

    return f"""#!/bin/sh
# ==============================================================================
# SuperDPI-Turkey v1.0 — OpenWrt Router Otomatik Zapret + DoH Yapılandırması
# ==============================================================================

opkg update
opkg install luci-app-zapret zapret https-dns-proxy luci-app-https-dns-proxy

mkdir -p /opt/zapret/ipset
cat << 'EOF' > /opt/zapret/ipset/zapret-hosts-user.txt
{blocked_txt}
EOF

cat << 'EOF' > /opt/zapret/ipset/zapret-hosts-user-exclude.txt
{safe_txt}
EOF

uci set zapret.config.run_on_boot='1'
uci set zapret.config.NFQWS_PORTS_TCP='80,443'
uci set zapret.config.NFQWS_PORTS_UDP='443,50000-50099'
uci set zapret.config.NFQWS_OPT="--filter-tcp=80 --hostlist-exclude=/opt/zapret/ipset/zapret-hosts-user-exclude.txt --hostlist-auto=/opt/zapret/ipset/zapret-hosts-user.txt --hostcase --dpi-desync=multidisorder --dpi-desync-split-pos=1,host+1,midsld --new --filter-tcp=443 --hostlist-exclude=/opt/zapret/ipset/zapret-hosts-user-exclude.txt --hostlist-auto=/opt/zapret/ipset/zapret-hosts-user.txt --dpi-desync=multidisorder --dpi-desync-split-pos=1,sniext+1,host+1,sld+1,midsld,endsld-1 --new --filter-udp=50000-50099 --filter-l7=discord,stun --dpi-desync=fake"
uci commit zapret

/etc/init.d/https-dns-proxy enable && /etc/init.d/https-dns-proxy restart
/etc/init.d/zapret enable && /etc/init.d/zapret restart
echo "OpenWrt üzerinde SuperDPI-Turkey aktif edildi!"
"""
