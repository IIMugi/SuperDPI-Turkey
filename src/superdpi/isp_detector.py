"""Gizlilik Dostu Otomatik İnternet Servis Sağlayıcısı (İSS) Tanıma Modülü.

Kullanıcının IP adresini hiçbir yere kaydetmeden ve ekranda göstermeden yalnızca
ASN / Organizasyon bilgisinden hangi Türkiye İSS altyapısında olduğunu tespit eder.
"""

from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class ISPInfo:
    display_name: str
    asn: str
    dpi_profile_hint: str


KNOWN_TR_ISPS = [
    (
        ("34984", "superonline", "turkcell"),
        "Turkcell Superonline",
        "Yüksek (Durum Bilgili DPI + Port 1253/DoH Filtresi)",
    ),
    (
        ("9121", "turk telekom", "ttnet", "turktelekom"),
        "Türk Telekom",
        "Orta-Yüksek (SNI + Port 53 DNS Filtresi)",
    ),
    (
        ("12735", "turknet", "turk net"),
        "TurkNet",
        "Düşük (Çoğunlukla DNS Seviyesi Kısıtlama)",
    ),
    (
        ("29455", "turksat", "kablonet", "uydunet"),
        "Türksat Kablonet",
        "Yüksek (SNI + Şeffaf DNS Yakalama)",
    ),
    (
        ("15924", "vodafone"),
        "Vodafone Net",
        "Yüksek (Derin Paket İnceleme)",
    ),
    (
        ("16135", "millenicom", "doping"),
        "Millenicom",
        "Orta (Altyapıya Bağlı DPI)",
    ),
    (
        ("47331", "comnet"),
        "Comnet",
        "Düşük-Orta",
    ),
    (
        ("20978", "netspeed"),
        "Netspeed",
        "Orta (Türk Telekom VAE Altyapısı)",
    ),
]


def classify_isp_text(isp_raw: str, org_raw: str = "", as_raw: str = "") -> ISPInfo:
    """Ham İSS/ASN metnini bilinen Türkiye sağlayıcılarıyla eşleştirir."""
    combined = f"{isp_raw} {org_raw} {as_raw}".lower()
    asn_token = as_raw.split(" ")[0].upper() if as_raw else ""

    for keywords, friendly_name, hint in KNOWN_TR_ISPS:
        if any(kw in combined for kw in keywords):
            return ISPInfo(
                display_name=friendly_name,
                asn=asn_token or "TR",
                dpi_profile_hint=hint,
            )

    clean_name = (org_raw or isp_raw or "Bilinmeyen Sağlayıcı").strip()
    if len(clean_name) > 34:
        clean_name = clean_name[:34] + "..."
    return ISPInfo(
        display_name=clean_name,
        asn=asn_token,
        dpi_profile_hint="Standart Akıllı Oto-Pilot Uyumlu",
    )


def detect_isp(timeout: float = 3.0) -> ISPInfo:
    """IP adresini saklamadan aktif İSS adını ve ASN bilgisini döndürür."""
    # Yalnızca isp, org ve as alanlarını iste (query/IP alanını bile istemiyoruz!)
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get("http://ip-api.com/json/?fields=status,isp,org,as")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    return classify_isp_text(
                        str(data.get("isp", "")),
                        str(data.get("org", "")),
                        str(data.get("as", "")),
                    )
    except Exception:
        pass

    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            resp = client.get("https://ipinfo.io/json")
            if resp.status_code == 200:
                data = resp.json()
                org_field = str(data.get("org", ""))
                parts = org_field.split(" ", 1)
                asn = parts[0] if parts and parts[0].startswith("AS") else ""
                name = parts[1] if len(parts) > 1 else org_field
                return classify_isp_text(name, name, asn)
    except Exception:
        pass

    return ISPInfo(
        display_name="Çevrimdışı / Tespit Edilemedi",
        asn="",
        dpi_profile_hint="Akıllı Oto-Pilot Hazır",
    )
