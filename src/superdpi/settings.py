"""Kalıcı kullanıcı ayarları yöneticisi."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from typing import Dict, List

from superdpi import CONFIG_FILE

DEFAULT_TEST_DOMAINS = [
    "www.roblox.com",
    "www.wattpad.com",
    "discord.com",
    "pastebin.com",
    "newgrounds.com",
]

CONTROL_DOMAINS = [
    "www.cloudflare.com",
    "www.instagram.com",
]


@dataclass
class AppSettings:
    active_profile_id: str = "smart_autopilot_proxy"
    auto_apply_doh: bool = True
    minimize_to_tray: bool = True
    game_guard_enabled: bool = True
    # Açılışta İSS adını göstermek için ipinfo.io'ya HTTPS isteği atılır (IP'niz o servise görünür)
    isp_detect_enabled: bool = True
    custom_domains: List[str] = field(default_factory=list)
    last_scan_summary: str = "Akıllı Oto-Pilot hazır — Başlatmanız yeterli!"
    last_best_latency_ms: float = 0.0
    profile_scores: Dict[str, str] = field(default_factory=dict)

    @property
    def all_test_domains(self) -> List[str]:
        merged: List[str] = []
        for d in DEFAULT_TEST_DOMAINS + self.custom_domains:
            clean = (
                d.strip()
                .lower()
                .replace("https://", "")
                .replace("http://", "")
                .split("/")[0]
                .strip()
            )
            if clean and clean not in merged:
                merged.append(clean)
        return merged

    def save(self) -> None:
        try:
            CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
            tmp = CONFIG_FILE.with_name(CONFIG_FILE.name + ".tmp")
            tmp.write_text(
                json.dumps(asdict(self), indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            os.replace(tmp, CONFIG_FILE)
        except OSError:
            pass

    @classmethod
    def load(cls) -> "AppSettings":
        if not CONFIG_FILE.exists():
            s = cls()
            s.save()
            return s
        try:
            raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return cls()
            allowed = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__ and v is not None}
            s = cls(**allowed)
            if not isinstance(s.custom_domains, list):
                s.custom_domains = []
            if not isinstance(s.profile_scores, dict):
                s.profile_scores = {}
            return s
        except Exception:
            return cls()
