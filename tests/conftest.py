"""Tüm testler için ortak koruma: hiçbir test gerçek config/ klasörüne YAZMAZ.

Eski canlı testler (test_superdpi.py) proxy'yi gerçek LearnedDomainStore ile çalıştırıp kullanıcının
config/learned_domains.json ve auto_blocked_hosts.txt dosyalarını değiştiriyordu.
"""

from __future__ import annotations

import pytest

import superdpi.doh_resolver as dr
import superdpi.native_fragmenter as nf


@pytest.fixture(autouse=True)
def _never_write_real_config(tmp_path, monkeypatch):
    monkeypatch.setattr(nf, "LEARNED_DOMAINS_FILE", tmp_path / "learned_domains.json")
    monkeypatch.setattr(nf, "AUTO_BLOCKED_FILE", tmp_path / "auto_blocked_hosts.txt")
    monkeypatch.setattr(nf, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(dr, "DNS_BACKUP_FILE", tmp_path / "dns_backup.json")
    yield
