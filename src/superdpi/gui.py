"""SuperDPI-Turkey v1.0 — Modern Masaüstü Arayüzü.

Özellikler:
- Akıllı Oto-Pilot Öğrenilen Siteler Tablosu (Canlı izleme + elle kural değiştirme)
- Gizlilik Dostu Otomatik İSS Rozeti (Superonline, Türk Telekom, Kablonet, TurkNet vb.)
- Keenetic (OPKG Entware) & OpenWrt Tek Tıkla Modem Kod Üreticisi
- Anti-Cheat Oyun Koruması (Game Guard — Valorant/Faceit açıldığında otomatik sürücüsüz mod)
- Sistem Tepsisi (Tray) & Windows Başlangıç Görevi
"""

from __future__ import annotations

import queue
import threading
import time
from tkinter import filedialog
from typing import Callable, Dict, List, Optional

import customtkinter as ctk

from superdpi import APP_NAME, APP_VERSION, is_admin
from superdpi.doh_resolver import DoHResolver, SystemDNSManager
from superdpi.engine_manager import EngineManager
from superdpi.game_guard import GameGuardMonitor
from superdpi.isp_detector import ISPInfo, detect_isp
from superdpi.modem_exporter import generate_keenetic_entware_script, generate_openwrt_uci_script
from superdpi.native_fragmenter import (
    STRATEGY_DIRECT,
    STRATEGY_MICRO_2B,
    STRATEGY_SPLIT_FAST,
    LearnedDomainStore,
)
from superdpi.profiles import PROFILES, DPIProfile, get_profile
from superdpi.scanner import SiteProbeResult, StrategyScanner
from superdpi.settings import DEFAULT_TEST_DOMAINS, AppSettings
from superdpi.tray_icon import TrayController

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

BADGE_COLORS: Dict[str, str] = {
    "OTO-PİLOT": "#EC4899",  # Fuşya
    "HİBRİT": "#8B5CF6",     # Mor
    "ZAPRET": "#0EA5E9",     # Mavi
    "GOODBYEDPI": "#F59E0B", # Kehribar
    "SÜRÜCÜSÜZ": "#10B981",  # Zümrüt
}

STRATEGY_LABELS: Dict[str, tuple[str, str]] = {
    STRATEGY_DIRECT: ("🟢 NORMAL (Dokunulmadı)", "#059669"),
    STRATEGY_SPLIT_FAST: ("⚡ HIZLI SNI BÖLME", "#0284C7"),
    STRATEGY_MICRO_2B: ("🔥 2-BAYT MİKRO AŞIM", "#7C3AED"),
}


class SuperDPIApp(ctk.CTk):
    """SuperDPI-Turkey v1.0 ana masaüstü yönetim penceresi."""

    def __init__(self, start_minimized: bool = False, autostart_connect: bool = False) -> None:
        super().__init__()

        self.title(f"{APP_NAME} v{APP_VERSION} — Akıllı Oto-Pilot DPI & DoH Çözücü")
        self.geometry("980x720")
        self.minsize(880, 640)
        self.configure(fg_color="#0B1120")

        self._ui_queue: "queue.Queue[Callable[[], None]]" = queue.Queue()
        self._destroyed = False
        self._quitting = False
        self._engine_busy = False
        self.settings = AppSettings.load()
        self.doh = DoHResolver(timeout=3.0)
        self.engine = EngineManager(on_log=self._on_engine_log)
        self._disk_store = LearnedDomainStore()
        self._scanner: Optional[StrategyScanner] = None
        self._is_scanning = False

        self.tray = TrayController(
            on_show=lambda: self._post_ui(self._restore_from_tray),
            on_toggle=lambda: self._post_ui(self._on_toggle_clicked),
            on_scan=lambda: self._post_ui(self._on_scan_clicked),
            on_quit=lambda: self._post_ui(self._quit_completely),
        )
        self.tray.start()

        self.game_guard = GameGuardMonitor(
            is_enabled_fn=lambda: self.settings.game_guard_enabled,
            on_game_detected=lambda game: self._post_ui(lambda: self._handle_game_detected(game)),
        )
        self.game_guard.start()

        self._profile_cards: Dict[str, ctk.CTkFrame] = {}
        self._profile_score_labels: Dict[str, ctk.CTkLabel] = {}
        self._site_pills_frame: Optional[ctk.CTkFrame] = None
        self._learned_scroll: Optional[ctk.CTkScrollableFrame] = None
        self._learned_rows: Dict[str, tuple[ctk.CTkFrame, ctk.CTkLabel, str]] = {}
        self._learned_empty_lbl: Optional[ctk.CTkLabel] = None
        self._learned_debounce_pending = False
        self._last_banner_state: Optional[tuple[bool, str]] = None

        self._build_layout()
        self.protocol("WM_DELETE_WINDOW", self._on_close_window)
        self.after(80, self._drain_ui_queue)
        self.after(2000, self._periodic_health_check)

        ok_eng, msg_eng = self.engine.engines_installed()
        self._append_log(f"[Sistem] {msg_eng}")
        self._detect_isp_async()
        self._check_startup_state_async()

        if start_minimized:
            self.withdraw()
        if autostart_connect:
            self.after(400, self._on_toggle_clicked)

    # ------------------------------------------------------------------
    # Yardımcı Kuyruk & Mağaza Erişimi
    # ------------------------------------------------------------------
    def _current_store(self) -> LearnedDomainStore:
        live = self.engine.active_learned_store
        if live is not None:
            return live
        self._disk_store = LearnedDomainStore()
        return self._disk_store

    def _post_ui(self, fn: Callable[[], None]) -> None:
        self._ui_queue.put(fn)

    def _run_bg(self, work: Callable[[], object], done: Optional[Callable[[object], None]] = None) -> None:
        """Bloklayıcı işi (alt süreç, kilit, ağ, thread join) ana iş parçacığından uzakta çalıştırır."""

        def _worker() -> None:
            try:
                result = work()
            except Exception as exc:  # arayüz asla çökmesin
                result = exc
                self._on_engine_log(f"[HATA] {exc}")
            if done is not None:
                self._post_ui(lambda: done(result))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_engine_log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        self._post_ui(lambda: self._append_log(f"[{ts}] {msg}"))
        if "[Oto-Pilot]" in msg:
            self._post_ui(self._schedule_learned_refresh)

    def _schedule_learned_refresh(self) -> None:
        if self._learned_debounce_pending:
            return
        self._learned_debounce_pending = True

        def _fire() -> None:
            self._learned_debounce_pending = False
            self._render_learned_table()

        self.after(650, _fire)

    def _drain_ui_queue(self) -> None:
        try:
            while not self._destroyed:
                fn = self._ui_queue.get_nowait()
                fn()
        except queue.Empty:
            pass
        if not self._destroyed:
            self.after(80, self._drain_ui_queue)

    def _periodic_health_check(self) -> None:
        if not self._is_scanning:
            self._refresh_status_banner()
        self.after(2000, self._periodic_health_check)

    def _check_startup_state_async(self) -> None:
        """Açılış denetimleri (alt süreç / PowerShell içerir) arka planda: oto-başlatma durumu + DNS kurtarma."""

        def _work() -> tuple:
            installed = EngineManager.is_autostart_installed()
            unsafe = EngineManager.unsafe_elevated_task_present()
            dns_msg = SystemDNSManager.recover_after_crash()
            return installed, unsafe, dns_msg

        def _done(res: object) -> None:
            if not isinstance(res, tuple):
                return
            installed, unsafe, dns_msg = res
            self.autostart_var.set(bool(installed))
            if unsafe:
                self._append_log(
                    "[Güvenlik] Eski sürümün kurduğu yüksek yetkili başlangıç görevi, yazılabilir bir klasördeki "
                    "exe'yi yönetici olarak çalıştırıyor. 'Windows Açılışında Otomatik Başlat' kutusunu kapatıp "
                    "açarak güvenli yönteme geçin."
                )
            if dns_msg:
                self._append_log(f"[DNS] {dns_msg}")

        self._run_bg(_work, _done)

    def _detect_isp_async(self) -> None:
        if not self.settings.isp_detect_enabled:
            self.isp_badge.configure(text="🌐 İSS algılama kapalı")
            return

        def _worker() -> None:
            info: ISPInfo = detect_isp(timeout=3.0)
            asn_part = f" ({info.asn})" if info.asn else ""
            badge_txt = f"🌐 {info.display_name}{asn_part}"
            self._post_ui(lambda: self.isp_badge.configure(text=badge_txt))
            self._on_engine_log(f"[İSS Algılandı] {info.display_name} — Filtre Profili: {info.dpi_profile_hint}")

        threading.Thread(target=_worker, name="SuperDPI-ISPDetect", daemon=True).start()

    def _handle_game_detected(self, game_name: str) -> None:
        active = self.engine.active_profile
        if active is not None and active.requires_admin:
            self._append_log(
                f"[🎮 Oyun Koruması] '{game_name}' algılandı! Anti-cheat çakışmasını önlemek için "
                "WinDivert sürücüsü kapatılıp Sürücüsüz 'Akıllı Oto-Pilot' moduna geçiliyor..."
            )
            self.settings.active_profile_id = "smart_autopilot_proxy"
            self.settings.save()
            self._highlight_selected_profile_card()
            # sc stop / taskkill alt süreçleri + motor bekleme ana iş parçacığında DEĞİL
            self._engine_busy = True
            self._run_bg(
                lambda: self.engine.stop_all(unload_driver=True, quiet=True),
                lambda _r: self._start_selected_profile(),
            )

    # ------------------------------------------------------------------
    # Arayüz İnşası
    # ------------------------------------------------------------------
    def _build_layout(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # 1. Üst Başlık, İSS Rozeti ve Yetki Çubuğu
        top_bar = ctk.CTkFrame(self, fg_color="#111827", corner_radius=12)
        top_bar.grid(row=0, column=0, padx=18, pady=(14, 8), sticky="ew")
        top_bar.grid_columnconfigure(1, weight=1)

        title_lbl = ctk.CTkLabel(
            top_bar,
            text=f"⚡ {APP_NAME}",
            font=ctk.CTkFont(size=21, weight="bold"),
            text_color="#F8FAFC",
        )
        title_lbl.grid(row=0, column=0, padx=(16, 10), pady=10, sticky="w")

        self.isp_badge = ctk.CTkLabel(
            top_bar,
            text="🌐 İSS Algılanıyor...",
            fg_color="#1E293B",
            text_color="#38BDF8",
            corner_radius=8,
            padx=12,
            pady=4,
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.isp_badge.grid(row=0, column=1, padx=6, pady=10, sticky="w")

        if is_admin():
            admin_badge = ctk.CTkLabel(
                top_bar,
                text="🛡️ Yönetici Aktif",
                fg_color="#065F46",
                text_color="#D1FAE5",
                corner_radius=8,
                padx=12,
                pady=4,
                font=ctk.CTkFont(size=12, weight="bold"),
            )
            admin_badge.grid(row=0, column=2, padx=14, pady=10, sticky="e")
        else:
            elevate_btn = ctk.CTkButton(
                top_bar,
                text="🛡️ Yönetici Olarak Yeniden Başlat (Ses/Çekirdek İçin)",
                fg_color="#D97706",
                hover_color="#B45309",
                text_color="#FFFFFF",
                height=32,
                corner_radius=8,
                font=ctk.CTkFont(size=12, weight="bold"),
                command=self._on_elevate_clicked,
            )
            elevate_btn.grid(row=0, column=2, padx=14, pady=10, sticky="e")

        # 2. Ana Durum & Hızlı Kontrol Kartı
        hero = ctk.CTkFrame(self, fg_color="#1E293B", corner_radius=14, border_width=1, border_color="#334155")
        hero.grid(row=1, column=0, padx=18, pady=6, sticky="ew")
        hero.grid_columnconfigure(0, weight=1)

        status_row = ctk.CTkFrame(hero, fg_color="transparent")
        status_row.grid(row=0, column=0, padx=18, pady=(12, 4), sticky="ew")
        status_row.grid_columnconfigure(1, weight=1)

        self.status_dot = ctk.CTkLabel(
            status_row,
            text="● DEVRE DIŞI",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#94A3B8",
        )
        self.status_dot.grid(row=0, column=0, sticky="w")

        self.active_profile_lbl = ctk.CTkLabel(
            status_row,
            text=f"Mod: {get_profile(self.settings.active_profile_id).name}",
            font=ctk.CTkFont(size=13),
            text_color="#CBD5E1",
        )
        self.active_profile_lbl.grid(row=0, column=1, padx=16, sticky="w")

        self.scan_summary_lbl = ctk.CTkLabel(
            status_row,
            text=self.settings.last_scan_summary,
            font=ctk.CTkFont(size=12),
            text_color="#38BDF8",
        )
        self.scan_summary_lbl.grid(row=0, column=2, sticky="e")

        self.progress_bar = ctk.CTkProgressBar(hero, height=7, progress_color="#EC4899")
        self.progress_bar.grid(row=1, column=0, padx=18, pady=(2, 8), sticky="ew")
        self.progress_bar.set(0.0)

        btn_row = ctk.CTkFrame(hero, fg_color="transparent")
        btn_row.grid(row=2, column=0, padx=18, pady=(2, 12), sticky="ew")
        btn_row.grid_columnconfigure((0, 1, 2), weight=1)

        self.toggle_btn = ctk.CTkButton(
            btn_row,
            text="▶ BAŞLAT (AKILLI OTO-PİLOT)",
            height=42,
            corner_radius=10,
            fg_color="#10B981",
            hover_color="#059669",
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._on_toggle_clicked,
        )
        self.toggle_btn.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        self.scan_btn = ctk.CTkButton(
            btn_row,
            text="⚡ TÜM MOTORLARI TARA (İSTEĞE BAĞLI)",
            height=42,
            corner_radius=10,
            fg_color="#6366F1",
            hover_color="#4F46E5",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_scan_clicked,
        )
        self.scan_btn.grid(row=0, column=1, padx=8, sticky="ew")

        self.quick_test_btn = ctk.CTkButton(
            btn_row,
            text="🔍 SİTELERİ TEST ET",
            height=42,
            corner_radius=10,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(size=13, weight="bold"),
            command=self._on_quick_test_clicked,
        )
        self.quick_test_btn.grid(row=0, column=2, padx=(8, 0), sticky="ew")

        # 3. 5 Sekmeli Ana Gövde
        self.tabs = ctk.CTkTabview(
            self,
            fg_color="#111827",
            segmented_button_fg_color="#1E293B",
            segmented_button_selected_color="#4F46E5",
            corner_radius=12,
        )
        self.tabs.grid(row=2, column=0, padx=18, pady=(4, 16), sticky="nsew")

        tab_learned = self.tabs.add("🧠 Öğrenilen Siteler")
        tab_profiles = self.tabs.add("⚙️ Motor & Stratejiler")
        tab_dns = self.tabs.add("🔐 DNS & Test")
        tab_modem = self.tabs.add("📡 Keenetic / Modem Aktar")
        tab_system = self.tabs.add("🛡️ Sistem & Oyun Koruması")

        self._build_learned_tab(tab_learned)
        self._build_profiles_tab(tab_profiles)
        self._build_dns_tab(tab_dns)
        self._build_modem_tab(tab_modem)
        self._build_system_tab(tab_system)

    # ------------------------------------------------------------------
    # Sekme 1: Öğrenilen Siteler Tablosu
    # ------------------------------------------------------------------
    def _build_learned_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)

        header_row = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=10)
        header_row.grid(row=0, column=0, padx=10, pady=(6, 6), sticky="ew")
        header_row.grid_columnconfigure(0, weight=1)

        self.learned_stats_lbl = ctk.CTkLabel(
            header_row,
            text="Akıllı Oto-Pilot Hafızası: Yükleniyor...",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#F8FAFC",
        )
        self.learned_stats_lbl.grid(row=0, column=0, padx=14, pady=10, sticky="w")

        ctk.CTkButton(
            header_row,
            text="🔄 Yenile",
            width=84,
            height=30,
            fg_color="#334155",
            hover_color="#475569",
            command=self._render_learned_table,
        ).grid(row=0, column=1, padx=6, pady=8)

        ctk.CTkButton(
            header_row,
            text="🧹 Hafızayı Sıfırla",
            width=126,
            height=30,
            fg_color="#7F1D1D",
            hover_color="#991B1B",
            command=self._on_clear_learned,
        ).grid(row=0, column=2, padx=(4, 12), pady=8)

        # Manuel kural ekleme / değiştirme satırı
        rule_bar = ctk.CTkFrame(parent, fg_color="transparent")
        rule_bar.grid(row=1, column=0, padx=10, pady=(0, 6), sticky="ew")
        rule_bar.grid_columnconfigure(0, weight=1)

        self.rule_domain_entry = ctk.CTkEntry(
            rule_bar,
            placeholder_text="Alan adı ekle veya kural değiştir (örn: siteadi.com)",
            height=34,
        )
        self.rule_domain_entry.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        self.rule_strategy_menu = ctk.CTkOptionMenu(
            rule_bar,
            values=["2-Bayt Mikro Aşım (MICRO_2B)", "Hızlı SNI Bölme (SPLIT_FAST)", "Normal Geçir (DIRECT)"],
            width=230,
            height=34,
            fg_color="#334155",
            button_color="#4F46E5",
        )
        self.rule_strategy_menu.grid(row=0, column=1, padx=(0, 8))

        ctk.CTkButton(
            rule_bar,
            text="+ Kural Kaydet",
            width=120,
            height=34,
            fg_color="#EC4899",
            hover_color="#DB2777",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_add_manual_rule,
        ).grid(row=0, column=2)

        self._learned_scroll = ctk.CTkScrollableFrame(parent, fg_color="#0F172A", corner_radius=10)
        self._learned_scroll.grid(row=2, column=0, padx=10, pady=(0, 8), sticky="nsew")
        self._learned_scroll.grid_columnconfigure(0, weight=1)

        self._render_learned_table()

    def _render_learned_table(self) -> None:
        if self._learned_scroll is None:
            return

        routes = self._current_store().summary_dict()
        n_direct = sum(1 for v in routes.values() if v == STRATEGY_DIRECT)
        n_fast = sum(1 for v in routes.values() if v == STRATEGY_SPLIT_FAST)
        n_micro = sum(1 for v in routes.values() if v == STRATEGY_MICRO_2B)
        self.learned_stats_lbl.configure(
            text=(
                f"Toplam Öğrenilen Site: {len(routes)}   |   "
                f"🟢 Normal: {n_direct}   |   ⚡ Hızlı Bölme: {n_fast}   |   🔥 2-Bayt Mikro: {n_micro}"
            )
        )

        # Silinmiş satırları temizle (tüm tabloyu yıkmadan artımlı güncelleme -> %0 arayüz takılması!)
        for existing_dom in list(self._learned_rows.keys()):
            if existing_dom not in routes:
                row_frame, _badge, _old_s = self._learned_rows.pop(existing_dom)
                row_frame.destroy()

        if not routes:
            if self._learned_empty_lbl is None:
                self._learned_empty_lbl = ctk.CTkLabel(
                    self._learned_scroll,
                    text=(
                        "Henüz öğrenilen site kaydı yok.\n"
                        "'Başlat' butonuna basıp tarayıcıda sitelere girdikçe Oto-Pilot hangi sitenin normal, "
                        "hangisinin engelli olduğunu burada canlı listeler."
                    ),
                    font=ctk.CTkFont(size=12),
                    text_color="#94A3B8",
                    justify="center",
                )
                self._learned_empty_lbl.grid(row=0, column=0, padx=20, pady=36)
            return

        if self._learned_empty_lbl is not None:
            self._learned_empty_lbl.destroy()
            self._learned_empty_lbl = None

        sorted_items = sorted(routes.items(), key=lambda kv: (kv[1] == STRATEGY_DIRECT, kv[0]))
        for idx, (dom, strat) in enumerate(sorted_items):
            lbl_txt, lbl_col = STRATEGY_LABELS.get(strat, (strat, "#64748B"))
            cached = self._learned_rows.get(dom)
            if cached is not None:
                row, badge_lbl, old_strat = cached
                if old_strat != strat:
                    badge_lbl.configure(text=lbl_txt, fg_color=lbl_col)
                    self._learned_rows[dom] = (row, badge_lbl, strat)
                row.grid(row=idx, column=0, padx=6, pady=4, sticky="ew")
                continue

            row = ctk.CTkFrame(self._learned_scroll, fg_color="#1E293B", corner_radius=8)
            row.grid(row=idx, column=0, padx=6, pady=4, sticky="ew")
            row.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                row,
                text=dom,
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color="#F1F5F9",
            ).grid(row=0, column=0, padx=12, pady=7, sticky="w")

            badge_lbl = ctk.CTkLabel(
                row,
                text=lbl_txt,
                fg_color=lbl_col,
                text_color="#FFFFFF",
                corner_radius=6,
                padx=10,
                pady=3,
                font=ctk.CTkFont(size=11, weight="bold"),
            )
            badge_lbl.grid(row=0, column=1, padx=8, pady=7)

            ctk.CTkButton(
                row,
                text="Normal",
                width=58,
                height=26,
                fg_color="#334155",
                hover_color="#059669",
                font=ctk.CTkFont(size=11),
                command=lambda d=dom: self._override_domain_rule(d, STRATEGY_DIRECT),
            ).grid(row=0, column=2, padx=2, pady=7)

            ctk.CTkButton(
                row,
                text="Hızlı",
                width=50,
                height=26,
                fg_color="#334155",
                hover_color="#0284C7",
                font=ctk.CTkFont(size=11),
                command=lambda d=dom: self._override_domain_rule(d, STRATEGY_SPLIT_FAST),
            ).grid(row=0, column=3, padx=2, pady=7)

            ctk.CTkButton(
                row,
                text="2B-Mikro",
                width=68,
                height=26,
                fg_color="#334155",
                hover_color="#7C3AED",
                font=ctk.CTkFont(size=11),
                command=lambda d=dom: self._override_domain_rule(d, STRATEGY_MICRO_2B),
            ).grid(row=0, column=4, padx=2, pady=7)

            ctk.CTkButton(
                row,
                text="Sil",
                width=42,
                height=26,
                fg_color="#475569",
                hover_color="#DC2626",
                font=ctk.CTkFont(size=11),
                command=lambda d=dom: self._delete_domain_rule(d),
            ).grid(row=0, column=5, padx=(2, 10), pady=7)

            self._learned_rows[dom] = (row, badge_lbl, strat)

    def _on_add_manual_rule(self) -> None:
        raw = self.rule_domain_entry.get().strip().lower()
        clean = raw.replace("https://", "").replace("http://", "").split("/")[0].strip()
        if not clean or "." not in clean:
            return
        sel = self.rule_strategy_menu.get()
        if "SPLIT_FAST" in sel:
            strat = STRATEGY_SPLIT_FAST
        elif "DIRECT" in sel:
            strat = STRATEGY_DIRECT
        else:
            strat = STRATEGY_MICRO_2B

        self._override_domain_rule(clean, strat)
        self.rule_domain_entry.delete(0, "end")

    def _override_domain_rule(self, domain: str, strategy: str) -> None:
        store = self._current_store()
        store.record_strategy(domain, strategy)
        self._render_learned_table()
        self._refresh_modem_script_preview()

    def _delete_domain_rule(self, domain: str) -> None:
        store = self._current_store()
        store.delete_domain(domain)
        self._render_learned_table()
        self._refresh_modem_script_preview()

    def _on_clear_learned(self) -> None:
        self._current_store().clear_all()
        self._render_learned_table()
        self._refresh_modem_script_preview()

    # ------------------------------------------------------------------
    # Sekme 2: Motor & Stratejiler
    # ------------------------------------------------------------------
    def _build_profiles_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)

        hint = ctk.CTkLabel(
            parent,
            text=(
                "Günlük kullanım için 1. sıradaki 'Akıllı Oto-Pilot' (veya Discord masaüstü ses odaları için 2. sıradaki 'Oto-Pilot Pro + Ses') "
                "yeterlidir; tarama yapmanıza gerek kalmadan siteye özel yöntem seçer."
            ),
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=860,
            justify="left",
        )
        hint.grid(row=0, column=0, padx=12, pady=(6, 8), sticky="w")

        scroll = ctk.CTkScrollableFrame(parent, fg_color="#0F172A", corner_radius=10)
        scroll.grid(row=1, column=0, padx=10, pady=(0, 8), sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)

        for idx, prof in enumerate(PROFILES):
            self._create_profile_row(scroll, idx, prof)

        self._highlight_selected_profile_card()

    def _create_profile_row(self, parent: ctk.CTkScrollableFrame, row_idx: int, prof: DPIProfile) -> None:
        card = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=10, border_width=1, border_color="#334155")
        card.grid(row=row_idx, column=0, padx=8, pady=5, sticky="ew")
        card.grid_columnconfigure(1, weight=1)

        badge_color = BADGE_COLORS.get(prof.badge, "#64748B")
        badge = ctk.CTkLabel(
            card,
            text=prof.badge,
            fg_color=badge_color,
            text_color="#FFFFFF",
            corner_radius=6,
            width=96,
            height=26,
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        badge.grid(row=0, column=0, rowspan=2, padx=12, pady=10, sticky="ns")

        ctk.CTkLabel(
            card,
            text=prof.name,
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#F1F5F9",
            anchor="w",
        ).grid(row=0, column=1, padx=4, pady=(8, 0), sticky="ew")

        ctk.CTkLabel(
            card,
            text=prof.description,
            font=ctk.CTkFont(size=11),
            text_color="#94A3B8",
            anchor="w",
            wraplength=580,
            justify="left",
        ).grid(row=1, column=1, padx=4, pady=(0, 8), sticky="ew")

        saved_score = self.settings.profile_scores.get(prof.id, "")
        score_lbl = ctk.CTkLabel(
            card,
            text=saved_score,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#34D399",
        )
        score_lbl.grid(row=0, column=2, rowspan=2, padx=8)

        ctk.CTkButton(
            card,
            text="Seç",
            width=74,
            height=30,
            corner_radius=8,
            fg_color="#334155",
            hover_color="#4F46E5",
            command=lambda pid=prof.id: self._select_profile(pid, auto_restart=True),
        ).grid(row=0, column=3, rowspan=2, padx=12, pady=10)

        self._profile_cards[prof.id] = card
        self._profile_score_labels[prof.id] = score_lbl

    # ------------------------------------------------------------------
    # Sekme 3: Şifreli DNS & Siteler
    # ------------------------------------------------------------------
    def _build_dns_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure((0, 1), weight=1)
        parent.grid_rowconfigure(1, weight=1)

        dns_card = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=12)
        dns_card.grid(row=0, column=0, rowspan=2, padx=(10, 6), pady=10, sticky="nsew")
        dns_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            dns_card,
            text="🔐 Parçalı-TLS DoH Kalkanı",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#F8FAFC",
        ).grid(row=0, column=0, padx=16, pady=(14, 6), sticky="w")

        ctk.CTkLabel(
            dns_card,
            text=(
                "Akıllı Oto-Pilot kendi içinde zaten gömülü Parçalı-TLS Cloudflare DoH kullanır (ek ayara gerek yoktur). "
                "Ancak çekirdek Zapret modları için sistem genelinde DNS kalkanını buradan yönetebilirsiniz."
            ),
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=390,
            justify="left",
        ).grid(row=1, column=0, padx=16, pady=4, sticky="w")

        self.dns_status_lbl = ctk.CTkLabel(
            dns_card,
            text="Durum: Hazır.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#38BDF8",
            wraplength=390,
            justify="left",
        )
        self.dns_status_lbl.grid(row=2, column=0, padx=16, pady=10, sticky="w")

        ctk.CTkButton(
            dns_card,
            text="🔎 İSS DNS Zehirlenmesi Kontrol Et",
            fg_color="#0284C7",
            hover_color="#0369A1",
            height=36,
            command=self._on_check_dns_clicked,
        ).grid(row=3, column=0, padx=16, pady=5, sticky="ew")

        ctk.CTkButton(
            dns_card,
            text="⚡ Sistem Parçalı-DoH Kalkanı Uygula",
            fg_color="#10B981",
            hover_color="#059669",
            height=36,
            command=self._on_apply_doh_clicked,
        ).grid(row=4, column=0, padx=16, pady=5, sticky="ew")

        ctk.CTkButton(
            dns_card,
            text="↩ Varsayılan (Otomatik DHCP) DNS'e Dön",
            fg_color="#475569",
            hover_color="#334155",
            height=34,
            command=self._on_restore_dns_clicked,
        ).grid(row=5, column=0, padx=16, pady=5, sticky="ew")

        self.auto_doh_var = ctk.BooleanVar(value=self.settings.auto_apply_doh)
        ctk.CTkCheckBox(
            dns_card,
            text="Çekirdek taramasında DNS engeli varsa DoH aç",
            variable=self.auto_doh_var,
            command=self._save_checkbox_prefs,
            font=ctk.CTkFont(size=12),
        ).grid(row=6, column=0, padx=16, pady=(12, 14), sticky="w")

        sites_card = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=12)
        sites_card.grid(row=0, column=1, rowspan=2, padx=(6, 10), pady=10, sticky="nsew")
        sites_card.grid_columnconfigure(0, weight=1)
        sites_card.grid_rowconfigure(3, weight=1)

        ctk.CTkLabel(
            sites_card,
            text="🌐 Hızlı Test Hedefleri",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#F8FAFC",
        ).grid(row=0, column=0, padx=16, pady=(14, 4), sticky="w")

        ctk.CTkLabel(
            sites_card,
            text="Test listesine özel site ekleyip 'Siteleri Test Et' butonuyla anlık erişimi doğrulayabilirsin:",
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=390,
            justify="left",
        ).grid(row=1, column=0, padx=16, pady=(0, 6), sticky="w")

        add_row = ctk.CTkFrame(sites_card, fg_color="transparent")
        add_row.grid(row=2, column=0, padx=16, pady=4, sticky="ew")
        add_row.grid_columnconfigure(0, weight=1)

        self.domain_entry = ctk.CTkEntry(
            add_row,
            placeholder_text="örn: newgrounds.com",
            height=34,
        )
        self.domain_entry.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        ctk.CTkButton(
            add_row,
            text="+ Ekle",
            width=76,
            height=34,
            fg_color="#4F46E5",
            command=self._on_add_domain,
        ).grid(row=0, column=1)

        self._site_pills_frame = ctk.CTkScrollableFrame(sites_card, fg_color="#0F172A", corner_radius=8)
        self._site_pills_frame.grid(row=3, column=0, padx=16, pady=(8, 14), sticky="nsew")
        self._site_pills_frame.grid_columnconfigure(0, weight=1)

        self._render_domain_list()

    # ------------------------------------------------------------------
    # Sekme 4: Keenetic & OpenWrt Modem Dışa Aktarıcı
    # ------------------------------------------------------------------
    def _build_modem_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)

        info_lbl = ctk.CTkLabel(
            parent,
            text=(
                "Bilgisayarında keşfedilen engelli siteleri ve Superonline/Türkiye uyumlu Sıfır-SSL-Hatalı 'nfqws' "
                "ayarlarını Keenetic (OPKG Entware) veya OpenWrt modemine tek tıkla aktararak evdeki telefon, TV ve "
                "konsollarda da programsız tüm siteleri açabilirsin!"
            ),
            font=ctk.CTkFont(size=12),
            text_color="#94A3B8",
            wraplength=880,
            justify="left",
        )
        info_lbl.grid(row=0, column=0, padx=12, pady=(6, 6), sticky="w")

        bar = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=10)
        bar.grid(row=1, column=0, padx=10, pady=4, sticky="ew")
        bar.grid_columnconfigure(1, weight=1)

        self.modem_type_menu = ctk.CTkOptionMenu(
            bar,
            values=["Keenetic OS — OPKG Entware (nfqws)", "OpenWrt Router — Zapret UCI"],
            width=290,
            height=34,
            fg_color="#334155",
            button_color="#4F46E5",
            command=lambda _v: self._refresh_modem_script_preview(),
        )
        self.modem_type_menu.grid(row=0, column=0, padx=12, pady=10, sticky="w")

        self.copy_modem_btn = ctk.CTkButton(
            bar,
            text="📋 Kodu Panoya Kopyala",
            width=180,
            height=34,
            fg_color="#10B981",
            hover_color="#059669",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_copy_modem_script,
        )
        self.copy_modem_btn.grid(row=0, column=2, padx=6, pady=10)

        ctk.CTkButton(
            bar,
            text="💾 .sh Dosyası Kaydet",
            width=165,
            height=34,
            fg_color="#6366F1",
            hover_color="#4F46E5",
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._on_save_modem_script,
        ).grid(row=0, column=3, padx=(4, 12), pady=10)

        self.modem_box = ctk.CTkTextbox(
            parent,
            fg_color="#090D16",
            text_color="#E2E8F0",
            font=ctk.CTkFont(family="Consolas", size=12),
            corner_radius=10,
        )
        self.modem_box.grid(row=2, column=0, padx=10, pady=(6, 10), sticky="nsew")

        self._refresh_modem_script_preview()

    def _current_modem_script(self) -> str:
        store = self._current_store()
        from superdpi.modem_exporter import collect_export_domains

        blocked, safe = collect_export_domains(store)
        if "OpenWrt" in self.modem_type_menu.get():
            return generate_openwrt_uci_script(blocked, safe)
        return generate_keenetic_entware_script(blocked, safe)

    def _refresh_modem_script_preview(self) -> None:
        if not hasattr(self, "modem_box"):
            return
        script = self._current_modem_script()
        self.modem_box.configure(state="normal")
        self.modem_box.delete("1.0", "end")
        self.modem_box.insert("1.0", script)
        self.modem_box.configure(state="disabled")

    def _on_copy_modem_script(self) -> None:
        script = self._current_modem_script()
        self.clipboard_clear()
        self.clipboard_append(script)
        self.copy_modem_btn.configure(text="✅ Panoya Kopyalandı!")
        self.after(2000, lambda: self.copy_modem_btn.configure(text="📋 Kodu Panoya Kopyala"))

    def _on_save_modem_script(self) -> None:
        default_name = (
            "openwrt_superdpi.sh" if "OpenWrt" in self.modem_type_menu.get() else "keenetic_superdpi.sh"
        )
        path = filedialog.asksaveasfilename(
            title="Modem Kurulum Betiğini Kaydet",
            initialfile=default_name,
            defaultextension=".sh",
            filetypes=[("Shell Script", "*.sh"), ("Tüm Dosyalar", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write(self._current_modem_script())
            self._append_log(f"[Modem Aktar] Betik kaydedildi: {path}")

    # ------------------------------------------------------------------
    # Sekme 5: Sistem, Oyun Koruması & Log
    # ------------------------------------------------------------------
    def _build_system_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(2, weight=1)

        ctrl_frame = ctk.CTkFrame(parent, fg_color="#1E293B", corner_radius=10)
        ctrl_frame.grid(row=0, column=0, padx=10, pady=(8, 6), sticky="ew")
        ctrl_frame.grid_columnconfigure((0, 1, 2), weight=1)

        # Gerçek durum açılışta arka planda sorgulanır (_check_startup_state_async) — schtasks ana thread'de çalışmaz
        self.autostart_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            ctrl_frame,
            text="Windows Açılışında Otomatik Başlat",
            variable=self.autostart_var,
            command=self._on_autostart_toggled,
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=12, sticky="w")

        self.tray_var = ctk.BooleanVar(value=self.settings.minimize_to_tray)
        ctk.CTkCheckBox(
            ctrl_frame,
            text="Kapatınca Sistem Tepsisine Küçült",
            variable=self.tray_var,
            command=self._save_checkbox_prefs,
            font=ctk.CTkFont(size=12),
        ).grid(row=0, column=1, padx=12, pady=12, sticky="w")

        self.game_guard_var = ctk.BooleanVar(value=self.settings.game_guard_enabled)
        ctk.CTkCheckBox(
            ctrl_frame,
            text="🎮 Anti-Cheat Oyun Koruması (Otomatik Sürücüsüz)",
            variable=self.game_guard_var,
            command=self._save_checkbox_prefs,
            font=ctk.CTkFont(size=12, weight="bold"),
        ).grid(row=0, column=2, padx=12, pady=12, sticky="w")

        self.isp_detect_var = ctk.BooleanVar(value=self.settings.isp_detect_enabled)
        ctk.CTkCheckBox(
            ctrl_frame,
            text="Açılışta İSS'yi algıla (ipinfo.io'ya HTTPS isteği)",
            variable=self.isp_detect_var,
            command=self._save_checkbox_prefs,
            font=ctk.CTkFont(size=12),
        ).grid(row=1, column=0, columnspan=3, padx=12, pady=(0, 12), sticky="w")

        btn_sub = ctk.CTkFrame(parent, fg_color="transparent")
        btn_sub.grid(row=1, column=0, padx=10, pady=4, sticky="ew")
        btn_sub.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            btn_sub,
            text="🧹 Çakışan Eski GoodbyeDPI / WinDivert Servislerini Temizle",
            fg_color="#B45309",
            hover_color="#92400E",
            height=34,
            command=self._on_cleanup_services_clicked,
        ).grid(row=0, column=0, padx=(0, 6), sticky="ew")

        ctk.CTkButton(
            btn_sub,
            text="🔄 Resmi Zapret & GoodbyeDPI Motorlarını İndir / Onar",
            fg_color="#334155",
            hover_color="#475569",
            height=34,
            command=self._on_repair_engines_clicked,
        ).grid(row=0, column=1, padx=(6, 0), sticky="ew")

        self.log_box = ctk.CTkTextbox(
            parent,
            fg_color="#090D16",
            text_color="#A7F3D0",
            font=ctk.CTkFont(family="Consolas", size=12),
            corner_radius=10,
        )
        self.log_box.grid(row=2, column=0, padx=10, pady=(6, 10), sticky="nsew")
        self.log_box.configure(state="disabled")

    # ------------------------------------------------------------------
    # Ortak Etkileşimler
    # ------------------------------------------------------------------
    def _append_log(self, line: str) -> None:
        self.log_box.configure(state="normal")
        self.log_box.insert("end", line + "\n")
        # Uzun kullanımda bellek/arayüz şişmesini önlemek için son 300 satırı tut
        line_count = int(self.log_box.index("end-1c").split(".")[0])
        if line_count > 300:
            self.log_box.delete("1.0", f"{line_count - 250}.0")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _highlight_selected_profile_card(self) -> None:
        sel = self.settings.active_profile_id
        for pid, card in self._profile_cards.items():
            if pid == sel:
                card.configure(border_color="#EC4899", border_width=2, fg_color="#1E1B4B")
            else:
                card.configure(border_color="#334155", border_width=1, fg_color="#1E293B")
        self.active_profile_lbl.configure(text=f"Mod: {get_profile(sel).name}")

    def _select_profile(self, profile_id: str, auto_restart: bool = False) -> None:
        if self._is_scanning:
            return
        was_running = self.engine.is_running
        self.settings.active_profile_id = profile_id
        self.settings.save()
        self._highlight_selected_profile_card()
        if auto_restart and was_running:
            self._start_selected_profile()
        else:
            self._refresh_status_banner()

    def _refresh_status_banner(self) -> None:
        if self._is_scanning:
            return
        running = self.engine.is_running
        prof = self.engine.active_profile or get_profile(self.settings.active_profile_id)
        banner_key = (running, prof.id)
        if self._last_banner_state == banner_key:
            return
        self._last_banner_state = banner_key
        if running:
            self.status_dot.configure(text="● AKTİF — KORUMA AÇIK", text_color="#10B981")
            self.toggle_btn.configure(text="■ DURDUR", fg_color="#EF4444", hover_color="#DC2626")
            self.tray.update_state(active=True, scanning=False, subtitle=prof.name)
        else:
            self.status_dot.configure(text="● DEVRE DIŞI", text_color="#94A3B8")
            btn_lbl = "▶ BAŞLAT (AKILLI OTO-PİLOT)" if prof.smart_autopilot else "▶ SEÇİLİ PROFİLİ BAŞLAT"
            self.toggle_btn.configure(text=btn_lbl, fg_color="#10B981", hover_color="#059669")
            self.tray.update_state(active=False, scanning=False)

    def _start_selected_profile(self) -> None:
        prof_id = self.settings.active_profile_id
        prof = get_profile(prof_id)

        def _worker() -> None:
            if prof.needs_clean_dns and self.settings.auto_apply_doh and is_admin():
                chk = self.doh.check_dns_hijacking("www.roblox.com")
                if chk.hijacked:
                    self._on_engine_log("[DoH] Seçilen çekirdek profili için Parçalı-DoH etkinleştiriliyor...")
                    ok_d, msg_d = SystemDNSManager.apply_cloudflare_doh()
                    self._on_engine_log(f"[DoH] {msg_d}")

            ok, msg = self.engine.start_profile(prof_id, set_system_proxy=True, quiet=False)
            if not ok:
                self._on_engine_log(f"[HATA] {msg}")
            self._post_ui(self._clear_engine_busy)
            self._post_ui(self._render_learned_table)

        self._engine_busy = True
        threading.Thread(target=_worker, daemon=True).start()

    def _clear_engine_busy(self) -> None:
        self._engine_busy = False
        self._last_banner_state = None
        self._refresh_status_banner()

    def _on_toggle_clicked(self) -> None:
        if self._is_scanning or self._engine_busy:
            return
        if self.engine.is_running:
            self._engine_busy = True
            self._run_bg(
                lambda: self.engine.stop_all(unload_driver=False, quiet=False),
                lambda _r: self._clear_engine_busy(),
            )
        else:
            self._start_selected_profile()

    def _on_scan_clicked(self) -> None:
        if self._is_scanning:
            if self._scanner:
                self._scanner.cancel()
            return

        self._is_scanning = True
        self.scan_btn.configure(text="⏹ TARAMAYI İPTAL ET", fg_color="#DC2626", hover_color="#B91C1C")
        self.toggle_btn.configure(state="disabled")
        self.status_dot.configure(text="● TARANIYOR...", text_color="#06B6D4")
        self.tray.update_state(active=False, scanning=True)
        self.progress_bar.set(0.05)

        domains = self.settings.all_test_domains
        auto_doh = self.auto_doh_var.get()

        def _on_prog(idx: int, total: int, label: str) -> None:
            frac = max(0.05, min(1.0, idx / max(1, total)))
            self._post_ui(lambda: self.progress_bar.set(frac))
            self._post_ui(lambda: self.scan_summary_lbl.configure(text=label))

        scanner = StrategyScanner(
            engine_manager=self.engine,
            doh=self.doh,
            on_log=self._on_engine_log,
            on_progress=_on_prog,
        )
        self._scanner = scanner

        def _scan_thread() -> None:
            best, results = scanner.run_auto_scan(
                target_domains=domains,
                auto_apply_doh=auto_doh,
                stop_on_perfect=True,
            )

            def _finish_ui() -> None:
                self._is_scanning = False
                self.scan_btn.configure(
                    text="⚡ TÜM MOTORLARI TARA (İSTEĞE BAĞLI)",
                    fg_color="#6366F1",
                    hover_color="#4F46E5",
                )
                self.toggle_btn.configure(state="normal")

                for r in results:
                    lbl = self._profile_score_labels.get(r.profile.id)
                    if not lbl:
                        continue
                    if r.skipped_reason:
                        txt = "Atlandı"
                        col = "#64748B"
                    else:
                        txt = f"{r.passed_targets}/{r.total_targets} Site | {int(r.avg_latency_ms)} ms"
                        col = "#10B981" if r.passed_targets == r.total_targets else "#F59E0B"
                        self.settings.profile_scores[r.profile.id] = txt
                    lbl.configure(text=txt, text_color=col)

                if best is not None:
                    self.settings.active_profile_id = best.profile.id
                    summary = f"En İyi: {best.passed_targets}/{best.total_targets} Site ({int(best.avg_latency_ms)} ms)"
                    self.settings.last_scan_summary = summary
                    self.settings.last_best_latency_ms = best.avg_latency_ms
                    self.settings.save()
                    self.scan_summary_lbl.configure(text=summary)
                    self._highlight_selected_profile_card()
                    self._render_domain_list(best.site_results)
                    self._render_learned_table()
                else:
                    self.scan_summary_lbl.configure(text="Tarama bitti.")
                self._refresh_status_banner()

            self._post_ui(_finish_ui)

        threading.Thread(target=_scan_thread, name="SuperDPI-AutoScan", daemon=True).start()

    def _on_quick_test_clicked(self) -> None:
        if self._is_scanning:
            return
        self.quick_test_btn.configure(state="disabled", text="⏳ Test Ediliyor...")
        domains = self.settings.all_test_domains
        proxy_url = (
            "http://127.0.0.1:8881"
            if (self.engine.is_running and self.engine.active_profile and self.engine.active_profile.uses_native_proxy)
            else None
        )

        def _worker() -> None:
            scanner = StrategyScanner(self.engine, self.doh, on_log=self._on_engine_log)
            probes = scanner.test_current_connection(domains, use_doh_fallback=False, proxy_url=proxy_url)
            passed = sum(1 for p in probes if p.reachable)
            self._on_engine_log(
                f"[Hızlı Test] {passed}/{len(probes)} site açık: "
                + ", ".join(f"{p.domain}={'AÇIK' if p.reachable else 'ENGEL'}" for p in probes)
            )

            def _done() -> None:
                self.quick_test_btn.configure(state="normal", text="🔍 SİTELERİ TEST ET")
                self._render_domain_list(probes)
                self._render_learned_table()
                self.tabs.set("🔐 DNS & Test")

            self._post_ui(_done)

        threading.Thread(target=_worker, daemon=True).start()

    def _render_domain_list(self, probe_results: Optional[List[SiteProbeResult]] = None) -> None:
        if self._site_pills_frame is None:
            return
        for child in self._site_pills_frame.winfo_children():
            child.destroy()

        probe_map = {p.domain: p for p in (probe_results or [])}
        for idx, dom in enumerate(self.settings.all_test_domains):
            row = ctk.CTkFrame(self._site_pills_frame, fg_color="#1E293B", corner_radius=8)
            row.grid(row=idx, column=0, padx=6, pady=4, sticky="ew")
            row.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                row,
                text=dom,
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#E2E8F0",
            ).grid(row=0, column=0, padx=10, pady=6, sticky="w")

            pr = probe_map.get(dom)
            if pr is not None:
                badge_txt = f"AÇIK ({int(pr.latency_ms)} ms)" if pr.reachable else f"ENGEL ({pr.detail[:18]})"
                badge_col = "#059669" if pr.reachable else "#DC2626"
                ctk.CTkLabel(
                    row,
                    text=badge_txt,
                    fg_color=badge_col,
                    text_color="#FFFFFF",
                    corner_radius=6,
                    padx=8,
                    pady=2,
                    font=ctk.CTkFont(size=11, weight="bold"),
                ).grid(row=0, column=1, padx=6, pady=6)

            if dom not in DEFAULT_TEST_DOMAINS:
                ctk.CTkButton(
                    row,
                    text="Sil",
                    width=44,
                    height=24,
                    fg_color="#475569",
                    hover_color="#DC2626",
                    command=lambda d=dom: self._remove_custom_domain(d),
                ).grid(row=0, column=2, padx=6, pady=6)

    def _on_add_domain(self) -> None:
        raw = self.domain_entry.get().strip().lower()
        clean = raw.replace("https://", "").replace("http://", "").split("/")[0].strip()
        if not clean or "." not in clean:
            return
        if clean not in self.settings.all_test_domains:
            self.settings.custom_domains.append(clean)
            self.settings.save()
            self._render_domain_list()
        self.domain_entry.delete(0, "end")

    def _remove_custom_domain(self, domain: str) -> None:
        if domain in self.settings.custom_domains:
            self.settings.custom_domains.remove(domain)
            self.settings.save()
            self._render_domain_list()

    def _on_check_dns_clicked(self) -> None:
        self.dns_status_lbl.configure(text="Kontrol ediliyor...", text_color="#38BDF8")

        def _worker() -> None:
            res = self.doh.check_dns_hijacking("www.roblox.com")
            col = "#F59E0B" if res.hijacked else "#10B981"
            self._on_engine_log(f"[DNS Kontrol] {res.detail}")
            self._post_ui(lambda: self.dns_status_lbl.configure(text=res.detail, text_color=col))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_apply_doh_clicked(self) -> None:
        def _worker() -> None:
            ok, msg = SystemDNSManager.apply_cloudflare_doh()
            col = "#10B981" if ok else "#EF4444"
            self._on_engine_log(f"[DoH] {msg}")
            self._post_ui(lambda: self.dns_status_lbl.configure(text=msg, text_color=col))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_restore_dns_clicked(self) -> None:
        def _worker() -> None:
            ok, msg = SystemDNSManager.restore_default_dns()
            col = "#38BDF8" if ok else "#EF4444"
            self._on_engine_log(f"[DNS] {msg}")
            self._post_ui(lambda: self.dns_status_lbl.configure(text=msg, text_color=col))

        threading.Thread(target=_worker, daemon=True).start()

    def _save_checkbox_prefs(self) -> None:
        self.settings.auto_apply_doh = bool(self.auto_doh_var.get())
        self.settings.minimize_to_tray = bool(self.tray_var.get())
        self.settings.game_guard_enabled = bool(self.game_guard_var.get())
        self.settings.isp_detect_enabled = bool(self.isp_detect_var.get())
        self.settings.save()

    def _on_autostart_toggled(self) -> None:
        want = bool(self.autostart_var.get())
        elevated = get_profile(self.settings.active_profile_id).requires_admin

        def _work() -> tuple:
            ok, msg = EngineManager.set_autostart(want, elevated=elevated)
            return ok, msg, EngineManager.is_autostart_installed()

        def _done(res: object) -> None:
            if isinstance(res, tuple):
                _ok, msg, installed = res
                self._append_log(f"[Başlangıç] {msg}")
                self.autostart_var.set(bool(installed))

        self._run_bg(_work, _done)

    def _on_cleanup_services_clicked(self) -> None:
        if not is_admin():
            self._append_log("[HATA] Servis temizliği için Yönetici yetkisi gereklidir.")
            return
        if self._engine_busy:
            return
        self._engine_busy = True

        def _done(_r: object) -> None:
            self._append_log("[Temizlik] Eski GoodbyeDPI, Zapret ve WinDivert servis kalıntıları temizlendi.")
            self._clear_engine_busy()

        self._run_bg(lambda: self.engine.stop_all(unload_driver=True, quiet=False), _done)

    def _on_repair_engines_clicked(self) -> None:
        def _worker() -> None:
            ok, msg = self.engine.ensure_engines_downloaded()
            self._on_engine_log(f"[Motor Kontrolü] {msg}")

        threading.Thread(target=_worker, daemon=True).start()

    def _on_elevate_clicked(self) -> None:
        if EngineManager.relaunch_as_admin():
            self._quit_completely()

    def _restore_from_tray(self) -> None:
        self.deiconify()
        self.lift()
        self.focus_force()

    def _on_close_window(self) -> None:
        if self.settings.minimize_to_tray:
            self.withdraw()
            self._append_log("[Sistem Tepsisi] Uygulama arka planda çalışmaya devam ediyor.")
        else:
            self._quit_completely()

    def _quit_completely(self) -> None:
        if self._quitting:
            return
        self._quitting = True
        # Pencereyi hemen gizle; motor durdurma + DNS geri yükleme (thread join, PowerShell) arkada
        self.withdraw()
        if self._scanner:
            self._scanner.cancel()
        self.game_guard.stop()

        def _work() -> None:
            self.engine.stop_all(unload_driver=False, quiet=True)
            if SystemDNSManager.is_shield_applied() and is_admin():
                SystemDNSManager.restore_default_dns()

        def _finish(_r: object) -> None:
            self.doh.close()
            self.tray.stop()
            self._destroyed = True
            self.destroy()

        self._run_bg(_work, _finish)
