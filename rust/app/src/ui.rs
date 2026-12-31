use super::{worker::*, *};
use eframe::egui::{
    self, Color32 as C, Frame, RichText as Text, ScrollArea, Ui, ViewportCommand as View,
};
use std::{
    collections::VecDeque,
    fs,
    sync::{atomic::Ordering, mpsc},
    time::Instant,
};
use superdpi_core::{Settings, Strategy, Strategy::*, TARGETS, domain, modem, profile, profiles};
use superdpi_net::Probe;
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem},
};
const BG: C = C::from_rgb(11, 17, 32);
const PANEL: C = C::from_rgb(17, 24, 39);
const CARD: C = C::from_rgb(30, 41, 59);
const GRAY: C = C::from_rgb(51, 65, 85);
const MUTED: C = C::from_rgb(167, 185, 207);
const GREEN: C = C::from_rgb(16, 165, 122);
const PINK: C = C::from_rgb(220, 55, 139);
const PURPLE: C = C::from_rgb(79, 70, 229);
const BLUE: C = C::from_rgb(2, 132, 199);
const CYAN: C = C::from_rgb(56, 189, 248);
const RED: C = C::from_rgb(167, 42, 55);
const ORANGE: C = C::from_rgb(185, 88, 9);
const TABS: [&str; 5] = [
    "Öğrenilen Siteler",
    "Motor & Stratejiler",
    "DNS & Test",
    "Keenetic / Modem Aktar",
    "Sistem & Oyun Koruması",
];
pub fn shield_pixels(active: bool, scan: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(64 * 64 * 4);
    let bg = if scan {
        CYAN
    } else if active {
        GREEN
    } else {
        GRAY
    };
    for y in 0..64i32 {
        for x in 0..64i32 {
            let d = (x - 32).abs();
            let edge = (24 - (y - 34).max(0) * 9 / 10).min(24);
            let color = if y < 4 + d * 2 / 5 || y > 60 || d > edge {
                C::TRANSPARENT
            } else if (14..34).contains(&y)
                && (35 - (y - 14) * 3 / 4..=35 - (y - 14) / 7).contains(&x)
                || (29..51).contains(&y) && (31 - (y - 29) / 5..=43 - (y - 29) * 3 / 4).contains(&x)
            {
                C::WHITE
            } else if d == edge || y == 4 + d * 2 / 5 {
                MUTED
            } else {
                bg
            };
            v.extend(color.to_array())
        }
    }
    v
}
fn icon(active: bool, scan: bool) -> Icon {
    Icon::from_rgba(shield_pixels(active, scan), 64, 64).expect("64x64")
}
fn show(ctx: &egui::Context) {
    ctx.send_viewport_cmd(View::Visible(true));
    ctx.send_viewport_cmd(View::Minimized(false));
    ctx.send_viewport_cmd(View::Focus);
    ctx.request_repaint();
}
fn tray(ctx: &egui::Context) -> Result<(TrayIcon, mpsc::Receiver<usize>)> {
    let menu = Menu::new();
    let mut ids = vec![];
    for name in [
        "SuperDPI Hybrid'i Aç",
        "Başlat / Durdur",
        "Otomatik Superonline Taraması",
        "Tamamen Çıkış Yap",
    ] {
        let item = MenuItem::new(name, true, None);
        ids.push(item.id().clone());
        menu.append(&item)?;
    }
    let tray = TrayIconBuilder::new()
        .with_tooltip("SuperDPI-Turkey — Devre Dışı")
        .with_icon(icon(false, false))
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
    let (ctx1, ctx2) = (ctx.clone(), ctx.clone());
    let (tx, rx) = mpsc::channel();
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if let Some(i) = ids.iter().position(|id| *id == event.id) {
            if i == 0 {
                show(&ctx1)
            } else {
                let _ = tx.send(i);
                ctx1.request_repaint();
            }
        }
    }));
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        if matches!(event, TrayIconEvent::DoubleClick { .. }) {
            show(&ctx2)
        }
    }));
    Ok((tray, rx))
}
fn card(c: C) -> Frame {
    Frame::new().fill(c).corner_radius(10.).inner_margin(12)
}
fn profile_title(name: &str) -> &str {
    name.trim_start_matches(['🧠', '🛡', '\u{fe0f}'])
        .trim_start()
}
fn btn(ui: &mut Ui, label: &str, color: C, w: f32, h: f32) -> bool {
    ui.add_sized(
        [w, h],
        egui::Button::new(
            Text::new(label)
                .size(if h < 32. { 12. } else { 13. })
                .strong()
                .color(C::WHITE),
        )
        .fill(color)
        .corner_radius(6.),
    )
    .clicked()
}
fn muted(ui: &mut Ui, s: &str) {
    ui.label(Text::new(s).size(12.).color(MUTED));
}
struct App {
    dir: PathBuf,
    s: Settings,
    store: Arc<Store>,
    bus: Channel,
    tray: Option<(TrayIcon, mpsc::Receiver<usize>)>,
    tray_state: (bool, bool),
    tab: usize,
    active: Option<String>,
    shield: bool,
    admin: bool,
    startup: bool,
    scan: bool,
    busy: bool,
    closed: bool,
    close_after: Option<Instant>,
    isp: String,
    message: String,
    save_error: bool,
    logs: VecDeque<String>,
    progress: usize,
    probes: Vec<Probe>,
    rule: String,
    method: Strategy,
    target: String,
    openwrt: bool,
    copied: Option<Instant>,
    minimize: bool,
}
impl App {
    fn save(&mut self) {
        self.save_error = self.s.save(&self.dir).is_err()
    }
    fn send(&mut self, j: Job) {
        if self.bus.jobs.send(j).is_ok() {
            self.busy = true
        } else {
            self.message = "İşlem yöneticisi kapandı.".into()
        }
    }
    fn toggle(&mut self) {
        if !self.busy {
            if self.active.is_some() {
                self.send(Job::Stop)
            } else {
                self.send(Job::Start(
                    self.s.active_profile_id.clone(),
                    self.s.auto_apply_doh,
                ))
            }
        }
    }
    fn scan(&mut self) {
        if self.scan {
            self.bus.cancel.store(true, Ordering::Release)
        } else if !self.busy {
            self.bus.cancel.store(false, Ordering::Release);
            self.scan = true;
            self.progress = 0;
            self.send(Job::Scan(self.s.domains(), self.s.auto_apply_doh))
        }
    }
    fn quit(&mut self) {
        self.bus.cancel.store(true, Ordering::Release);
        self.send(Job::Quit)
    }
    fn drain(&mut self, ctx: &egui::Context) {
        while let Some(idx) = self.tray.as_ref().and_then(|(_, rx)| rx.try_recv().ok()) {
            match idx {
                1 => self.toggle(),
                2 => self.scan(),
                3 => self.quit(),
                _ => show(ctx),
            }
        }
        for _ in 0..300 {
            let Ok(e) = self.bus.events.try_recv() else {
                break;
            };
            match e {
                Event::Status(id, shield) => {
                    self.shield = shield;
                    if let Some(id) = &id
                        && *id != self.s.active_profile_id
                        && !self.busy
                    {
                        self.s.active_profile_id = id.clone();
                        self.save()
                    }
                    self.active = id;
                }
                Event::Isp(s) => self.isp = s,
                Event::Startup(v) => self.startup = v,
                Event::Message(s) => self.message = s,
                Event::Log(s) => {
                    if self.logs.len() >= 300 {
                        self.logs.drain(..50);
                    }
                    self.logs.push_back(s)
                }
                Event::Probes(v) => {
                    self.message = format!(
                        "{}/{} site açık",
                        v.iter().filter(|p| p.code.is_some()).count(),
                        v.len()
                    );
                    self.probes = v;
                    self.tab = 2;
                }
                Event::Score(i, v) => {
                    self.s.profile_scores.insert(profiles()[i].id.clone(), v);
                }
                Event::Progress(n) => self.progress = n,
                Event::Winner(row) => {
                    self.s.active_profile_id = profiles()[row.index].id.clone();
                    self.s.last_best_latency_ms = row.avg;
                    self.s.last_scan_summary = format!(
                        "En İyi: {}/{} Site ({:.0} ms)",
                        row.hits,
                        row.probes.len(),
                        row.avg
                    );
                    self.probes = row.probes;
                    self.save();
                }
                Event::Ready => {
                    self.busy = false;
                    self.scan = false;
                }
                Event::ExitWarning(s) => {
                    self.busy = false;
                    self.message = s;
                    self.close_after = Some(Instant::now() + Duration::from_secs(4));
                    self.minimize = false;
                    show(ctx);
                }
                Event::Closed => self.closed = true,
            }
        }
        let state = (self.active.is_some(), self.scan);
        if self.tray_state != state {
            self.tray_state = state;
            if let Some((tray, _)) = &self.tray {
                let _ = tray.set_icon(Some(icon(state.0, state.1)));
                let text = if self.scan {
                    "Strateji Taranıyor...".into()
                } else if let Some(id) = &self.active {
                    format!("AKTİF ({})", profile_title(&profile(id).name))
                } else {
                    "Devre Dışı".into()
                };
                let _ = tray.set_tooltip(Some(
                    format!("SuperDPI-Turkey — {text}")
                        .chars()
                        .take(120)
                        .collect::<String>(),
                ));
            }
        }
    }
    fn header(&mut self, ui: &mut Ui) {
        card(PANEL).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(Text::new("⚡ SuperDPI-Turkey").size(21.).strong());
                ui.colored_label(CYAN, &self.isp);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.admin {
                        ui.colored_label(GREEN, "Yönetici Aktif");
                    } else if btn(
                        ui,
                        "Yönetici Olarak Yeniden Başlat (Ses/Çekirdek İçin)",
                        ORANGE,
                        330.,
                        32.,
                    ) && !self.busy
                    {
                        self.send(Job::Elevate)
                    }
                });
            });
        });
        ui.add_space(6.);
        card(CARD).show(ui, |ui| {
            let running = self.active.is_some();
            let p = profile(self.active.as_ref().unwrap_or(&self.s.active_profile_id));
            let (label, color) = if self.scan {
                ("TARANIYOR...", CYAN)
            } else if running {
                ("AKTİF — KORUMA AÇIK", GREEN)
            } else {
                ("DEVRE DIŞI", MUTED)
            };
            ui.horizontal(|ui| {
                let (dot, _) = ui.allocate_exact_size(egui::vec2(9., 9.), egui::Sense::hover());
                ui.painter().circle_filled(dot.center(), 4., color);
                ui.label(Text::new(label).color(color).strong().size(15.));
                ui.add_sized(
                    [ui.available_width() - 260., 20.],
                    egui::Label::new(
                        Text::new(format!("Mod: {}", profile_title(&p.name))).size(12.),
                    )
                    .truncate(),
                );
                ui.label(Text::new(&self.s.last_scan_summary).color(CYAN).size(12.));
            });
            ui.add(
                egui::ProgressBar::new(self.progress as f32 / 8.)
                    .fill(PINK)
                    .desired_height(6.),
            );
            ui.horizontal(|ui| {
                let w = ui.available_width() - 16.;
                let start = if running {
                    "■ DURDUR"
                } else if p.smart_autopilot {
                    "▶ BAŞLAT (AKILLI OTO-PİLOT)"
                } else {
                    "▶ SEÇİLİ PROFİLİ BAŞLAT"
                };
                ui.add_enabled_ui(!self.busy, |ui| {
                    if btn(ui, start, if running { RED } else { GREEN }, w * 0.33, 42.) {
                        self.toggle()
                    }
                });
                ui.add_enabled_ui(!self.busy || self.scan, |ui| {
                    if btn(
                        ui,
                        if self.scan {
                            "TARAMAYI İPTAL ET"
                        } else {
                            "⚡ TÜM MOTORLARI TARA (İSTEĞE BAĞLI)"
                        },
                        if self.scan { RED } else { PURPLE },
                        w * 0.41,
                        42.,
                    ) {
                        self.scan()
                    }
                });
                ui.add_enabled_ui(!self.busy, |ui| {
                    if btn(ui, "SİTELERİ TEST ET", GRAY, w * 0.26, 42.) {
                        self.send(Job::Test(self.s.domains()))
                    }
                });
            });
        });
        if self.save_error || self.store.failed() {
            ui.colored_label(C::LIGHT_RED,"Ayarlar kaydedilemedi. config klasörünün yazma iznini ve JSON dosyalarını kontrol edin.");
        }
        if (self.active.is_some() || self.shield) && superdpi_net::dns_unreachable() {
            ui.colored_label(C::LIGHT_RED,"Şifreli DNS sunucularına ulaşılamıyor. Site adresleri geçici olarak Windows'un DNS ayarından alınıyor.");
        }
        if self.busy {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(if self.scan {
                    format!("Test ediliyor ({}/8)", self.progress)
                } else {
                    "İşlem sürüyor…".into()
                });
            });
        } else if !self.message.is_empty() {
            ui.horizontal(|ui| {
                ui.colored_label(CYAN, &self.message);
                if ui.small_button("×").clicked() {
                    self.message.clear()
                }
            });
        }
    }
    fn learned(&mut self, ui: &mut Ui) {
        let mut rows = self.store.snapshot().into_iter().collect::<Vec<_>>();
        rows.sort_by_key(|(_, s)| *s == Direct);
        let count = |st| rows.iter().filter(|(_, s)| *s == st).count();
        let totals = format!(
            "Toplam Öğrenilen Site: {}    |    Normal: {}    |    2-Bayt Mikro: {}    |    TLS Kayıt: {}    |    Hızlı: {}",
            rows.len(),
            count(Direct),
            count(Micro),
            count(Record),
            count(Fast)
        );
        ui.horizontal(|ui| {
            ui.strong(totals);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if btn(ui, "Hafızayı Sıfırla", RED, 124., 30.) {
                    self.store.edit(|r| r.clear())
                }
                if btn(ui, "Yenile", GRAY, 84., 30.) && !self.busy {
                    self.send(Job::Refresh)
                }
            });
        });
        ui.horizontal(|ui| {
            ui.add_sized(
                [ui.available_width() - 370., 34.],
                egui::TextEdit::singleline(&mut self.rule)
                    .hint_text("Alan adı ekle veya kural değiştir (örn: siteadi.com)"),
            );
            let items = [
                (Micro, "2-Bayt Mikro Aşım (MICRO_2B)"),
                (Record, "TLS Kayıt Bölme (TLS_RECORD)"),
                (Fast, "Hızlı SNI Bölme (SPLIT_FAST)"),
                (Direct, "Normal Geçir (DIRECT)"),
            ];
            egui::ComboBox::from_id_salt("mode")
                .width(220.)
                .selected_text(items.iter().find(|x| x.0 == self.method).unwrap().1)
                .show_ui(ui, |ui| {
                    for (s, t) in items {
                        ui.selectable_value(&mut self.method, s, t);
                    }
                });
            if btn(ui, "+ Kural Kaydet", PINK, 120., 34.) {
                if let Some(h) = domain(&self.rule) {
                    self.store.edit(|r| r.record(&h, self.method));
                    self.rule.clear()
                } else {
                    self.message = "Geçerli bir alan adı girin.".into()
                }
            }
        });
        if rows.is_empty() {
            ui.add_space(36.);
            let desc = "'Başlat' butonuna basıp tarayıcıda sitelere girdikçe Oto-Pilot hangi sitenin normal, hangisinin engelli olduğunu burada canlı listeler.";
            ui.vertical_centered(|ui| {
                ui.strong("Henüz öğrenilen site kaydı yok.");
                muted(ui, desc);
            });
        }
        ScrollArea::vertical().show_rows(ui, 42., rows.len(), |ui, range| {
            for i in range {
                let (h, s) = &rows[i];
                Frame::new()
                    .fill(CARD)
                    .inner_margin(7)
                    .corner_radius(7.)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [ui.available_width() - 520., 26.],
                                egui::Label::new(Text::new(h).strong()).truncate(),
                            );
                            let (title, color) = match s {
                                Direct => ("NORMAL (Dokunulmadı)", GREEN),
                                Fast => ("HIZLI SNI BÖLME", BLUE),
                                Micro => ("2-BAYT MİKRO AŞIM", PURPLE),
                                Record => ("TLS KAYIT BÖLME", PINK),
                            };
                            ui.add_sized(
                                [174., 26.],
                                egui::Button::new(Text::new(title).strong().size(12.))
                                    .fill(color)
                                    .sense(egui::Sense::hover()),
                            );
                            for (mode, label) in [
                                (Direct, "Normal"),
                                (Micro, "2B-Mikro"),
                                (Record, "Kayıt"),
                                (Fast, "Hızlı"),
                            ] {
                                if btn(ui, label, GRAY, 61., 26.) {
                                    self.store.edit(|r| r.record(h, mode))
                                }
                            }
                            if btn(ui, "Sil", GRAY, 42., 26.) {
                                self.store.edit(|r| r.remove(h))
                            }
                        });
                    });
            }
        });
    }
    fn profiles(&mut self, ui: &mut Ui) {
        muted(
            ui,
            "Günlük kullanım için 1. sıradaki 'Akıllı Oto-Pilot' (veya Discord masaüstü ses odaları için 2. sıradaki 'Oto-Pilot Pro + Ses') yeterlidir. Tarama yapmanıza gerek kalmadan siteye özel yöntem seçer.",
        );
        ScrollArea::vertical().show(ui, |ui| {
            for p in profiles() {
                let selected = self.s.active_profile_id == p.id;
                card(if selected {
                    C::from_rgb(30, 27, 75)
                } else {
                    CARD
                })
                .stroke((
                    if selected { 2. } else { 1. },
                    if selected { PINK } else { GRAY },
                ))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let c = match p.badge.as_str() {
                            "OTO-PİLOT" => PINK,
                            "HİBRİT" => PURPLE,
                            "ZAPRET" => BLUE,
                            "GOODBYEDPI" => ORANGE,
                            _ => GREEN,
                        };
                        ui.add_sized(
                            [106., 54.],
                            egui::Button::new(Text::new(&p.badge).strong().size(12.))
                                .fill(c)
                                .sense(egui::Sense::hover()),
                        );
                        ui.vertical(|ui| {
                            ui.set_width(ui.available_width() - 94.);
                            ui.strong(profile_title(&p.name));
                            muted(ui, &p.description);
                            if let Some(s) = self.s.profile_scores.get(&p.id) {
                                ui.colored_label(CYAN, s);
                            }
                        });
                        if btn(ui, "Seç", GRAY, 74., 30.) && !self.busy {
                            self.s.active_profile_id = p.id.clone();
                            self.save();
                            if self.active.is_some() {
                                self.send(Job::Start(p.id.clone(), self.s.auto_apply_doh))
                            }
                        }
                    });
                });
                ui.add_space(4.);
            }
        });
    }
    fn dns(&mut self, ui: &mut Ui) {
        let desc = "Akıllı Oto-Pilot kendi içinde zaten gömülü Parçalı-TLS Cloudflare DoH kullanır (ek ayara gerek yoktur). Ancak çekirdek Zapret modları için sistem genelinde DNS kalkanını buradan yönetebilirsiniz. Kalkan açıkken Windows'ta yedek olarak şifresiz 8.8.8.8 de tanımlıdır: uygulama çökerse internetiniz kesilmez, ama şifreli DNS yanıt vermezse Windows bu yedeğe geçebilir.";
        let hint = "Test listesine özel site ekleyip 'Siteleri Test Et' butonuyla anlık erişimi doğrulayabilirsin.";
        ui.columns(2, |col| {
            card(CARD).show(&mut col[0], |ui| {
                ui.heading("Parçalı-TLS DoH Kalkanı");
                muted(ui, desc);
                ui.colored_label(
                    CYAN,
                    if self.message.is_empty() && self.shield {
                        "Durum: DNS kalkanı açık."
                    } else if self.message.is_empty() {
                        "Durum: Hazır."
                    } else {
                        &self.message
                    },
                );
                for (label, c, j) in [
                    ("İSS DNS Zehirlenmesi Kontrol Et", BLUE, Job::Check),
                    ("Sistem Parçalı-DoH Kalkanı Uygula", GREEN, Job::Apply),
                    ("Varsayılan (Otomatik DHCP) DNS'e Dön", GRAY, Job::Restore),
                ] {
                    if btn(ui, label, c, ui.available_width(), 36.) && !self.busy {
                        self.send(j)
                    }
                }
                if ui
                    .checkbox(
                        &mut self.s.auto_apply_doh,
                        "Çekirdek taramasında DNS engeli varsa DoH aç",
                    )
                    .changed()
                {
                    self.save()
                }
            });
            card(CARD).show(&mut col[1], |ui| {
                ui.heading("Hızlı Test Hedefleri");
                muted(ui, hint);
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [ui.available_width() - 84., 34.],
                        egui::TextEdit::singleline(&mut self.target)
                            .hint_text("örn: newgrounds.com"),
                    );
                    if btn(ui, "+ Ekle", PURPLE, 76., 34.)
                        && let Some(h) = domain(&self.target)
                        && !self.s.domains().contains(&h)
                    {
                        self.s.custom_domains.push(h);
                        self.target.clear();
                        self.save()
                    }
                });
                ScrollArea::vertical().show(ui, |ui| {
                    for h in self.s.domains() {
                        ui.horizontal(|ui| {
                            ui.strong(&h);
                            if let Some(r) = self.probes.iter().find(|v| v.host == h) {
                                if let Some(code) = r.code {
                                    ui.colored_label(
                                        CYAN,
                                        format!("AÇIK ({} ms, HTTP {code})", r.elapsed),
                                    );
                                } else {
                                    ui.colored_label(C::LIGHT_RED, "ENGEL");
                                }
                            }
                            if !TARGETS.contains(&h.as_str()) && ui.small_button("Sil").clicked() {
                                self.s.custom_domains.retain(|x| x != &h);
                                self.save()
                            }
                        });
                    }
                });
            });
        });
    }
    fn modem(&mut self, ui: &mut Ui) {
        muted(
            ui,
            "Bilgisayarında keşfedilen engelli siteleri ve Superonline/Türkiye uyumlu 'nfqws' ayarlarını Keenetic (OPKG Entware) veya OpenWrt modemine aktar.",
        );
        let mut copy = false;
        let mut save = false;
        ui.horizontal(|ui| {
            let items = [
                "Keenetic OS — OPKG Entware (nfqws)",
                "OpenWrt Router — Zapret UCI",
            ];
            egui::ComboBox::from_id_salt("router")
                .width(300.)
                .selected_text(items[self.openwrt as usize])
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.openwrt, false, items[0]);
                    ui.selectable_value(&mut self.openwrt, true, items[1]);
                });
            let ok = self
                .copied
                .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            copy = btn(
                ui,
                if ok {
                    "Panoya Kopyalandı!"
                } else {
                    "Kodu Panoya Kopyala"
                },
                GREEN,
                185.,
                34.,
            );
            save = btn(ui, ".sh Dosyası Kaydet", PURPLE, 175., 34.);
        });
        let code = if self.dir.as_os_str().is_empty() {
            String::new()
        } else {
            modem(&self.dir, &self.store.snapshot(), self.openwrt)
        };
        if copy {
            ui.ctx().copy_text(code.clone());
            self.copied = Some(Instant::now())
        }
        if save
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Modem Kurulum Betiğini Kaydet")
                .set_file_name(if self.openwrt {
                    "openwrt_superdpi.sh"
                } else {
                    "keenetic_superdpi.sh"
                })
                .add_filter("Shell Script", &["sh"])
                .save_file()
        {
            self.message = if fs::write(path, &code).is_ok() {
                "Betik kaydedildi."
            } else {
                "Betik kaydedilemedi."
            }
            .into()
        }
        ScrollArea::both().show(ui, |ui| {
            ui.monospace(code);
        });
    }
    fn system(&mut self, ui: &mut Ui) {
        card(CARD).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .checkbox(&mut self.startup, "Windows Açılışında Otomatik Başlat")
                    .changed()
                {
                    self.send(Job::Startup(
                        self.startup,
                        profile(&self.s.active_profile_id).requires_admin,
                    ))
                }
                if ui
                    .checkbox(
                        &mut self.s.minimize_to_tray,
                        "Kapatınca Sistem Tepsisine Küçült",
                    )
                    .changed()
                {
                    self.save()
                }
                if ui
                    .checkbox(
                        &mut self.s.game_guard_enabled,
                        "Anti-Cheat Oyun Koruması (Otomatik Sürücüsüz)",
                    )
                    .changed()
                {
                    self.save();
                    let _ = self.bus.jobs.send(Job::Guard(self.s.game_guard_enabled));
                }
                if ui
                    .checkbox(
                        &mut self.s.isp_detect_enabled,
                        "Açılışta İSS'yi algıla (ipinfo.io'ya HTTPS isteği)",
                    )
                    .changed()
                {
                    self.save()
                }
            });
        });
        ui.horizontal(|ui| {
            let w = ui.available_width() / 2. - 4.;
            if btn(
                ui,
                "Çakışan Eski GoodbyeDPI / WinDivert Servislerini Temizle",
                ORANGE,
                w,
                34.,
            ) && !self.busy
            {
                self.send(Job::Cleanup)
            }
            if btn(
                ui,
                "Resmi Zapret & GoodbyeDPI Motorlarını İndir / Onar",
                GRAY,
                w,
                34.,
            ) && !self.busy
            {
                self.send(Job::Repair)
            }
        });
        ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            for s in &self.logs {
                ui.label(Text::new(s).monospace().color(CYAN));
            }
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.render(ctx);
    }
}
impl App {
    fn render(&mut self, ctx: &egui::Context) {
        self.drain(ctx);
        if self.closed && self.close_after.is_none_or(|t| Instant::now() >= t) {
            ctx.send_viewport_cmd(View::Close);
            return;
        }
        if self.minimize {
            self.minimize = false;
            if self.tray.is_some() {
                ctx.send_viewport_cmd(View::Visible(false))
            }
        }
        if ctx.input(|i| i.viewport().close_requested()) && !self.closed {
            ctx.send_viewport_cmd(View::CancelClose);
            if self.s.minimize_to_tray && self.tray.is_some() {
                ctx.send_viewport_cmd(View::Visible(false))
            } else {
                self.quit()
            }
        }
        ctx.request_repaint_after(Duration::from_millis(400));
        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(16))
            .show(ctx, |ui| {
                if self.closed {
                    ui.disable();
                }
                ui.spacing_mut().item_spacing = egui::vec2(8., 8.);
                self.header(ui);
                ui.add_space(5.);
                card(PANEL).show(ui, |ui| {
                    ui.set_min_size(ui.available_size());
                    ui.horizontal(|ui| {
                        let w = ui.available_width();
                        ui.add_space(((w - 812.) / 2.).max(0.));
                        for (i, name) in TABS.iter().enumerate() {
                            if btn(
                                ui,
                                name,
                                if self.tab == i { PURPLE } else { GRAY },
                                [142., 155., 102., 172., 192.][i],
                                28.,
                            ) {
                                self.tab = i
                            }
                        }
                    });
                    ui.add_space(6.);
                    match self.tab {
                        0 => self.learned(ui),
                        1 => self.profiles(ui),
                        2 => self.dns(ui),
                        3 => self.modem(ui),
                        _ => self.system(ui),
                    }
                });
            });
    }
}
fn setup_fonts(ctx: &egui::Context) {
    let Some(windows) = std::env::var_os("WINDIR") else {
        return;
    };
    if let Ok(b) = fs::read(PathBuf::from(windows).join(r"Fonts\segoeui.ttf")) {
        let mut f = egui::FontDefinitions::default();
        f.font_data
            .insert("Segoe".into(), egui::FontData::from_owned(b).into());
        f.families
            .entry(egui::FontFamily::Proportional)
            .or_default()
            .insert(0, "Segoe".into());
        ctx.set_fonts(f)
    }
}
pub fn run(root: PathBuf, minimize: bool, auto: bool) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([980., 720.])
            .with_min_inner_size([880., 640.])
            .with_icon(egui::IconData {
                rgba: shield_pixels(true, false),
                width: 64,
                height: 64,
            }),
        ..Default::default()
    };
    eframe::run_native(
        "SuperDPI-Turkey v1.0.2 — Akıllı Oto-Pilot DPI & DoH Çözücü",
        options,
        Box::new(move |cc| {
            let ctx = &cc.egui_ctx;
            ctx.set_visuals(egui::Visuals::dark());
            setup_fonts(ctx);
            let dir = root.join("config");
            let file = dir.join("settings.json");
            let s = Settings::parse(&fs::read_to_string(&file).unwrap_or_default());
            let save_error =
                (!file.exists() && s.save(&dir).is_err()) || superdpi_core::seed(&dir).is_err();
            let store = Arc::new(Store::open(&dir));
            let bus = start_worker(root, store.clone(), &s)?;
            let isp = if s.isp_detect_enabled {
                "İSS Algılanıyor..."
            } else {
                "İSS algılama kapalı"
            }
            .into();
            let mut app = App {
                dir,
                s,
                store,
                bus,
                tray: tray(ctx).ok(),
                tray_state: (false, false),
                tab: 0,
                active: None,
                shield: false,
                admin: win::admin(),
                startup: false,
                scan: false,
                busy: false,
                closed: false,
                close_after: None,
                isp,
                message: String::new(),
                save_error,
                logs: VecDeque::new(),
                progress: 0,
                probes: vec![],
                rule: String::new(),
                method: Micro,
                target: String::new(),
                openwrt: false,
                copied: None,
                minimize,
            };
            if auto {
                app.toggle()
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}

fn check_glyphs(ctx: &egui::Context, shape: &egui::Shape) -> Result<()> {
    match shape {
        egui::Shape::Vec(shapes) => {
            for child in shapes {
                check_glyphs(ctx, child)?;
            }
        }
        egui::Shape::Text(text) => {
            let job = &text.galley.job;
            for section in &job.sections {
                for c in job.text[section.byte_range.clone()]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                {
                    ensure!(
                        ctx.fonts(|fonts| fonts.has_glyph(&section.format.font_id, c)),
                        "Eksik glif U+{:04X}",
                        c as u32
                    );
                }
            }
        }
        _ => (),
    }
    Ok(())
}
pub fn check_layout() -> Result<()> {
    let ctx = egui::Context::default();
    setup_fonts(&ctx);
    check_tabs(&ctx)
}
#[test]
fn embedded_glyphs() {
    check_tabs(&egui::Context::default()).unwrap()
}
fn check_tabs(ctx: &egui::Context) -> Result<()> {
    let (jobs, _rx) = mpsc::channel();
    let (_tx, events) = mpsc::channel();
    let bus = Channel {
        jobs,
        events,
        cancel: Arc::default(),
        _watcher: None,
    };
    let store = Arc::new(Store::memory());
    store.edit(|routes| routes.record("test.example", Direct));
    let mut app = App {
        dir: PathBuf::new(),
        s: Settings::parse("{}"),
        store,
        bus,
        tray: None,
        tray_state: (false, false),
        tab: 0,
        active: None,
        shield: false,
        admin: false,
        startup: false,
        scan: false,
        busy: false,
        closed: false,
        close_after: None,
        isp: "Çevrimdışı".into(),
        message: String::new(),
        save_error: false,
        logs: VecDeque::new(),
        progress: 0,
        probes: vec![],
        rule: String::new(),
        method: Micro,
        target: String::new(),
        openwrt: false,
        copied: None,
        minimize: false,
    };
    for tab in 0..TABS.len() {
        app.tab = tab;
        app.active = (tab == 1).then(|| profiles()[2].id.clone());
        app.scan = tab == 2;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(980., 720.),
            )),
            ..Default::default()
        };
        let output = ctx.run(input, |ctx| app.render(ctx));
        ensure!(output.shapes.len() > 10, "Sekme çizilemedi");
        for item in &output.shapes {
            check_glyphs(ctx, &item.shape)?;
        }
    }
    for profile in profiles() {
        ensure!(
            ctx.fonts(|f| f.has_glyphs(
                &egui::FontId::proportional(12.),
                profile_title(&profile.name)
            )),
            "Profil adında eksik glif"
        );
    }
    Ok(())
}
