use super::*;
use anyhow::bail;
use parking_lot::Mutex;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Instant,
};
use superdpi_core::{CONTROLS, Settings, profile, profiles};
use superdpi_net::{Forwarder, Probe, check_dns, probe_all};
use win::{Action, Machine, Pac, Windows};
pub enum Job {
    Start(String, bool),
    Stop,
    Scan(Vec<String>, bool),
    Test(Vec<String>),
    Check,
    Apply,
    Restore,
    Startup(bool, bool),
    Repair,
    Cleanup,
    Elevate,
    Refresh,
    Guard(bool),
    Quit,
}
pub enum Event {
    /// Active profile and whether the DNS shield is on.
    Status(Option<String>, bool),
    Log(String),
    Isp(String),
    Startup(bool),
    Message(String),
    Probes(Vec<Probe>),
    Progress(usize),
    Score(usize, String),
    Winner(Choice),
    Ready,
    ExitWarning(String),
    Closed,
}
pub struct Choice {
    pub index: usize,
    pub hits: usize,
    pub avg: f64,
    pub probes: Vec<Probe>,
}
impl Choice {
    pub fn better(&self, other: &Self) -> bool {
        self.hits > other.hits
            || self.hits == other.hits && (self.avg, self.index) < (other.avg, other.index)
    }
}
pub fn score(index: usize, probes: Vec<Probe>) -> Choice {
    let good = probes.iter().filter(|x| x.code.is_some());
    let hits = good.clone().count();
    let avg = if hits == 0 {
        9999.0
    } else {
        (good.map(|x| x.elapsed).sum::<u128>() as f64 * 10. / hits as f64).round() / 10.
    };
    Choice {
        index,
        hits,
        avg,
        probes,
    }
}
pub fn activate(
    best: Option<Choice>,
    cancelled: bool,
    start: impl FnOnce(usize) -> Result<()>,
) -> Result<Option<Choice>> {
    if cancelled {
        return Ok(None);
    }
    if let Some(ref b) = best {
        start(b.index)?
    }
    Ok(best)
}
pub(crate) fn complete_start(
    rt: &tokio::runtime::Runtime,
    proxy: &mut Option<Proxy>,
    start: impl FnOnce(Option<u16>) -> Result<()>,
) -> Result<()> {
    let result = start(proxy.as_ref().map(|p| p.addr.port()));
    if result.is_err()
        && let Some(p) = proxy.take()
    {
        rt.block_on(p.stop());
    }
    result
}
pub(crate) fn complete_shield(
    rt: &tokio::runtime::Runtime,
    current: &mut Option<Forwarder>,
    f: Forwarder,
    result: Result<()>,
    backup: bool,
) -> Result<()> {
    // A failed rollback needs the listener until a retry succeeds.
    if result.is_err() && !backup {
        rt.block_on(f.stop())
    } else {
        *current = Some(f);
    }
    result
}
struct Worker {
    win: Windows,
    rt: tokio::runtime::Runtime,
    proxy: Option<Proxy>,
    forwarder: Option<Forwarder>,
    pac: Arc<Mutex<Pac>>,
    active: Option<String>,
    guard: bool,
    store: Arc<Store>,
    tx: Sender<Event>,
    cancel: Arc<AtomicBool>,
}
impl Worker {
    fn send(&self, e: Event) {
        let _ = self.tx.send(e);
    }
    fn stop(&mut self) -> Result<()> {
        let result = self.pac.lock().stop(&mut self.win);
        self.win.perform(Action::Stop)?;
        if let Some(p) = self.proxy.take() {
            self.rt.block_on(p.stop())
        }
        self.active = None;
        result
    }
    fn restore(&mut self) -> Result<String> {
        let saved = self.win.backup().try_exists()?;
        let report = win::recover(&mut self.win, saved)?;
        if let Some(f) = self.forwarder.take() {
            self.rt.block_on(f.stop())
        }
        Ok(report)
    }
    fn apply(&mut self) -> Result<()> {
        if self.forwarder.is_some() {
            return Ok(());
        }
        self.win.perform(Action::Admin)?;
        ensure!(
            !self.win.backup().try_exists()?,
            "Önce DNS yedeğini geri yükleyin."
        );
        let f = self.rt.block_on(Forwarder::start(53))?;
        let result = win::shield(&mut self.win, f.ipv6);
        complete_shield(
            &self.rt,
            &mut self.forwarder,
            f,
            result,
            self.win.backup().try_exists().unwrap_or(true),
        )
    }
    fn start(&mut self, id: &str, system: bool, auto: bool) -> Result<()> {
        let p = profile(id);
        if p.requires_admin {
            self.win.perform(Action::Admin)?;
            ensure!(
                !self.guard || self.win.perform(Action::Game)?.is_empty(),
                "Oyun Koruması etkin. Sürücüsüz profil seçin."
            )
        }
        self.stop()?;
        if auto && p.needs_clean_dns && self.rt.block_on(check_dns("www.roblox.com")) == Some(true)
        {
            self.apply()?
        }
        if p.uses_native_proxy {
            let tx = self.tx.clone();
            self.proxy = Some(self.rt.block_on(Proxy::start(
                if system { 8881 } else { 0 },
                self.store.clone(),
                p.smart_autopilot,
                Arc::new(move |s| {
                    let _ = tx.send(Event::Log(s));
                }),
            ))?);
        }
        complete_start(&self.rt, &mut self.proxy, |port| {
            win::engines(&mut self.win, id)?;
            if system
                && let Some(port) = port
                && let Err(e) = self.pac.lock().start(&mut self.win, port)
            {
                self.win.perform(Action::Stop)?;
                return Err(e);
            }
            Ok(())
        })?;
        self.active = Some(p.id.clone());
        Ok(())
    }
    fn port(&self) -> Option<u16> {
        self.proxy.as_ref().map(|p| p.addr.port())
    }
    fn scan(&mut self, sites: Vec<String>, auto: bool) -> Result<()> {
        self.stop()?;
        let mut best: Option<Choice> = None;
        let mut perfect = 0;
        let mut bad = self.rt.block_on(check_dns(
            sites.first().map_or("discord.com", String::as_str),
        )) == Some(true);
        if bad && auto && win::admin() && !self.cancel.load(Ordering::Acquire) {
            self.apply()?;
            bad = self.rt.block_on(check_dns("www.roblox.com")) == Some(true)
        }
        for (i, p) in profiles().iter().enumerate() {
            if self.cancel.load(Ordering::Acquire) {
                break;
            }
            self.send(Event::Progress(i + 1));
            if self.start(&p.id, false, false).is_err() {
                self.send(Event::Score(i, "Atlandı".into()));
                continue;
            }
            thread::sleep(Duration::from_millis(450));
            let port = self.port();
            let controls =
                self.rt
                    .block_on(probe_all(CONTROLS.map(str::to_owned).into(), port, false));
            if controls.iter().any(|r| r.code.is_none()) || self.cancel.load(Ordering::Acquire) {
                self.stop()?;
                self.send(Event::Score(i, "Atlandı".into()));
                continue;
            }
            let row = score(
                i,
                self.rt
                    .block_on(probe_all(sites.clone(), port, bad && p.needs_clean_dns)),
            );
            self.stop()?;
            self.send(Event::Score(
                i,
                format!("{}/{} Site | {:.0} ms", row.hits, sites.len(), row.avg),
            ));
            let full = row.hits == sites.len() && row.hits > 0;
            perfect += usize::from(full);
            let done = full && perfect >= 2 && row.avg < 450.;
            if row.hits > 0 && best.as_ref().is_none_or(|r| row.better(r)) {
                best = Some(row)
            }
            if done {
                break;
            }
        }
        let choice = activate(best, self.cancel.load(Ordering::Acquire), |idx| {
            self.start(&profiles()[idx].id, true, false)
        })?;
        if self.cancel.load(Ordering::Acquire) {
            self.stop()?;
            self.send(Event::Message("Tarama iptal edildi.".into()))
        } else if let Some(row) = choice {
            self.send(Event::Winner(row))
        } else {
            self.send(Event::Message("Uygun profil bulunamadı.".into()))
        }
        Ok(())
    }
    fn dispatch(&mut self, j: Job) -> Result<()> {
        match j {
            Job::Start(id, a) => self.start(&id, true, a)?,
            Job::Stop => self.stop()?,
            Job::Scan(s, a) => self.scan(s, a)?,
            Job::Test(s) => self.send(Event::Probes(self.rt.block_on(probe_all(
                s,
                self.port(),
                false,
            )))),
            Job::Check => self.send(Event::Message(
                match self.rt.block_on(check_dns("www.roblox.com")) {
                    Some(true) => "Sistem DNS yanıtı farklı. DNS müdahalesi olabilir.",
                    Some(false) => "DNS temiz.",
                    None => "Şifreli DoH yanıtı alınamadı.",
                }
                .into(),
            )),
            Job::Apply => {
                self.apply()?;
                self.send(Event::Message("Yerel DoH Kalkanı aktif.".into()))
            }
            Job::Restore => {
                let report = self.restore()?;
                self.send(Event::Message(format!(
                    "DNS ayarları geri alındı. {report}"
                )))
            }
            Job::Startup(want, high) => {
                let safe = self.win.protected();
                let result = win::autostart(&mut self.win, want, high, safe);
                let enabled = self.win.perform(Action::IsStartup)? != "no";
                self.send(Event::Startup(enabled));
                result?;
            }
            Job::Cleanup => {
                self.stop()?;
                self.win.perform(Action::Cleanup)?;
                self.send(Event::Message("Servis temizliği tamamlandı.".into()))
            }
            Job::Repair => {
                ensure!(self.active.is_none(), "Önce etkin profili durdurun.");
                self.win.perform(Action::Repair)?;
                self.send(Event::Message("SHA256 doğrulandı.".into()))
            }
            Job::Refresh => {
                self.store.refresh()?;
                self.send(Event::Message("Site listesi yenilendi.".into()))
            }
            Job::Guard(v) => self.guard = v,
            Job::Quit | Job::Elevate => {
                let mut warnings = Vec::new();
                if self.stop().is_err() {
                    warnings.push("Proxy ayarlarını kontrol edin.".to_owned());
                }
                if self.forwarder.is_some() || win::admin() {
                    match self.restore() {
                        Ok(s) if !s.is_empty() => warnings.push(s),
                        Err(e) => warnings.push(format!("DNS geri alınamadı. Yedek korundu. {e}")),
                        _ => (),
                    }
                    if let Some(f) = self.forwarder.take() {
                        self.rt.block_on(f.stop())
                    }
                }
                if self.store.flush().is_err() {
                    warnings.push("Öğrenilen kurallar kaydedilemedi.".into());
                }
                if matches!(j, Job::Elevate) && self.win.perform(Action::Elevate).is_err() {
                    warnings.push("Yönetici olarak başlatılamadı.".into());
                }
                if !warnings.is_empty() {
                    self.send(Event::ExitWarning(warnings.join(" ")));
                }
                self.send(Event::Closed);
            }
        }
        Ok(())
    }
    fn health(&mut self) -> Result<()> {
        if let Some(id) = self.active.as_ref()
            && profile(id).requires_admin
        {
            if self.win.perform(Action::Health).is_err() {
                self.stop()?;
                bail!("Motor kapandı.")
            }
            if self.guard && !self.win.perform(Action::Game)?.is_empty() {
                self.stop()?;
                self.win.perform(Action::Cleanup)?;
                self.start(&profiles()[0].id, true, false)?;
                self.send(Event::Message("Oyun Koruması sürücüsüz moda geçti.".into()))
            }
        }
        Ok(())
    }
    fn run(mut self, rx: Receiver<Job>) {
        if self.win.perform(Action::Check).is_err() {
            self.send(Event::Message(
                "Çekirdek motorları eksik. Sürücüsüz Motor hazır.".into(),
            ));
        }
        if let Ok(status) = self.win.perform(Action::IsStartup) {
            self.send(Event::Startup(status != "no"));
            if status == "unsafe" {
                self.send(Event::Message(
                    "Eski yüksek yetkili başlangıç görevini kaldırın.".into(),
                ))
            }
        }
        if self.win.backup().exists() {
            match self.restore() {
                Ok(s) if !s.is_empty() => self.send(Event::Message(s)),
                Err(e) => self.send(Event::Message(format!(
                    "DNS yedeği korunuyor. Yönetici olarak geri yükleyin. {e}"
                ))),
                _ => (),
            }
        }
        let mut health = Instant::now();
        let mut tick = Instant::now();
        loop {
            match rx.recv_timeout(Duration::from_millis(400)) {
                Ok(j) => {
                    let quit = matches!(j, Job::Quit | Job::Elevate);
                    let guard = matches!(j, Job::Guard(_));
                    let result = self.dispatch(j);
                    if let Err(e) = result {
                        self.send(Event::Message(format!("İşlem başarısız. {e}")))
                    } else if quit {
                        break;
                    }
                    self.send(Event::Status(self.active.clone(), self.forwarder.is_some()));
                    if !guard {
                        self.send(Event::Ready)
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                Err(_) => {
                    let _ = self.stop();
                    if self.forwarder.is_some() {
                        let _ = self.restore();
                    }
                    break;
                }
            }
            if health.elapsed() >= Duration::from_secs(5) {
                health = Instant::now();
                if let Err(e) = self.health() {
                    self.send(Event::Message(e.to_string()))
                }
                self.send(Event::Status(self.active.clone(), self.forwarder.is_some()))
            }
            if tick.elapsed() >= Duration::from_secs(10) {
                tick = Instant::now();
                if self.pac.lock().tick(&mut self.win).is_err() {
                    self.send(Event::Message("PAC ayarı yenilenemedi.".into()))
                }
            }
        }
    }
}
pub const ISP_URL: &str = "https://ipinfo.io/json";
#[test]
fn quit_after_restore_error() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir(root.path().join("config")).unwrap();
    let win = Windows::new(root.path().into());
    let backup = win.backup();
    std::fs::write(&backup, "invalid").unwrap();
    let (tx, rx) = mpsc::channel();
    let rt = runtime().unwrap();
    let f = rt.block_on(Forwarder::start(0)).unwrap();
    let port = f.port;
    let mut w = Worker {
        win,
        rt,
        proxy: None,
        forwarder: Some(f),
        pac: Arc::default(),
        active: None,
        guard: false,
        store: Arc::new(Store::memory()),
        tx,
        cancel: Arc::default(),
    };
    w.dispatch(Job::Quit).unwrap();
    assert!(matches!(rx.try_recv(), Ok(Event::ExitWarning(s)) if s.contains("DNS")));
    assert!(matches!(rx.try_recv(), Ok(Event::Closed)));
    assert!(backup.exists());
    assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok());
}
pub(crate) fn detect() -> Option<String> {
    let client = reqwest::blocking::Client::builder()
        .https_only(true)
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
        .ok()?;
    let data = client
        .get(ISP_URL)
        .send()
        .ok()?
        .error_for_status()
        .ok()?
        .json::<serde_json::Value>()
        .ok()?;
    let org = data["org"].as_str()?;
    let name = superdpi_core::isp(org);
    let asn = org.split_whitespace().next()?;
    Some(
        if asn.starts_with("AS") && asn[2..].parse::<u32>().is_ok() {
            format!("{name} ({asn})")
        } else {
            name
        },
    )
}
pub struct Channel {
    pub jobs: Sender<Job>,
    pub events: Receiver<Event>,
    pub cancel: Arc<AtomicBool>,
    pub(crate) _watcher: Option<win::Watcher>,
}
pub fn start_worker(root: PathBuf, store: Arc<Store>, s: &Settings) -> Result<Channel> {
    let (jobs, rx) = mpsc::channel();
    let (tx, events) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let pac = Arc::new(Mutex::new(Pac::default()));
    let watcher = Windows::new(root.clone());
    let hook = pac.clone();
    let w = win::watch_session(move || {
        let _ = hook.lock().session(&mut Windows::new(root.clone()), true);
    })?;
    if s.isp_detect_enabled {
        let t = tx.clone();
        thread::spawn(move || {
            let _ = t.send(Event::Isp(
                detect().unwrap_or_else(|| "Çevrimdışı / Tespit Edilemedi".into()),
            ));
        });
    }
    let worker = Worker {
        win: watcher,
        rt: runtime()?,
        proxy: None,
        forwarder: None,
        pac,
        active: None,
        guard: s.game_guard_enabled,
        tx,
        cancel: cancel.clone(),
        store,
    };
    thread::spawn(move || worker.run(rx));
    Ok(Channel {
        jobs,
        events,
        cancel,
        _watcher: Some(w),
    })
}

/// Needs administrator rights and changes system DNS for a few seconds.
/// Set SUPERDPI_TEST_ROOT to a copy of the app folder, never to the one in use.
#[cfg(all(test, feature = "live-tests"))]
#[test]
#[ignore = "administrator test"]
fn live_admin() {
    use std::net::ToSocketAddrs;
    let root = PathBuf::from(std::env::var_os("SUPERDPI_TEST_ROOT").expect("root"));
    assert!(win::admin());
    let (tx, rx) = mpsc::channel();
    let mut w = Worker {
        win: Windows::new(root),
        rt: runtime().unwrap(),
        proxy: None,
        forwarder: None,
        pac: Arc::default(),
        active: None,
        guard: true,
        store: Arc::new(Store::memory()),
        tx,
        cancel: Arc::default(),
    };
    assert_eq!(
        w.win.perform(Action::Game).unwrap(),
        "",
        "a game is running"
    );
    w.win.perform(Action::Check).unwrap();
    let resolve = |h: &str| {
        (h, 443)
            .to_socket_addrs()
            .map(|a| a.map(|a| a.ip().to_string()).collect::<Vec<_>>())
    };
    println!("DNS before {:?}", resolve("discord.com"));
    let shield = w.apply();
    println!(
        "shield {shield:?} DNS during {:?}",
        resolve("www.wattpad.com")
    );
    println!("clean {:?}", w.rt.block_on(check_dns("www.roblox.com")));
    println!("restore {:?}", w.restore());
    println!("DNS after {:?}", resolve("example.com"));
    let sites: Vec<String> = superdpi_core::TARGETS[..4]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for p in profiles().iter().filter(|p| p.requires_admin) {
        if let Err(e) = w.start(&p.id, false, false) {
            println!("PROFILE {} start failed: {e}", p.id);
            continue;
        }
        thread::sleep(Duration::from_millis(1200));
        let port = w.port();
        let rows = w.rt.block_on(probe_all(sites.clone(), port, true));
        let controls =
            w.rt.block_on(probe_all(CONTROLS.map(str::to_owned).into(), port, false));
        let health = w.win.perform(Action::Health).is_ok();
        w.stop().unwrap();
        let driver = std::process::Command::new("sc.exe")
            .args(["query", "WinDivert"])
            .output()
            .unwrap();
        println!("driver loaded after stop: {}", driver.status.success());
        let ok = |v: &[Probe]| v.iter().filter(|p| p.code.is_some()).count();
        println!(
            "PROFILE {} blocked {}/{} controls {}/{} alive {health} missed {:?}",
            p.id,
            ok(&rows),
            rows.len(),
            ok(&controls),
            controls.len(),
            rows.iter()
                .filter(|p| p.code.is_none())
                .map(|p| &p.host)
                .collect::<Vec<_>>()
        );
    }
    w.win.perform(Action::Cleanup).unwrap();
    drop(rx);
    shield.unwrap();
}
