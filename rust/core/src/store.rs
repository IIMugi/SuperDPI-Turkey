use super::{base, clean, domain, valid};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
pub const SAFE: &str = include_str!("../../../config/safe_direct_hosts.txt");
pub const SEED: &str = include_str!("../../../config/auto_blocked_hosts.default.txt");
pub const CONTROLS: [&str; 2] = ["www.cloudflare.com", "www.instagram.com"];
pub const TARGETS: [&str; 5] = [
    "www.roblox.com",
    "www.wattpad.com",
    "discord.com",
    "pastebin.com",
    "newgrounds.com",
];

pub fn atomic(file: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = file.parent().ok_or(io::ErrorKind::InvalidInput)?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    for i in 1..=5 {
        match tmp.persist(file) {
            Ok(_) => return Ok(()),
            Err(e) if e.error.kind() == io::ErrorKind::PermissionDenied && i < 5 => {
                tmp = e.file;
                thread::sleep(Duration::from_millis(i * 50))
            }
            Err(e) => return Err(e.error),
        }
    }
    Err(io::ErrorKind::PermissionDenied.into())
}
pub fn seed(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    for (file, default) in [
        (
            "auto_blocked_hosts.txt",
            fs::read_to_string(dir.join("auto_blocked_hosts.default.txt"))
                .unwrap_or_else(|_| SEED.into()),
        ),
        ("safe_direct_hosts.txt", SAFE.to_string()),
    ] {
        let path = dir.join(file);
        if !path.exists() {
            fs::File::create_new(path)?.write_all(default.as_bytes())?;
        }
    }
    Ok(())
}
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Settings {
    pub active_profile_id: String,
    pub auto_apply_doh: bool,
    pub minimize_to_tray: bool,
    pub game_guard_enabled: bool,
    pub isp_detect_enabled: bool,
    pub custom_domains: Vec<String>,
    pub last_scan_summary: String,
    pub last_best_latency_ms: f64,
    pub profile_scores: BTreeMap<String, String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            active_profile_id: "smart_autopilot_proxy".into(),
            auto_apply_doh: true,
            minimize_to_tray: true,
            game_guard_enabled: true,
            isp_detect_enabled: true,
            custom_domains: vec![],
            last_scan_summary: "Akıllı Oto-Pilot hazır — Başlatmanız yeterli!".into(),
            last_best_latency_ms: 0.,
            profile_scores: BTreeMap::new(),
            extra: BTreeMap::new(),
        }
    }
}
impl Settings {
    pub fn parse(raw: &str) -> Self {
        let mut s = Self::default();
        let Ok(Value::Object(mut v)) = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        else {
            return s;
        };
        macro_rules! set {
            ($($k:ident),*) => {
                $(if let Some(a) = v.remove(stringify!($k)).and_then(|x| serde_json::from_value(x).ok()) {
                    s.$k = a;
                })*
            }
        }
        set!(
            active_profile_id,
            auto_apply_doh,
            minimize_to_tray,
            game_guard_enabled,
            isp_detect_enabled,
            last_scan_summary,
            last_best_latency_ms
        );
        // A profile can disappear between versions, like the GoodbyeDPI ones in 2.0.
        s.active_profile_id = crate::profile(&s.active_profile_id).id.clone();
        if let Some(Value::Array(a)) = v.remove("custom_domains") {
            s.custom_domains = a.iter().filter_map(|x| domain(x.as_str()?)).collect();
        }
        if let Some(Value::Object(a)) = v.remove("profile_scores") {
            s.profile_scores = a
                .into_iter()
                .filter_map(|(k, v)| Some((k, v.as_str()?.to_owned())))
                .collect()
        }
        s.extra = v.into_iter().collect();
        s
    }
    pub fn domains(&self) -> Vec<String> {
        let mut a: Vec<_> = TARGETS.map(String::from).into();
        for d in &self.custom_domains {
            if !a.contains(d) {
                a.push(d.clone())
            }
        }
        a
    }
    pub fn save(&self, dir: &Path) -> io::Result<()> {
        atomic(
            &dir.join("settings.json"),
            &serde_json::to_vec_pretty(self)?,
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strategy {
    #[serde(rename = "DIRECT")]
    Direct,
    #[serde(rename = "SPLIT_FAST")]
    Fast,
    #[serde(rename = "MICRO_2B")]
    Micro,
    #[serde(rename = "TLS_RECORD")]
    Record,
}
#[derive(Default)]
pub struct Routes {
    pub saved: BTreeMap<String, Strategy>,
    pending: BTreeMap<String, Strategy>,
    safe: BTreeSet<String>,
    extra: BTreeMap<String, Value>,
    added: BTreeSet<String>,
    dirty: bool,
    invalid: bool,
}
impl Routes {
    fn load(dir: &Path) -> Self {
        let mut r = Self::default();
        let safe =
            fs::read_to_string(dir.join("safe_direct_hosts.txt")).unwrap_or_else(|_| SAFE.into());
        r.safe = safe.lines().filter(|s| valid(s.trim())).map(base).collect();
        match fs::read_to_string(dir.join("learned_domains.json")) {
            Ok(s) => {
                if let Ok(Value::Object(v)) = serde_json::from_str(s.trim_start_matches('\u{feff}'))
                {
                    for (host, value) in v {
                        let h = clean(&host);
                        if (valid(&h) || h.parse::<std::net::IpAddr>().is_ok())
                            && let Ok(st) = serde_json::from_value(value.clone())
                        {
                            r.saved.insert(h, st);
                        } else {
                            r.extra.insert(host, value);
                        }
                    }
                } else {
                    r.invalid = true
                }
            }
            Err(e) => r.invalid = e.kind() != io::ErrorKind::NotFound,
        }
        r
    }
    pub fn get(&self, h: &str) -> Option<Strategy> {
        let h = clean(h);
        let b = base(&h);
        if self.safe.contains(&b)
            || [
                ".gov.tr", ".edu.tr", ".bel.tr", ".pol.tr", ".tsk.tr", ".k12.tr",
            ]
            .iter()
            .any(|s| h.ends_with(s))
        {
            return Some(Strategy::Direct);
        }
        self.pending
            .get(&h)
            .or_else(|| self.saved.get(&h))
            .or_else(|| self.saved.get(&b))
            .copied()
    }
    pub fn stage(&mut self, h: &str, s: Strategy) {
        self.pending.insert(clean(h), s);
    }
    pub fn discard(&mut self, h: &str) {
        self.pending.remove(&clean(h));
    }
    pub fn settle(&mut self, h: &str, s: Strategy) {
        if self.pending.remove(&clean(h)).is_some() {
            self.record(h, s)
        }
    }
    pub fn record(&mut self, h: &str, s: Strategy) {
        let h = clean(h);
        if !valid(&h) && h.parse::<std::net::IpAddr>().is_err() {
            return;
        }
        self.pending.remove(&h);
        let b = base(&h);
        let key = if h != b
            && s == Strategy::Direct
            && self.saved.get(&b).is_some_and(|x| *x != Strategy::Direct)
        {
            h
        } else {
            if h != b {
                self.dirty |= self.saved.remove(&h).is_some()
            }
            b
        };
        if self.saved.insert(key.clone(), s) != Some(s) {
            self.dirty = true;
            if s != Strategy::Direct && valid(&key) {
                self.added.insert(key);
            }
        }
    }
    pub fn remove(&mut self, h: &str) {
        let key = clean(h);
        self.pending.remove(&key);
        self.saved.remove(&key);
        self.dirty = true;
    }
    pub fn clear(&mut self) {
        self.pending.clear();
        self.saved.clear();
        self.dirty = true;
    }
}
struct Shared {
    dir: PathBuf,
    r: Mutex<Routes>,
    error: Mutex<bool>,
}
impl Shared {
    fn persist(&self) -> io::Result<()> {
        let (payload, added) = {
            let mut r = self.r.lock();
            if !r.dirty {
                return Ok(());
            }
            if r.invalid {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut p = r.extra.clone();
            for (k, v) in &r.saved {
                p.insert(k.clone(), serde_json::to_value(v)?);
            }
            r.dirty = false;
            (p, std::mem::take(&mut r.added))
        };
        let result = (|| {
            atomic(
                &self.dir.join("learned_domains.json"),
                &serde_json::to_vec_pretty(&payload)?,
            )?;
            if !added.is_empty() {
                seed(&self.dir)?;
                let path = self.dir.join("auto_blocked_hosts.txt");
                let mut list = fs::read_to_string(&path)?;
                let known: BTreeSet<_> = list.lines().map(clean).collect();
                if !list.ends_with('\n') {
                    list.push('\n')
                }
                for a in added.difference(&known) {
                    list.push_str(a);
                    list.push('\n')
                }
                atomic(&path, list.as_bytes())?;
            }
            Ok(())
        })();
        *self.error.lock() = result.is_err();
        if result.is_err() {
            let mut r = self.r.lock();
            r.dirty = true;
            r.added.extend(added)
        }
        result
    }
}
enum Msg {
    Write,
    Flush(mpsc::Sender<io::Result<()>>),
}
pub struct Store {
    shared: Arc<Shared>,
    tx: Option<mpsc::SyncSender<Msg>>,
}
impl Store {
    pub fn open(dir: &Path) -> Self {
        let r = Routes::load(dir);
        let shared = Arc::new(Shared {
            dir: dir.into(),
            error: Mutex::new(r.invalid),
            r: Mutex::new(r),
        });
        let w = shared.clone();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::spawn(move || {
            while let Ok(msg) = rx.recv() {
                match msg {
                    Msg::Write => {
                        thread::sleep(Duration::from_millis(200));
                        let _ = w.persist();
                    }
                    Msg::Flush(tx) => {
                        let _ = tx.send(w.persist());
                    }
                }
            }
            let _ = w.persist();
        });
        Self {
            shared,
            tx: Some(tx),
        }
    }
    pub fn memory() -> Self {
        Self {
            shared: Arc::new(Shared {
                dir: PathBuf::new(),
                r: Mutex::new(Routes::default()),
                error: Mutex::new(false),
            }),
            tx: None,
        }
    }
    pub fn failed(&self) -> bool {
        *self.shared.error.lock()
    }
    pub fn get(&self, h: &str) -> Option<Strategy> {
        self.shared.r.lock().get(h)
    }
    pub fn snapshot(&self) -> BTreeMap<String, Strategy> {
        self.shared.r.lock().saved.clone()
    }
    pub fn edit(&self, f: impl FnOnce(&mut Routes)) {
        let mut r = self.shared.r.lock();
        f(&mut r);
        if r.dirty
            && let Some(tx) = &self.tx
        {
            let _ = tx.try_send(Msg::Write);
        }
    }
    pub fn refresh(&self) -> io::Result<()> {
        if self.tx.is_none() {
            return Ok(());
        }
        self.flush()?;
        let mut current = self.shared.r.lock();
        // Don't overwrite edits that arrived while waiting for the writer.
        if current.dirty {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut loaded = Routes::load(&self.shared.dir);
        if loaded.invalid {
            *self.shared.error.lock() = true;
            return Err(io::ErrorKind::InvalidData.into());
        }
        loaded.pending = std::mem::take(&mut current.pending);
        *current = loaded;
        *self.shared.error.lock() = false;
        Ok(())
    }
    pub fn flush(&self) -> io::Result<()> {
        let (tx, rx) = mpsc::channel();
        let Some(sender) = &self.tx else {
            return Ok(());
        };
        sender
            .send(Msg::Flush(tx))
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        rx.recv().map_err(|_| io::ErrorKind::BrokenPipe)?
    }
}
