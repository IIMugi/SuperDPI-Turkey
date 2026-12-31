#![deny(unsafe_op_in_unsafe_fn)]
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use superdpi_core::{atomic, game, profile};
mod dns;
mod engine;
mod native;
pub use dns::*;
pub use engine::*;
pub use native::*;
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    ReadProxy,
    SetPac(u16),
    RemovePac(u16),
    Admin,
    Backup,
    DropBackup,
    Recovery(bool),
    Apply(bool),
    Restore,
    StartupTask(bool),
    Run(bool),
    Launch(String),
    Stop,
    Repair,
    Check,
    Game,
    Health,
    Cleanup,
    Elevate,
    IsStartup,
}
pub trait Machine {
    fn perform(&mut self, op: Action) -> Result<String>;
}
#[derive(Default, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub url: String,
    pub manual: bool,
    pub once: String,
}
pub fn pac_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/proxy.pac")
}
fn reset_command(condition: &str) -> String {
    format!(
        r#"powershell -NoP -NonI -W Hidden -C "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings';if((Get-ItemProperty $k).AutoConfigURL {condition}){{Remove-ItemProperty $k AutoConfigURL}}""#
    )
}
pub fn runonce(port: u16) -> String {
    reset_command(&format!("-eq '{}'", pac_url(port)))
}
fn python_runonce(port: u16) -> String {
    reset_command(&format!("-like '*:{port}/proxy.pac'"))
}
#[derive(Default)]
pub struct Pac(Option<u16>);
impl Pac {
    pub fn start(&mut self, m: &mut impl Machine, port: u16) -> Result<()> {
        let cfg: ProxyConfig = serde_json::from_str(&m.perform(Action::ReadProxy)?)?;
        ensure!(
            !cfg.manual
                && (cfg.url.is_empty() || cfg.url == pac_url(port))
                && (cfg.once.is_empty()
                    || cfg.once == runonce(port)
                    || cfg.once == python_runonce(port)),
            "Manuel proxy veya başka bir PAC kaydı etkin."
        );
        m.perform(Action::SetPac(port))?;
        self.0 = Some(port);
        Ok(())
    }
    pub fn tick(&mut self, m: &mut impl Machine) -> Result<()> {
        if let Some(port) = self.0 {
            let cfg: ProxyConfig = serde_json::from_str(&m.perform(Action::ReadProxy)?)?;
            if cfg.url.is_empty() && !cfg.manual {
                self.start(m, port)?
            }
        }
        Ok(())
    }
    pub fn stop(&mut self, m: &mut impl Machine) -> Result<()> {
        if let Some(port) = self.0 {
            m.perform(Action::RemovePac(port))?;
            self.0 = None;
        }
        Ok(())
    }
    pub fn session(&mut self, m: &mut impl Machine, end: bool) -> Result<()> {
        if end {
            self.stop(m)?
        }
        Ok(())
    }
}
pub fn autostart(m: &mut impl Machine, on: bool, high: bool, protected: bool) -> Result<()> {
    if on && high && protected {
        m.perform(Action::Admin)?;
        m.perform(Action::StartupTask(true))?;
        m.perform(Action::Run(false))?;
    } else {
        m.perform(Action::Run(on))?;
        m.perform(Action::StartupTask(false))?;
    }
    Ok(())
}
pub fn engines(m: &mut impl Machine, id: &str) -> Result<()> {
    let p = profile(id);
    if p.requires_admin {
        m.perform(Action::Admin)?;
        if let Err(e) = m.perform(Action::Launch(id.into())) {
            m.perform(Action::Stop)?;
            return Err(e);
        }
    }
    Ok(())
}
#[derive(Default)]
pub struct DryRun {
    pub plan: Vec<Action>,
}
impl Machine for DryRun {
    fn perform(&mut self, op: Action) -> Result<String> {
        self.plan.push(op.clone());
        Ok(if op == Action::ReadProxy {
            serde_json::to_string(&ProxyConfig::default())?
        } else {
            String::new()
        })
    }
}
const INTERNET: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
const RESET: &str = "SuperDPI_SafeProxyReset";
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const TASK: &str = "SuperDPI_Hybrid_AutoStart";
fn read(path: &str, key: &str) -> Result<String> {
    let hk = RegKey::predef(HKEY_CURRENT_USER);
    match hk.open_subkey(path).and_then(|k| k.get_value(key)) {
        Ok(s) => Ok(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}
fn set(path: &str, key: &str, v: Option<&str>) -> Result<()> {
    let hk = RegKey::predef(HKEY_CURRENT_USER);
    if let Some(s) = v {
        hk.create_subkey(path)?.0.set_value(key, &s)?
    } else if !read(path, key)?.is_empty() {
        hk.open_subkey_with_flags(path, KEY_SET_VALUE)?
            .delete_value(key)?
    }
    Ok(())
}
fn proxy_config() -> Result<ProxyConfig> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(INTERNET, KEY_READ)?;
    let manual = match key.get_value::<u32, _>("ProxyEnable") {
        Ok(v) => v != 0,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.into()),
    };
    Ok(ProxyConfig {
        url: read(INTERNET, "AutoConfigURL")?,
        manual,
        once: read(ONCE, RESET)?,
    })
}
fn system(name: &str) -> Result<PathBuf> {
    Ok(system_dir()?.join(name))
}
fn cmd(exe: &str, args: &[&str], secs: u64) -> Result<String> {
    let mut child = Command::new(system(exe)?)
        .args(args)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stream = child
        .stdout
        .take()
        .ok_or_else(|| anyhow::anyhow!("Çıktı yok"))?;
    let reader = thread::spawn(move || {
        use std::io::Read;
        let mut data = Vec::new();
        stream.read_to_end(&mut data).map(|_| data)
    });
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if start.elapsed() > Duration::from_secs(secs) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("Sistem işlemi zaman aşımı")
        }
        thread::sleep(Duration::from_millis(25))
    };
    ensure!(status.success(), "Sistem işlemi başarısız");
    let bytes = reader
        .join()
        .map_err(|_| anyhow::anyhow!("Çıktı okunamadı"))??;
    Ok(String::from_utf8_lossy(&bytes)
        .trim()
        .trim_start_matches('\u{feff}')
        .into())
}
fn task(args: &[&str]) -> Result<String> {
    cmd("schtasks.exe", args, 30)
}
/// Takes a resolved path. A junction that points to Program Files today could be
/// redirected later without administrator rights.
fn startup_command(real: &Path) -> String {
    let real = real.to_string_lossy();
    let real = match real.strip_prefix(r"\\?\UNC\") {
        Some(share) => format!(r"\\{share}"),
        None => real.trim_start_matches(r"\\?\").to_owned(),
    };
    format!("\"{real}\" --minimized --autostart-connect")
}
#[test]
fn program_files_check_does_not_follow_junctions() {
    let temp = tempfile::tempdir().unwrap();
    let link = temp.path().join("link");
    let programs = std::env::var("ProgramFiles").unwrap();
    let args = ["/c", "mklink", "/J", link.to_str().unwrap(), &programs];
    cmd("cmd.exe", &args, 10).unwrap();
    let seen = (
        protected(&link),
        in_program_files(&link),
        in_program_files(&link.canonicalize().unwrap()),
    );
    // Drop the link itself first, so cleanup never meets Program Files.
    fs::remove_dir(&link).unwrap();
    assert_eq!(seen, (true, false, true));
}
#[test]
fn startup_command_resolves_junctions() {
    let temp = tempfile::tempdir().unwrap();
    let (real, link) = (temp.path().join("Gerçek"), temp.path().join("link"));
    fs::create_dir(&real).unwrap();
    fs::write(real.join("app.exe"), b"").unwrap();
    let paths = [link.to_str().unwrap(), real.to_str().unwrap()];
    cmd("cmd.exe", &["/c", "mklink", "/J", paths[0], paths[1]], 10).unwrap();
    let command = startup_command(&link.join("app.exe").canonicalize().unwrap());
    assert!(command.ends_with(r#"\Gerçek\app.exe" --minimized --autostart-connect"#));
    assert!(!command.contains(r"\\?\") && !command.contains(r"\link\"));
}
fn task_exists(name: &str) -> bool {
    task(&["/Query", "/TN", name]).is_ok()
}
fn remove_task(name: &str) -> Result<()> {
    if task_exists(name) {
        task(&["/Delete", "/TN", name, "/F"])?;
    }
    Ok(())
}
pub struct Windows {
    root: PathBuf,
    children: Vec<Child>,
}
impl Windows {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            children: vec![],
        }
    }
    fn stop(&mut self) {
        if self.children.is_empty() {
            return;
        }
        for mut p in self.children.drain(..) {
            let _ = p.kill();
            let _ = p.wait();
        }
        unload_driver(&self.root);
    }
    pub fn backup(&self) -> PathBuf {
        self.root.join("config/dns_backup.json")
    }
    pub fn protected(&self) -> bool {
        protected(&self.root)
    }
}
impl Drop for Windows {
    fn drop(&mut self) {
        self.stop()
    }
}
impl Machine for Windows {
    fn perform(&mut self, op: Action) -> Result<String> {
        let exe = || -> Result<PathBuf> { Ok(std::env::current_exe()?.canonicalize()?) };
        match op {
            Action::ReadProxy => return Ok(serde_json::to_string(&proxy_config()?)?),
            Action::SetPac(port) => {
                set(ONCE, RESET, Some(&runonce(port)))?;
                if let Err(e) = set(INTERNET, "AutoConfigURL", Some(&pac_url(port))) {
                    let _ = set(ONCE, RESET, None);
                    return Err(e);
                }
                notify();
            }
            Action::RemovePac(port) => {
                let cfg = proxy_config()?;
                if cfg.url == pac_url(port) {
                    set(INTERNET, "AutoConfigURL", None)?;
                    notify()
                }
                if cfg.once == runonce(port) {
                    set(ONCE, RESET, None)?;
                }
            }
            Action::Admin => ensure!(admin(), "Yönetici yetkisi gereklidir."),
            Action::Backup => backup(&self.backup())?,
            Action::DropBackup => fs::remove_file(self.backup())?,
            Action::Recovery(true) => {
                task(&[
                    "/Create", "/TN", DNS_TASK, "/TR", RECOVERY, "/SC", "ONSTART", "/RU", "SYSTEM",
                    "/RL", "HIGHEST", "/F",
                ])?;
            }
            Action::Recovery(false) => remove_task(DNS_TASK)?,
            Action::Apply(v6) => apply_dns(&self.backup(), v6)?,
            Action::Restore => return restore_dns(&self.backup()),
            Action::StartupTask(true) => {
                // Check and register the same resolved path.
                let exe = exe()?;
                ensure!(in_program_files(&exe) && admin(), "Korunan klasör gerekli");
                task(&[
                    "/Create",
                    "/TN",
                    TASK,
                    "/TR",
                    &startup_command(&exe),
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                ])?;
            }
            Action::StartupTask(false) => remove_task(TASK)?,
            Action::Run(v) => set(
                RUN,
                "SuperDPI-Turkey",
                v.then(exe)
                    .transpose()?
                    .map(|exe| startup_command(&exe))
                    .as_deref(),
            )?,
            Action::IsStartup => {
                return Ok(if task_exists(TASK) && !self.protected() {
                    "unsafe"
                } else if !read(RUN, "SuperDPI-Turkey")?.is_empty() || task_exists(TASK) {
                    "yes"
                } else {
                    "no"
                }
                .into());
            }
            Action::Check => check(&self.root)?,
            Action::Repair => repair(&self.root)?,
            Action::Stop => self.stop(),
            Action::Launch(id) => self.launch(&id)?,
            Action::Game => return Ok(running_game().unwrap_or_default().into()),
            Action::Health => {
                for child in &mut self.children {
                    ensure!(child.try_wait()?.is_none(), "Motor kapandı")
                }
            }
            Action::Elevate => elevate()?,
            Action::Cleanup => {
                ensure!(admin(), "Yönetici yetkisi gereklidir.");
                for name in [
                    "GoodbyeDPI",
                    "zapret",
                    "winws1",
                    "winws2",
                    "WinDivert",
                    "WinDivert14",
                ] {
                    if cmd("sc.exe", &["query", name], 5).is_ok() {
                        let _ = cmd("sc.exe", &["stop", name], 10);
                    }
                }
            }
        }
        Ok(String::new())
    }
}

impl Action {
    pub fn explain(&self) -> String {
        let start = "SuperDPI-Turkey.exe --minimized --autostart-connect";
        match self {
            Self::ReadProxy => format!(r"HKCU\{INTERNET} altında ProxyEnable ve AutoConfigURL oku. RunOnce değerini denetle."),
            Self::SetPac(p) => format!(r"HKCU\{ONCE}\{RESET} için temizlik kaydı oluştur. AutoConfigURL = {}. WinINet 39 ve 37.",pac_url(*p)),
            Self::RemovePac(p) => format!("Yalnız {} ve eşleşen RunOnce kaydını kaldır.",pac_url(*p)),
            Self::Admin => "Yönetici yetkisini denetle.".into(),
            Self::Backup => r"Etkin fiziksel ağ kartlarının DNS ayarlarını config\dns_backup.json içine yedekle.".into(),
            Self::DropBackup => "Başarıyla geri alınan veya uygulanmamış DNS yedeğini kaldır.".into(),
            Self::Recovery(true) => format!("{DNS_TASK} görevini SYSTEM ONSTART olarak oluştur. Açılışta yerel DNS çiftini bulup iki adres ailesini sıfırla."),
            Self::Recovery(false) => format!("{DNS_TASK} görevini kaldır."),
            Self::Apply(v6) => format!("Yedekteki kartlara 127.0.0.1, 8.8.8.8{} uygula. DNS önbelleğini temizle.",if *v6{", ::1"}else{""}),
            Self::Restore => "Yedekteki bağdaştırıcıları doğrula ve DNS ayarlarını geri yükle.".into(),
            Self::StartupTask(true)=>format!("Korunan dizinde {TASK} ONLOGON HIGHEST görevi oluştur. {start}"),
            Self::StartupTask(false)=>format!("{TASK} görevini kaldır."),
            Self::Run(true)=> format!(r"HKCU\{RUN}\SuperDPI-Turkey = {start}"),
            Self::Run(false)=> format!(r"HKCU\{RUN}\SuperDPI-Turkey kaydını kaldır."),
            Self::Launch(id)=>format!("{} profilinin SHA256 değerlerini denetle. Başlatılacak komutlar {:#?}", id,profile(id).commands),
            Self::Stop=> "Yalnız bu örneğin başlattığı motorları ve yüklediği WinDivert sürücüsünü durdur.".into(),
            Self::Repair=> "Eksik veya değişmiş motorları geçici dizine indir, SHA256 denetiminden sonra kur.".into(),
            Self::Check=> "Motor dosyalarını doğrula.".into(),
            Self::Game=> "Süreç listesinde oyun ara.".into(),
            Self::Health=> "Motorların çalıştığını denetle.".into(),
            Self::Cleanup=> "Varsa GoodbyeDPI, zapret, winws1, winws2, WinDivert ve WinDivert14 hizmetlerini durdurmayı dene.".into(),
            Self::Elevate=> "UAC ile yönetici olarak yeniden başlat.".into(),
            Self::IsStartup=> "Başlangıç kaydını sorgula.".into(),
        }
    }
}
