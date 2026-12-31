use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{io::Read, sync::LazyLock};
pub fn manifest() -> &'static Value {
    static V: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../../core/data/manifest.json")).expect("manifest")
    });
    &V
}
const FOLDER: &str = "engines/zapret";
const WINWS: &str = "engines/zapret/winws.exe";
fn files() -> &'static serde_json::Map<String, Value> {
    manifest()["ZAPRET_FILES"].as_object().expect("files")
}
fn hash(data: &[u8], expected: &str) -> Result<()> {
    ensure!(
        format!("{:x}", Sha256::digest(data)) == expected,
        "SHA256 doğrulanamadı"
    );
    Ok(())
}
pub fn verify(path: &Path, expected: &str) -> Result<()> {
    ensure!(path.metadata()?.len() <= 64 * 1024 * 1024);
    hash(&fs::read(path)?, expected)
}
fn verify_all(dir: &Path) -> Result<()> {
    for (file, expected) in files() {
        verify(&dir.join(file), expected.as_str().unwrap_or_default())?
    }
    Ok(())
}
pub fn check(root: &Path) -> Result<()> {
    verify_all(&root.join(FOLDER))
}
pub fn install(target: &Path, download: impl Fn(&str) -> Result<Vec<u8>>) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Dizin gerekli"))?;
    fs::create_dir_all(parent)?;
    let temp = tempfile::tempdir_in(parent)?;
    let stage = temp.path().join("new");
    let prefix = manifest()["ZAPRET_RAW_BASE"].as_str().expect("raw");
    for (file, expected) in files() {
        let bytes = download(&format!("{prefix}{file}"))?;
        hash(&bytes, expected.as_str().unwrap_or_default())?;
        atomic(&stage.join(file), &bytes)?;
    }
    fs::create_dir_all(target)?;
    for file in files().keys() {
        atomic(&target.join(file), &fs::read(stage.join(file))?)?
    }
    verify_all(target)
}
pub fn repair(root: &Path) -> Result<()> {
    if check(root).is_ok() {
        return Ok(());
    }
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .https_only(true)
        .user_agent("SuperDPI-Turkey")
        .timeout(Duration::from_secs(60))
        .build()?;
    install(&root.join(FOLDER), |url| {
        let mut b = vec![];
        client
            .get(url)
            .send()?
            .error_for_status()?
            .take(64 * 1024 * 1024)
            .read_to_end(&mut b)?;
        Ok(b)
    })
}
/// WinDivert stays loaded after winws exits and anti-cheat software may object to it.
/// Another program's copy of the driver is left alone.
pub(crate) fn unload_driver(root: &Path) {
    if uses_driver(&service_image("WinDivert"), root) {
        let _ = cmd("sc.exe", &["stop", "WinDivert"], 10);
    }
}
/// Read from the registry because sc.exe prints Turkish letters in the OEM code page.
fn service_image(name: &str) -> String {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"SYSTEM\CurrentControlSet\Services\{name}"))
        .and_then(|k| k.get_value("ImagePath"))
        .unwrap_or_default()
}
fn uses_driver(image: &str, root: &Path) -> bool {
    let ours = root.join(FOLDER).join("WinDivert64.sys").canonicalize();
    let loaded = Path::new(image.trim_start_matches(r"\??\")).canonicalize();
    matches!((ours, loaded), (Ok(a), Ok(b)) if a == b)
}
fn noninteractive(cmd: &mut Command) {
    cmd.creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
}
impl Windows {
    pub(crate) fn launch(&mut self, id: &str) -> Result<()> {
        ensure!(admin());
        let p = profile(id);
        ensure!(p.id == id && p.requires_admin);
        let root = self.root.clone();
        superdpi_core::seed(&root.join("config"))?;
        repair(&root)?;
        for spec in &p.commands {
            ensure!(spec.executable == WINWS);
            let mut cmd = Command::new(root.join(&spec.executable));
            for a in &spec.args {
                if let Some((flag, path)) = a.split_once('=')
                    && (path.starts_with("config/")
                        || path.trim_start_matches('@').starts_with("engines/"))
                {
                    let mut arg = std::ffi::OsString::from(format!(
                        "{flag}={}",
                        if path.starts_with('@') { "@" } else { "" }
                    ));
                    arg.push(root.join(path.trim_start_matches('@')));
                    cmd.arg(arg);
                } else {
                    cmd.arg(a);
                }
            }
            noninteractive(&mut cmd);
            let child = cmd.current_dir(root.join(&spec.cwd)).spawn()?;
            self.children.push(child);
        }
        thread::sleep(Duration::from_millis(750));
        self.perform(Action::Health)?;
        Ok(())
    }
}

#[test]
fn stderr_does_not_block() {
    let mut c = Command::new(system(r"WindowsPowerShell\v1.0\powershell.exe").unwrap());
    noninteractive(&mut c);
    let mut child = c
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::Error.Write(('x' * 2000000))",
        ])
        .spawn()
        .unwrap();
    assert!(child.stderr.is_none());
    assert!(child.wait().unwrap().success());
}
#[test]
fn only_our_driver() {
    let temp = tempfile::tempdir().unwrap();
    let install = |name: &str| {
        let root = temp.path().join(name);
        fs::create_dir_all(root.join(FOLDER)).unwrap();
        for file in ["WinDivert64.sys", "WinDivert64.sys.old"] {
            fs::write(root.join(FOLDER).join(file), b"").unwrap();
        }
        root
    };
    let (ours, other) = (install("İndirilenler Çağrı"), install("Other"));
    let image = |root: &Path, file: &str| format!(r"\??\{}\engines\zapret\{file}", root.display());
    let loaded = image(&ours, "WinDivert64.sys");
    assert!(uses_driver(&loaded, &ours));
    assert!(uses_driver(&loaded.replace("engines", "ENGINES"), &ours));
    assert!(!uses_driver(&loaded, &other));
    assert!(!uses_driver(&image(&ours, "WinDivert64.sys.old"), &ours));
    assert!(!uses_driver("", &ours));
}
#[test]
fn service_image_from_registry() {
    // Present on every Windows installation; a missing service must read as empty.
    assert!(service_image("Tcpip").to_lowercase().ends_with("tcpip.sys"));
    assert_eq!(service_image("SuperDPI_No_Such_Service"), "");
}
