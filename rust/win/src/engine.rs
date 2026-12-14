use super::*;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::{Cursor, Read},
    sync::LazyLock,
};
pub fn manifest() -> &'static Value {
    static V: LazyLock<Value> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../../core/data/manifest.json")).expect("manifest")
    });
    &V
}
fn files(z: bool) -> &'static serde_json::Map<String, Value> {
    manifest()[if z {
        "ZAPRET_FILES"
    } else {
        "GOODBYEDPI_FILES"
    }]
    .as_object()
    .expect("files")
}
fn folder(z: bool) -> &'static str {
    if z {
        "engines/zapret"
    } else {
        "engines/goodbyedpi"
    }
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
fn verify_group(dir: &Path, z: bool) -> Result<()> {
    for (file, expected) in files(z) {
        verify(&dir.join(file), expected.as_str().unwrap_or_default())?
    }
    Ok(())
}
pub fn check(root: &Path) -> Result<()> {
    for z in [false, true] {
        verify_group(&root.join(folder(z)), z)?
    }
    Ok(())
}
pub fn install(target: &Path, z: bool, download: impl Fn(&str) -> Result<Vec<u8>>) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("Dizin gerekli"))?;
    fs::create_dir_all(parent)?;
    let temp = tempfile::tempdir_in(parent)?;
    let stage = temp.path().join("new");
    let write = |rel: &str, b: &[u8]| -> Result<()> {
        hash(b, files(z)[rel].as_str().unwrap_or_default())?;
        let dest = stage.join(rel);
        atomic(&dest, b)?;
        Ok(())
    };
    if z {
        let prefix = manifest()["ZAPRET_RAW_BASE"].as_str().expect("raw");
        for rel in files(true).keys() {
            write(rel, &download(&format!("{prefix}{rel}"))?)?
        }
    } else {
        let data = download(manifest()["GOODBYEDPI_ZIP_URL"].as_str().expect("url"))?;
        hash(
            &data,
            manifest()["GOODBYEDPI_ZIP_SHA256"]
                .as_str()
                .expect("digest"),
        )?;
        let mut zip = zip::ZipArchive::new(Cursor::new(data))?;
        for rel in files(false).keys() {
            let name = zip
                .file_names()
                .find(|n| *n == rel || n.ends_with(&format!("/{rel}")))
                .ok_or_else(|| anyhow::anyhow!("Eksik motor dosyası"))?
                .to_string();
            let mut bytes = vec![];
            zip.by_name(&name)?
                .take(64 * 1024 * 1024)
                .read_to_end(&mut bytes)?;
            write(rel, &bytes)?;
        }
    }
    verify_group(&stage, z)?;
    fs::create_dir_all(target)?;
    for file in files(z).keys() {
        atomic(&target.join(file), &fs::read(stage.join(file))?)?
    }
    verify_group(target, z)
}
pub fn repair(root: &Path) -> Result<()> {
    let client = reqwest::blocking::Client::builder()
        .no_proxy()
        .https_only(true)
        .user_agent("SuperDPI-Turkey")
        .timeout(Duration::from_secs(60))
        .build()?;
    for z in [false, true] {
        let dir = root.join(folder(z));
        if verify_group(&dir, z).is_err() {
            install(&dir, z, |url| {
                let mut b = vec![];
                client
                    .get(url)
                    .send()?
                    .error_for_status()?
                    .take(64 * 1024 * 1024)
                    .read_to_end(&mut b)?;
                Ok(b)
            })?
        }
    }
    check(root)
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
        if !root.join("engines/zapret/winws.exe").exists()
            || !root
                .join("engines/goodbyedpi/x86_64/goodbyedpi.exe")
                .exists()
        {
            repair(&root)?
        }
        for spec in &p.commands {
            let z = spec.executable == "engines/zapret/winws.exe";
            ensure!(z || spec.executable == "engines/goodbyedpi/x86_64/goodbyedpi.exe");
            verify_group(&root.join(folder(z)), z)?;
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
