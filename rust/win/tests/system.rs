use anyhow::{Result, bail};
use superdpi_core::profile;
use superdpi_win::*;
#[derive(Default)]
struct Fake {
    pub seen: Vec<Action>,
    fail: Vec<Action>,
    proxy: ProxyConfig,
    admin: bool,
    saved: bool,
}
impl Machine for Fake {
    fn perform(&mut self, op: Action) -> Result<String> {
        self.seen.push(op.clone());
        if self.fail.contains(&op) {
            bail!("failure")
        }
        match op {
            Action::ReadProxy => Ok(serde_json::to_string(&self.proxy)?),
            Action::SetPac(port) => {
                self.proxy.url = pac_url(port);
                self.proxy.once = runonce(port);
                Ok(String::new())
            }
            Action::RemovePac(port) => {
                if self.proxy.url == pac_url(port) {
                    self.proxy.url.clear();
                }
                if self.proxy.once == runonce(port) {
                    self.proxy.once.clear();
                }
                Ok(String::new())
            }
            Action::Admin if !self.admin => bail!("denied"),
            Action::Backup => {
                self.saved = true;
                Ok(String::new())
            }
            Action::DropBackup => {
                self.saved = false;
                Ok(String::new())
            }
            _ => Ok(String::new()),
        }
    }
}
fn admin() -> Fake {
    Fake {
        admin: true,
        ..Fake::default()
    }
}
#[test]
fn foreign_proxy() {
    let mut b = admin();
    b.proxy.url = "http://foreign.example:5432/proxy.pac".into();
    let mut p = Pac::default();
    assert!(p.start(&mut b, 5432).is_err());
    p.stop(&mut b).unwrap();
    assert!(!b.proxy.url.is_empty());
    b.proxy.manual = true;
    b.proxy.url.clear();
    assert!(p.start(&mut b, 5432).is_err());
    assert!(!b.seen.contains(&Action::SetPac(5432)))
}
#[test]
fn watcher_stop() {
    let mut b = admin();
    let mut p = Pac::default();
    p.start(&mut b, 5890).unwrap();
    b.proxy.url.clear();
    b.proxy.manual = true;
    p.tick(&mut b).unwrap();
    assert!(b.proxy.url.is_empty());
    b.proxy.manual = false;
    p.tick(&mut b).unwrap();
    assert_eq!(b.proxy.url, pac_url(5890));
    p.stop(&mut b).unwrap();
    p.tick(&mut b).unwrap();
    assert!(b.proxy.url.is_empty())
}
#[test]
fn shutdown() {
    assert_ne!(window_class(12), window_class(13));
    let mut b = admin();
    let mut p = Pac::default();
    p.start(&mut b, 9500).unwrap();
    p.session(&mut b, false).unwrap();
    assert!(!b.proxy.url.is_empty());
    p.session(&mut b, true).unwrap();
    assert!(b.proxy.url.is_empty());
    p.start(&mut b, 9501).unwrap();
    b.proxy.once = runonce(9900);
    p.stop(&mut b).unwrap();
    assert_eq!(b.proxy.once, runonce(9900))
}
#[test]
fn python_runonce_migration() {
    let legacy = r#"powershell -NoP -NonI -W Hidden -C "$k='HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings';if((Get-ItemProperty $k).AutoConfigURL -like '*:51234/proxy.pac'){Remove-ItemProperty $k AutoConfigURL}""#;
    let mut f = admin();
    let mut p = Pac::default();
    for foreign in [
        legacy.replace("51234", "51235"),
        legacy.replace("powershell", "other"),
        format!("{legacy} extra"),
        runonce(51235),
    ] {
        f.proxy.once = foreign.clone();
        assert!(p.start(&mut f, 51234).is_err());
        assert_eq!(f.proxy.once, foreign);
    }
    f.proxy.once = legacy.into();
    f.proxy.url = pac_url(51234);
    f.proxy.manual = true;
    assert!(p.start(&mut f, 51234).is_err());
    f.proxy.manual = false;
    assert!(!f.seen.contains(&Action::SetPac(51234)));
    p.start(&mut f, 51234).unwrap();
    assert_eq!(f.proxy.once, runonce(51234));
    p.stop(&mut f).unwrap();
    assert!(f.proxy.once.is_empty());
}
#[test]
fn runonce_exact() {
    let s = runonce(62555);
    assert!(
        s.len() <= 260
            && s.contains(&pac_url(62555))
            && s.contains("Remove-ItemProperty")
            && !s.contains("-like")
    )
}
#[test]
fn task_required() {
    let mut b = admin();
    b.fail.push(Action::Recovery(true));
    assert!(shield(&mut b, true).is_err());
    assert!(!b.seen.contains(&Action::Apply(true)));
    assert!(!b.saved)
}
#[test]
fn backup_required() {
    let mut b = admin();
    b.fail.push(Action::Backup);
    assert!(shield(&mut b, true).is_err());
    assert_eq!(b.seen.last(), Some(&Action::Backup))
}
#[test]
fn rollback() {
    let mut b = admin();
    b.fail.push(Action::Apply(true));
    assert!(shield(&mut b, true).is_err());
    assert!(
        b.seen
            .ends_with(&[Action::Restore, Action::Recovery(false), Action::DropBackup])
    );
    assert!(!b.saved)
}
#[test]
fn rollback_double() {
    let mut b = admin();
    b.fail = vec![Action::Apply(false), Action::Restore];
    assert!(shield(&mut b, false).is_err());
    assert!(b.saved && !b.seen.contains(&Action::Recovery(false)));
    b.admin = false;
    assert!(restore(&mut b).is_err());
    assert!(b.saved)
}
#[test]
fn preserve_backup() {
    let mut b = admin();
    shield(&mut b, true).unwrap();
    assert!(b.saved);
    assert!(b.seen.starts_with(&[
        Action::Admin,
        Action::Backup,
        Action::Recovery(true),
        Action::Apply(true)
    ]));
    restore(&mut b).unwrap();
    assert!(!b.saved)
}
#[test]
fn static_dns() {
    let s=restore_script(r#"[{"Name":"Yerel Ağ Bağlantısı","InterfaceIndex":3,"StaticV4":"9.9.9.9, 1.1.1.1","StaticV6":"2606:4700::1111"},{"InterfaceIndex":5,"StaticV4":"127.0.0.1,8.8.8.8"}]"#).unwrap();
    assert!(
        s.contains("'9.9.9.9','1.1.1.1','2606:4700::1111'")
            && s.contains("ResetServerAddresses")
            && !s.contains("8.8.8.8")
    );
    assert!(s.contains("'Stop'"))
}
#[test]
fn dns_injection() {
    for data in [
        r#"[{"InterfaceIndex":"4;error"}]"#,
        r#"[{"InterfaceIndex":5,"StaticV4":"bad';evil;"}]"#,
        "[]",
    ] {
        assert!(restore_script(data).is_err())
    }
    assert!(
        RECOVERY.len() <= 261
            && RECOVERY.contains("-ResetServerAddresses")
            && RECOVERY.contains("-InterfaceIndex")
    )
}
#[test]
fn startup() {
    for (admin, safe, highest) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let mut f = Fake {
            admin,
            ..Fake::default()
        };
        autostart(&mut f, true, admin, safe).unwrap();
        assert_eq!(f.seen.contains(&Action::StartupTask(true)), highest);
        assert_eq!(f.seen.contains(&Action::Run(true)), !highest)
    }
}
#[test]
fn hybrid_failure() {
    let mut b = admin();
    let id = &profile("smart_autopilot_plus_voice").id;
    b.fail.push(Action::Launch(id.clone()));
    assert!(engines(&mut b, id).is_err());
    assert_eq!(b.seen.last(), Some(&Action::Stop))
}
#[test]
fn integrity() {
    let data = manifest();
    assert_eq!(data["ZAPRET_COMMIT"].as_str().unwrap().len(), 40);
    assert!(
        data["GOODBYEDPI_ZIP_URL"]
            .as_str()
            .unwrap()
            .contains(data["GOODBYEDPI_TAG"].as_str().unwrap())
    );
    for group in ["GOODBYEDPI_FILES", "ZAPRET_FILES"] {
        for h in data[group].as_object().unwrap().values() {
            assert_eq!(h.as_str().unwrap().len(), 64)
        }
    }
}
#[test]
fn reject_tampered() {
    for zap in [true, false] {
        let d = tempfile::tempdir().unwrap();
        assert!(install(d.path(), zap, |_| Ok(b"invalid".to_vec())).is_err());
        assert_eq!(d.path().read_dir().unwrap().count(), 0)
    }
}
#[test]
fn staged() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("fake.exe");
    std::fs::write(&file, "abc").unwrap();
    let h = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(verify(&file, h).is_ok());
    std::fs::write(&file, "def").unwrap();
    assert!(verify(&file, h).is_err())
}
#[test]
fn handles() {
    assert!(!handle_ok(usize::MAX) && !handle_ok(0) && handle_ok(0x180000104));
    assert_eq!(superdpi_core::game("CS2.exe"), Some("Counter-Strike 2"))
}

#[test]
fn recovery() {
    let mut b = admin();
    recover(&mut b, false).unwrap();
    assert!(b.seen.is_empty());
    b.saved = true;
    b.admin = false;
    assert!(recover(&mut b, true).is_err());
    assert!(b.saved);
    b.admin = true;
    recover(&mut b, true).unwrap();
    assert!(!b.saved);
    assert!(RECOVERY.contains("127.0.0.1,8.8.8.8"));
}
#[test]
fn dry_description() {
    assert!(Action::SetPac(50123).explain().contains(&pac_url(50123)));
    assert!(
        Action::StartupTask(true)
            .explain()
            .contains("--autostart-connect")
    );
    assert!(Action::Recovery(true).explain().contains("ONSTART"));
}

#[test]
fn watchdog_race() {
    use std::sync::{Arc, Barrier, Mutex};
    let mut f = admin();
    let mut p = Pac::default();
    p.start(&mut f, 51998).unwrap();
    f.proxy.url.clear();
    let state = Arc::new(Mutex::new((p, f)));
    let gate = Arc::new(Barrier::new(2));
    std::thread::scope(|s| {
        let state2 = state.clone();
        let gate2 = gate.clone();
        s.spawn(move || {
            let mut g = state2.lock().unwrap();
            let (pac, backend) = &mut *g;
            gate2.wait();
            pac.tick(backend).unwrap();
        });
        gate.wait();
        let mut g = state.lock().unwrap();
        let (pac, backend) = &mut *g;
        pac.stop(backend).unwrap();
        assert!(backend.proxy.url.is_empty());
        assert!(backend.proxy.once.is_empty());
    });
}
