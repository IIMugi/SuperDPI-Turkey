use super::*;
use superdpi_core::*;
use superdpi_net::Probe;
use superdpi_win::*;
#[test]
fn self_test_precedence() {
    let m = parse(&["--minimized", "--autostart-connect", "--self-test"]).unwrap();
    assert_eq!(m, Mode::Test);
    assert!(parse(&["--bad"]).is_err());
    assert_ne!(parse(&["--dry-run"]).unwrap(), Mode::Gui)
}
#[test]
fn activation_failure() {
    let r = worker::Choice {
        index: 0,
        hits: 1,
        avg: 10.,
        probes: Vec::new(),
    };
    assert!(worker::activate(Some(r), false, |_| anyhow::bail!("test")).is_err())
}
#[test]
fn cancelled() {
    let r = worker::Choice {
        index: 0,
        hits: 1,
        avg: 10.,
        probes: Vec::new(),
    };
    assert!(
        worker::activate(Some(r), true, |_| panic!("started"))
            .unwrap()
            .is_none()
    );
}
#[test]
fn ranking() {
    let sites = vec![Probe {
        host: "test.example".into(),
        code: Some(403),
        elapsed: 10,
    }];
    let a = worker::score(0, sites.clone());
    let b = worker::score(1, sites);
    assert!(a.better(&b));
}
#[test]
fn tray_states() {
    let a = ui::shield_pixels(false, false);
    let b = ui::shield_pixels(true, false);
    let c = ui::shield_pixels(true, true);
    assert_ne!(a, b);
    assert_ne!(c, b);
    assert_eq!(a.len(), 64 * 64 * 4);
    assert!(game("VALORANT-WIN64-SHIPPING.EXE").is_some())
}
#[test]
fn dry_actions() {
    let v = dry().unwrap();
    for op in [
        Action::Apply(true),
        Action::Restore,
        Action::SetPac(8881),
        Action::RemovePac(8881),
        Action::Run(true),
        Action::Stop,
    ] {
        assert!(v.contains(&op))
    }
}
#[test]
fn nonblocking_status() {
    let (tx, rx) = std::sync::mpsc::channel::<worker::Event>();
    let t = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(150));
        drop(tx)
    });
    assert!(matches!(
        rx.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Empty)
    ));
    t.join().unwrap()
}
