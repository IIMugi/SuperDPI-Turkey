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

#[test]
fn isp_https() {
    assert!(worker::ISP_URL.starts_with("https://"))
}
#[cfg(feature = "live-tests")]
#[test]
fn live_isp() {
    assert!(worker::detect().is_some_and(|s| !s.is_empty()))
}

#[test]
fn five_tabs_with_glyphs() {
    ui::check_layout().unwrap();
}

#[test]
fn hybrid_closes_listener() {
    let rt = runtime().unwrap();
    let mut proxy = Some(
        rt.block_on(Proxy::start(
            0,
            Arc::new(Store::memory()),
            true,
            Arc::new(|_| {}),
        ))
        .unwrap(),
    );
    let addr = proxy.as_ref().unwrap().addr;
    let result = worker::complete_start(&rt, &mut proxy, |port| {
        assert_eq!(port, Some(addr.port()));
        anyhow::bail!("simulated engine failure")
    });
    assert!(result.is_err());
    assert!(proxy.is_none());
    assert!(std::net::TcpListener::bind(addr).is_ok());
}
#[test]
fn failed_backup_closes_forwarder() {
    let rt = runtime().unwrap();
    let forwarder = rt.block_on(superdpi_net::Forwarder::start(0)).unwrap();
    let port = forwarder.port;
    let mut current = None;
    let result = worker::complete_shield(
        &rt,
        &mut current,
        forwarder,
        Err(anyhow::anyhow!("backup failed")),
        false,
    );
    assert!(result.is_err() && current.is_none());
    assert!(std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok());
}
