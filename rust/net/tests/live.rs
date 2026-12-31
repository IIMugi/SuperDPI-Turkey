#![cfg(feature = "live-tests")]
use std::sync::Arc;
use superdpi_core::{Store, Strategy, dns};
use superdpi_net::*;
use tokio::{
    net::UdpSocket,
    time::{Duration, sleep, timeout},
};
#[tokio::test]
async fn live_forwarder() {
    let f = Forwarder::start(0).await.unwrap();
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut b = [0; 16384];
    for host in ["example.com", "wikipedia.org", "github.com"] {
        let q = dns::query(host).unwrap();
        u.send_to(&q, ("127.0.0.1", f.port)).await.unwrap();
        let n = timeout(Duration::from_secs(11), u.recv(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert!(!dns::answer(&q, &b[..n]).unwrap().1.is_empty());
    }
    let port = f.port;
    f.stop().await;
    UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
}
#[tokio::test]
async fn live_routes() {
    let store = Arc::new(Store::memory());
    let p = Proxy::start(0, store.clone(), true, Arc::new(|_| {}))
        .await
        .unwrap();
    let results = probe_all(
        vec!["www.instagram.com".into(), "www.wattpad.com".into()],
        Some(p.addr.port()),
        false,
    )
    .await;
    sleep(Duration::from_secs(5)).await;
    let addr = p.addr;
    p.stop().await;
    tokio::net::TcpListener::bind(addr).await.unwrap();
    assert!(results.iter().all(|p| p.code.is_some()), "{results:?}");
    assert_eq!(store.get("www.instagram.com"), Some(Strategy::Direct));
    assert!(matches!(
        store.get("www.wattpad.com"),
        Some(Strategy::Fast | Strategy::Micro)
    ));
}
#[tokio::test]
async fn live_resolve() {
    assert!(!Resolver::default().ips("www.roblox.com").await.is_empty());
}
/// A remembered strategy that stops working is replaced, so an unchanged route proves it worked.
#[tokio::test]
async fn live_each_strategy() {
    let hosts = [
        "discord.com",
        "www.wattpad.com",
        "pastebin.com",
        "www.roblox.com",
    ];
    for mode in [Strategy::Micro, Strategy::Record] {
        let store = Arc::new(Store::memory());
        for h in hosts {
            store.edit(|r| r.record(h, mode));
        }
        let p = Proxy::start(0, store.clone(), true, Arc::new(|_| {}))
            .await
            .unwrap();
        let results = probe_all(hosts.map(Into::into).into(), Some(p.addr.port()), false).await;
        p.stop().await;
        for (h, r) in hosts.iter().zip(&results) {
            println!(
                "{mode:?} {h} {:?} {} ms -> {:?}",
                r.code,
                r.elapsed,
                store.get(h)
            );
            assert!(r.code.is_some());
            assert_eq!(store.get(h), Some(mode));
        }
    }
}
#[tokio::test]
async fn live_encrypted_dns() {
    let start = tokio::time::Instant::now();
    let q = dns::query("discord.com").unwrap();
    assert!(wire(&q, Duration::from_secs(3)).await.is_some());
    assert!(!dns_unreachable());
    println!("DoH {} ms", start.elapsed().as_millis());
}
