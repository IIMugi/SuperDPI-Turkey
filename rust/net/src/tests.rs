use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
#[tokio::test(start_paused = true)]
async fn two_syn() {
    let v = timeout(CONNECT, async {
        sleep(ms(3050)).await;
        true
    })
    .await
    .unwrap();
    assert!(v);
    assert_eq!(CONNECT, ms(4500))
}
fn state() -> (tempfile::TempDir, Arc<State>) {
    let d = tempfile::tempdir().unwrap();
    let s = State::new(1, Arc::new(Store::open(d.path())), true, Arc::new(|_| {}));
    (d, s)
}
#[tokio::test(start_paused = true)]
async fn retry_known() {
    let (_d, s) = state();
    s.store.edit(|r| r.record("a.example", Micro));
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    let v = s
        .learn("a.example", move |st, _| {
            let i = count.fetch_add(1, Ordering::Relaxed);
            async move {
                if i == 0 {
                    Err("connect_timeout")
                } else if st == Micro {
                    Ok(st)
                } else {
                    Err("rst")
                }
            }
        })
        .await;
    assert_eq!(v, Ok(Micro));
    assert_eq!(n.load(Ordering::Relaxed), 3)
}
#[tokio::test(start_paused = true)]
async fn dead_chain() {
    let (_d, s) = state();
    s.store.edit(|r| r.record("a.example", Direct));
    let n = AtomicUsize::new(0);
    let v = s
        .learn("a.example", |st, _| {
            assert_ne!(st, Fast);
            n.fetch_add(1, Ordering::Relaxed);
            async { Err::<(), _>("connect_timeout") }
        })
        .await;
    assert!(v.is_err());
    assert_eq!(n.into_inner(), 2)
}
#[tokio::test(start_paused = true)]
async fn slow_direct() {
    let (_d, s) = state();
    let v = s
        .learn("a.example", |st, _| async move {
            if st == Direct {
                sleep(ms(1200)).await
            }
            Ok(st)
        })
        .await;
    assert_eq!(v, Ok(Micro));
    assert!(s.store.snapshot().is_empty());
    sleep(ms(1500)).await;
    assert_eq!(s.store.get("a.example"), Some(Direct));
}
#[tokio::test(start_paused = true)]
async fn discovery_isolation() {
    let (_d, s) = state();
    let n = AtomicUsize::new(0);
    let fail = |_, _| {
        n.fetch_add(1, Ordering::Relaxed);
        async {
            sleep(ms(100)).await;
            Err::<(), _>("rst")
        }
    };
    let (a, b, c) = tokio::join!(
        s.learn("cdn.a.example", fail),
        s.learn("cdn.a.example", fail),
        s.learn("www.a.example", |_, _| async { Ok(()) })
    );
    assert!(a.is_err() && b.is_err() && c.is_ok());
    // One shared discovery: DIRECT, MICRO_2B, TLS_RECORD, SPLIT_FAST.
    assert_eq!(n.load(Ordering::Relaxed), 4);
    assert_eq!(s.learn("cdn.a.example", fail).await, Err("cooldown"));
    assert!(s.learn("a.example", |_, _| async { Ok(()) }).await.is_ok())
}
#[tokio::test(start_paused = true)]
async fn idle() {
    let (a, _x) = tokio::io::duplex(10);
    let (b, _y) = tokio::io::duplex(10);
    let start = Instant::now();
    relay(a, b).await.unwrap();
    assert_eq!(start.elapsed(), ms(300000))
}
#[test]
fn privacy() {
    let mut logs = Vec::new();
    for name in ["127.0.0.1", "x.com/path", "a.example"] {
        logs.push(log_line(name, "tls_alert", 12));
    }
    assert_eq!(logs[2], "a.example tls_alert 12 ms");
    assert!(!logs.join("").contains("127.") && !logs.join("").contains("path"));
    for (data, why) in [
        (&b"HTTP/1.1 451"[..], "fake_http"),
        (&[21, 3, 3], "tls_alert"),
        (&[], "eof"),
    ] {
        assert_eq!(classify(data), why)
    }
}

#[tokio::test(start_paused = true)]
async fn slow_only() {
    let (_d, s) = state();
    let result = s
        .learn("slow.example", |st, _| async move {
            if st == Direct {
                sleep(ms(1900)).await;
                Ok(st)
            } else {
                Err("rst")
            }
        })
        .await;
    assert_eq!(result, Ok(Direct));
    assert_eq!(s.store.get("slow.example"), Some(Direct));
}

#[tokio::test(start_paused = true)]
async fn record_split_is_a_fallback() {
    // (strategy that works, attempts expected before it)
    for (works, expected) in [
        (Micro, vec![Direct, Micro]),
        (Record, vec![Direct, Micro, Record]),
        (Fast, vec![Direct, Micro, Record, Fast]),
    ] {
        let (_d, s) = state();
        let tried = Arc::new(Mutex::new(vec![]));
        let log = tried.clone();
        let result = s
            .learn("a.example", move |st, _| {
                let log = log.clone();
                async move {
                    log.lock().push(st);
                    if st == works { Ok(st) } else { Err("rst") }
                }
            })
            .await;
        assert_eq!(result, Ok(works));
        assert_eq!(*tried.lock(), expected);
        assert_eq!(s.store.get("a.example"), Some(works));
    }
}
