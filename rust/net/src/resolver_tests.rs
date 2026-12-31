use super::*;
#[tokio::test(start_paused = true)]
async fn stalled_resolution_budget() {
    let state = State::new(1, Arc::new(Store::memory()), true, Arc::new(|_| {}));
    let host = "stalled.example";
    let query = dns::query(host).unwrap();
    // Occupy the shared lookup with a fake upstream that never returns.
    let fake = state
        .resolver
        .pool
        .resolve(&query, std::future::pending(), true);
    let start = Instant::now();
    tokio::select! {
        biased;
        _ = fake => panic!("unexpected upstream reply"),
        result = timeout(ms(8600), state.open(host, 443, true, CONNECT)) => {
            eprintln!("open: {:?}, result: {result:?}", start.elapsed());
            assert!(matches!(result, Ok(Err("connect_timeout"))));
            assert_eq!(start.elapsed(), CONNECT);
        }
    }
}
#[tokio::test(start_paused = true)]
async fn short_failure_cache() {
    let r = Resolver::default();
    let _all = r.work.acquire_many(16).await.unwrap();
    let host = "queued.example";
    for expected in [2800, 0, 2800] {
        let start = Instant::now();
        let result = timeout(ms(8600), r.ips(host)).await;
        eprintln!("resolution: {:?}", start.elapsed());
        assert!(result.unwrap().is_empty());
        assert_eq!(start.elapsed(), ms(expected));
        if expected == 0 {
            sleep(ms(3100)).await;
        }
    }
}
#[tokio::test(start_paused = true)]
async fn only_proxy_caches_errors() {
    let q = dns::query("empty.example").unwrap();
    for proxy in [true, false] {
        let pool = Pool::default();
        let mut calls = 0;
        for _ in 0..2 {
            assert!(
                pool.resolve(
                    &q,
                    async {
                        calls += 1;
                        None
                    },
                    proxy
                )
                .await
                .is_none()
            );
        }
        assert_eq!(calls, if proxy { 1 } else { 2 });
    }
}
#[test]
fn bounded_cache() {
    let mut c = Cache::default();
    for i in 0..5000u32 {
        c.put(i.to_be_bytes().to_vec(), Some(vec![0; 32]), 60)
    }
    assert_eq!(c.data.len(), 4096);
    assert_eq!(MAX_WORK, 32);
    assert_eq!(MAX_PENDING, 512);
}
#[tokio::test]
async fn total_deadline() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let _ = s.write_all(&[22, 3, 3, 64, 0]).await;
        loop {
            sleep(ms(20)).await;
            if s.write_u8(0).await.is_err() {
                break;
            }
        }
    });
    assert!(
        timeout(ms(500), doh("dns.example", a, &[], ms(110)))
            .await
            .unwrap()
            .is_err()
    );
    task.abort();
}
#[tokio::test]
async fn separate_work() {
    let resolver = Resolver::default();
    let _all = resolver.work.acquire_many(16).await.unwrap();
    assert!(
        timeout(ms(500), tokio::net::lookup_host(("localhost", 80)))
            .await
            .unwrap()
            .is_ok()
    );
}
fn reply(q: &[u8]) -> Vec<u8> {
    let mut raw = q.to_vec();
    raw[2] |= 128;
    raw
}
#[tokio::test(start_paused = true)]
async fn slow_provider_is_hedged() {
    let q = dns::query("a.example").unwrap();
    let start = Instant::now();
    let (answer, reached) = hedge(&q, ms(2600), |(name, _)| {
        let raw = reply(&q);
        async move {
            if name == "doh.opendns.com" {
                Ok(raw)
            } else {
                std::future::pending().await
            }
        }
    })
    .await;
    assert!(answer.is_some() && reached);
    assert_eq!(start.elapsed(), ms(1400));
}
#[tokio::test(start_paused = true)]
async fn dead_providers_fail_without_waiting() {
    let q = dns::query("a.example").unwrap();
    let asked = std::cell::RefCell::new(vec![]);
    let start = Instant::now();
    let (answer, reached) = hedge(&q, ms(2600), |p| {
        asked.borrow_mut().push(p);
        async { Err(io::ErrorKind::ConnectionReset.into()) }
    })
    .await;
    assert!(answer.is_none() && !reached);
    assert_eq!(asked.into_inner(), PROVIDERS);
    assert_eq!(start.elapsed(), ms(0));
    // A stalled network ends at the shared deadline, not once per provider.
    let start = Instant::now();
    let (answer, reached) = hedge(&q, ms(2600), |_| std::future::pending()).await;
    assert!(answer.is_none() && !reached);
    assert_eq!(start.elapsed(), ms(2600));
}
#[tokio::test(start_paused = true)]
async fn refused_answer_still_means_reachable() {
    let q = dns::query("a.example").unwrap();
    let (answer, reached) = hedge(&q, ms(2600), |_| {
        let raw = dns::servfail(&q);
        async move { Ok(raw) }
    })
    .await;
    assert!(answer.is_none() && reached);
}
#[test]
fn late_failure_does_not_hide_a_newer_answer() {
    let health = Health::new();
    let (slow, quick) = (health.begin(), health.begin());
    health.end(quick, true);
    health.end(slow, false);
    assert!(!health.down());
    let next = health.begin();
    health.end(next, false);
    assert!(health.down());
    let next = health.begin();
    health.end(next, true);
    assert!(!health.down());
}
