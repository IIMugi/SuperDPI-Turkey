use super::*;
#[test]
fn bounded_cache() {
    let mut c = Cache::default();
    for i in 0..5000u32 {
        c.put(i.to_be_bytes().to_vec(), vec![0; 32], 60)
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
        timeout(ms(500), doh(a, &[], ms(110)))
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
