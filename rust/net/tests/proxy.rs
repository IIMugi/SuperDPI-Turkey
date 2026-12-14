use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use superdpi_core::*;
use superdpi_net::*;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, sleep, timeout},
};
async fn proxy() -> (tempfile::TempDir, Proxy) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(Store::open(dir.path()));
    store.edit(|r| r.record("mirror.example", Strategy::Direct));
    let p = Proxy::start(0, store, true, Arc::new(|_| {}))
        .await
        .unwrap();
    (dir, p)
}
async fn call(port: u16, data: String) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(data.as_bytes()).await.unwrap();
    s
}
async fn tunnel(p: u16, t: u16) -> TcpStream {
    let mut c = call(p, format!("CONNECT 127.0.0.1:{t} HTTP/1.1\r\n\r\n")).await;
    let mut buf = [0; 39];
    c.read_exact(&mut buf).await.unwrap();
    assert!(buf.starts_with(b"HTTP/1.1 200"));
    c
}
#[tokio::test]
async fn local_pac() {
    let (_d, p) = proxy().await;
    assert!(p.addr.ip().is_loopback());
    let port = p.addr.port();
    let mut s = call(
        port,
        format!("GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
    )
    .await;
    let mut v = String::new();
    s.read_to_string(&mut v).await.unwrap();
    assert!(
        v.contains(&format!("PROXY 127.0.0.1:{port}; DIRECT"))
            && v.contains("instagram.com")
            && !v.contains("mirror.example")
    );
    p.stop().await;
    TcpListener::bind(("127.0.0.1", port)).await.unwrap();
}
#[tokio::test]
async fn no_loop() {
    let (_d, p) = proxy().await;
    let port = p.addr.port();
    for host in ["localhost", "127.0.0.1", "127.0.0.2"] {
        for method in ["GET /", "CONNECT"] {
            let m = if method == "CONNECT" {
                format!("CONNECT {host}:{port}")
            } else {
                method.into()
            };
            let mut s = call(
                port,
                format!("{m} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\nping"),
            )
            .await;
            let mut b = Vec::new();
            let _ = timeout(Duration::from_secs(1), s.read_to_end(&mut b))
                .await
                .unwrap();
            assert!(b.len() <= 48)
        }
    }
    p.stop().await
}
#[tokio::test]
async fn half_close() {
    let (_d, p) = proxy().await;
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut s = tunnel(p.addr.port(), srv.local_addr().unwrap().port()).await;
    s.write_all(b"ping").await.unwrap();
    s.shutdown().await.unwrap();
    let (mut r, _) = srv.accept().await.unwrap();
    let mut b = vec![];
    r.read_to_end(&mut b).await.unwrap();
    assert_eq!(b, b"ping");
    r.write_all(b"pong").await.unwrap();
    r.shutdown().await.unwrap();
    b.clear();
    s.read_to_end(&mut b).await.unwrap();
    assert_eq!(b, b"pong");
    p.stop().await;
}
#[tokio::test]
async fn closes_tunnels() {
    let (_d, p) = proxy().await;
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut clients = vec![];
    for _ in 0..5 {
        let mut s = tunnel(p.addr.port(), srv.local_addr().unwrap().port()).await;
        s.write_all(b"ping").await.unwrap();
        let (r, _) = srv.accept().await.unwrap();
        clients.push((r, s));
    }
    p.stop().await;
    for (_, mut s) in clients {
        assert!(
            timeout(Duration::from_secs(1), s.read_u8())
                .await
                .unwrap()
                .is_err()
        );
    }
}
#[tokio::test]
async fn http_idle_both_ways() {
    async fn skip(seconds: u64) {
        // Only pause between socket operations so real I/O cannot auto-advance time.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
    }
    async fn head(s: &mut TcpStream) {
        let mut data = Vec::new();
        while !data.ends_with(b"\r\n\r\n") {
            data.push(s.read_u8().await.unwrap());
        }
    }
    let (_dir, p) = proxy().await;
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut client = call(
        p.addr.port(),
        format!("POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\n\r\n"),
    )
    .await;
    let (mut origin, _) = server.accept().await.unwrap();
    head(&mut origin).await;
    for byte in b"ab" {
        skip(180).await;
        client.write_u8(*byte).await.unwrap();
        assert_eq!(origin.read_u8().await.unwrap(), *byte);
    }
    origin
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")
        .await
        .unwrap();
    head(&mut client).await;
    for byte in b"cd" {
        skip(180).await;
        origin.write_u8(*byte).await.unwrap();
        assert_eq!(client.read_u8().await.unwrap(), *byte);
    }
    skip(299).await;
    assert!(
        timeout(Duration::from_millis(30), client.read_u8())
            .await
            .is_err()
    );
    skip(2).await;
    assert_eq!(
        timeout(Duration::from_secs(1), client.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    p.stop().await;
}
#[tokio::test]
async fn http_one() {
    let (_d, p) = proxy().await;
    for keep in [true, false] {
        for chunk in [true, false] {
            let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = srv.local_addr().unwrap().port();
            let body = if chunk {
                "Transfer-Encoding: chunked\r\n\r\n1\r\nA\r\n0\r\n\r\n"
            } else {
                "Content-Length: 1\r\n\r\nA"
            };
            let mut s=call(p.addr.port(),format!("POST / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{body}GET /second HTTP/1.1\r\nHost: fake.example\r\n\r\n")).await;
            let (mut r, _) = srv.accept().await.unwrap();
            let mut v = Vec::new();
            while !v.ends_with(if chunk { b"0\r\n\r\n" } else { b"A" }) {
                v.push(r.read_u8().await.unwrap())
            }
            r.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\nB")
                .await
                .unwrap();
            if !keep {
                r.shutdown().await.unwrap()
            }
            let mut response = String::new();
            let _ = timeout(Duration::from_secs(1), s.read_to_string(&mut response))
                .await
                .unwrap();
            assert!(response.contains("Connection: close") && response.ends_with('B'));
            assert!(r.read_u8().await.is_err())
        }
    }
    p.stop().await
}
#[tokio::test]
async fn udp_dual() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let f = Forwarder::with(0, move |mut q| {
        c.fetch_add(1, Ordering::Relaxed);
        async move {
            sleep(Duration::from_millis(20)).await;
            q[2] |= 128;
            Some(q)
        }
    })
    .await
    .unwrap();
    for host in ["127.0.0.1", "::1"] {
        if host == "::1" && !f.ipv6 {
            continue;
        }
        let u = UdpSocket::bind((host, 0)).await.unwrap();
        let mut q = dns::query("abc.example").unwrap();
        for i in 0..50 {
            q[1] = i;
            u.send_to(&q, (host, f.port)).await.unwrap();
        }
        let mut ids = vec![];
        for _ in 0..50 {
            let mut b = [0; 512];
            timeout(Duration::from_secs(1), u.recv(&mut b))
                .await
                .unwrap()
                .unwrap();
            ids.push(b[1])
        }
        ids.sort();
        assert_eq!(ids, (0..50).collect::<Vec<_>>());
    }
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    f.stop().await
}
#[tokio::test]
async fn udp_failure() {
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let f = Forwarder::with(0, move |_| {
        c.fetch_add(1, Ordering::Relaxed);
        async { None }
    })
    .await
    .unwrap();
    let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for _ in 0..2 {
        u.send_to(&dns::query("test.example").unwrap(), ("127.0.0.1", f.port))
            .await
            .unwrap();
        let mut b = [0; 512];
        timeout(Duration::from_secs(1), u.recv(&mut b))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(b[3] & 15, 2)
    }
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    f.stop().await
}

#[tokio::test]
async fn split_records() {
    let (_dir, p) = proxy().await;
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = tunnel(p.addr.port(), srv.local_addr().unwrap().port()).await;
    let hello = [22, 3, 1, 0, 5, 1, 0, 0, 1, 0];
    let answer = [22, 3, 3, 0, 5, 2, 0, 0, 1, 0];
    let check = async {
        c.write_u8(hello[0]).await.unwrap();
        sleep(Duration::from_millis(15)).await;
        c.write_all(&hello[1..]).await.unwrap();
        let (mut s, _) = srv.accept().await.unwrap();
        let mut received = [0; 10];
        s.read_exact(&mut received).await.unwrap();
        assert_eq!(hello, received);
        s.write_all(&answer[..2]).await.unwrap();
        sleep(Duration::from_millis(15)).await;
        s.write_all(&answer[2..]).await.unwrap();
        c.read_exact(&mut received).await.unwrap();
        assert_eq!(answer, received);
    };
    timeout(Duration::from_secs(2), check).await.unwrap();
    p.stop().await
}

#[tokio::test]
async fn fake_cert_not_learned() {
    let store = Arc::new(Store::memory());
    let p = Proxy::start(0, store.clone(), true, Arc::new(|_| {}))
        .await
        .unwrap();
    let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = tunnel(p.addr.port(), srv.local_addr().unwrap().port()).await;
    let mut hello = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
    hello.extend([0; 32]);
    hello.extend([0, 0, 2, 19, 1, 1, 0]);
    let host = b"target.example";
    let n = host.len() as u16;
    for len in [n + 9, 0, n + 5, n + 3] {
        hello.extend(len.to_be_bytes());
    }
    hello.push(0);
    hello.extend(n.to_be_bytes());
    hello.extend(host);
    let len = hello.len() as u16;
    hello[3..5].copy_from_slice(&(len - 5).to_be_bytes());
    hello[7..9].copy_from_slice(&(len - 9).to_be_bytes());
    let check = async {
        c.write_all(&hello).await.unwrap();
        let mut received = vec![0; hello.len()];
        for attempt in 0..2 {
            let (mut s, _) = srv.accept().await.unwrap();
            s.read_exact(&mut received).await.unwrap();
            assert_eq!(hello, received);
            if attempt == 0 {
                s.write_all(include_bytes!("../../core/tests/fake.bin"))
                    .await
                    .unwrap();
            } else {
                let reply = [22, 3, 3, 0, 5, 2, 0, 0, 1, 0];
                s.write_all(&reply).await.unwrap();
                let mut actual = [0; 10];
                c.read_exact(&mut actual).await.unwrap();
                assert_eq!(reply, actual);
            }
        }
        assert_eq!(store.get("127.0.0.1"), Some(Strategy::Micro));
    };
    timeout(Duration::from_secs(3), check).await.unwrap();
    p.stop().await;
}
