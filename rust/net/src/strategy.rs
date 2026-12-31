use super::*;
pub fn classify(b: &[u8]) -> &'static str {
    if b.is_empty() {
        "eof"
    } else if b[0] == 21 {
        "tls_alert"
    } else if b.starts_with(b"HTTP/")
        || b[..b.len().min(256)]
            .windows(5)
            .any(|w| w.eq_ignore_ascii_case(b"<html"))
    {
        "fake_http"
    } else {
        "invalid_tls"
    }
}
async fn race<T, F: Future<Output = io::Result<T>>>(
    candidates: Vec<SocketAddr>,
    gap: Duration,
    dial: impl Fn(SocketAddr) -> F,
) -> ResultOf<T> {
    use futures::{StreamExt, stream::FuturesUnordered};
    let mut attempts = FuturesUnordered::new();
    let mut rest = candidates.into_iter();
    let mut last = "dns_error";
    loop {
        if let Some(addr) = rest.next() {
            attempts.push(dial(addr))
        }
        loop {
            if attempts.is_empty() {
                if rest.len() == 0 {
                    return Err(last);
                }
                break;
            }
            tokio::select! {
                x = attempts.next() => match x {
                    Some(Ok(s)) => return Ok(s),
                    Some(Err(e)) => {
                        last = match e.kind() {
                            io::ErrorKind::ConnectionRefused => "connect_refused",
                            io::ErrorKind::ConnectionReset => "connect_rst",
                            _ => "connect_error",
                        };
                        if rest.len() > 0 { break; }
                    }
                    None => return Err(last),
                },
                _ = sleep(gap), if rest.len() > 0 => break,
            }
        }
    }
}
impl State {
    pub async fn open(
        &self,
        h: &str,
        port: u16,
        alt: bool,
        limit: Duration,
    ) -> ResultOf<(TcpStream, u128)> {
        if local(h) && self.port == port {
            return Err("self_loop");
        }
        timeout(limit, async {
            let mut ips = vec![];
            if alt && !local(h) {
                let begin = Instant::now();
                ips = self
                    .resolver
                    .ips(h)
                    .await
                    .into_iter()
                    .take(4)
                    .map(|ip| SocketAddr::new(ip.into(), port))
                    .collect();
                if ips.is_empty() {
                    (self.log)(log_line(h, "doh_empty", begin.elapsed().as_millis()))
                }
            }
            let started = Instant::now();
            let gap = if ips.is_empty() {
                let all: Vec<_> = tokio::net::lookup_host((h, port))
                    .await
                    .map_err(|_| "dns_error")?
                    .collect();
                if let Some(first) = all.first() {
                    let (a, b): (Vec<_>, Vec<_>) = all
                        .iter()
                        .copied()
                        .partition(|x| x.is_ipv4() == first.is_ipv4());
                    for i in 0..a.len().max(b.len()) {
                        ips.extend(a.get(i));
                        ips.extend(b.get(i))
                    }
                }
                ms(250)
            } else {
                ms(300)
            };
            if self.port == port && ips.iter().any(|addr| local(&addr.ip().to_string())) {
                return Err("self_loop");
            }
            let s = race(ips, gap, TcpStream::connect).await?;
            if s.peer_addr()
                .is_ok_and(|p| p.port() == self.port && local(&p.ip().to_string()))
            {
                return Err("self_loop");
            }
            Ok((s, started.elapsed().as_millis()))
        })
        .await
        .map_err(|_| "connect_timeout")?
    }
    pub async fn attempt(
        &self,
        h: &str,
        port: u16,
        hello: &[u8],
        mode: Strategy,
        limit: Duration,
    ) -> ResultOf<(TcpStream, Vec<u8>, u128)> {
        let (mut stream, tcp_ms) = self.open(h, port, mode != Direct, CONNECT).await?;
        let _ = stream.set_nodelay(true);
        let sent = timeout(ms(4500), async {
            for (i, part) in tls::parts(hello, mode).into_iter().enumerate() {
                stream.write_all(&part).await?;
                if mode == Fast {
                    sleep(ms(4)).await
                } else if mode == Micro && i % 2 == 1 && part.len() <= 2 {
                    // Windows timer resolution can add over 100 ms across fifty sleeps.
                    // Keep TCP_NODELAY and yield after every other write.
                    tokio::task::yield_now().await
                }
            }
            Ok::<_, io::Error>(())
        })
        .await;
        let failed = !matches!(sent, Ok(Ok(())));
        let mut data = vec![0; 16384];
        timeout(if failed { ms(50) } else { limit }, async {
            let n = stream.read(&mut data).await.map_err(|_| "rst")?;
            data.truncate(n);
            if !data.starts_with(&[22]) {
                return Err(if failed && n == 0 {
                    "rst"
                } else {
                    classify(&data)
                });
            }
            fill(&mut stream, &mut data, 6)
                .await
                .map_err(|_| "invalid_tls")?;
            if data[1] != 3 || data[5] != 2 {
                return Err("invalid_tls");
            }
            let len = u16::from_be_bytes([data[3], data[4]]) as usize;
            if !(4..=18432).contains(&len) {
                return Err("invalid_tls");
            }
            fill(&mut stream, &mut data, 5 + len)
                .await
                .map_err(|_| "invalid_tls")?;
            if mode == Direct {
                // A TLS 1.2 leaf can arrive in a separate TCP read after ServerHello.
                if data.len() == len + 5 && !data.windows(6).any(|s| s == [0, 43, 0, 2, 3, 4]) {
                    let mut tail = vec![0; 16384];
                    if let Ok(Ok(n)) = timeout(ms(55), stream.read(&mut tail)).await {
                        data.extend_from_slice(&tail[..n])
                    }
                }
                let name = tls::sni(hello)
                    .and_then(|r| std::str::from_utf8(&hello[r]).ok())
                    .unwrap_or(h);
                if tls::fake(&data, name) {
                    return Err("fake_cert");
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            if failed {
                "rst"
            } else {
                "server_hello_timeout"
            }
        })??;
        Ok((stream, data, tcp_ms))
    }
    pub async fn learn<T: Send + 'static, F: Future<Output = ResultOf<T>> + Send + 'static>(
        self: &Arc<Self>,
        h: &str,
        attempt: impl Fn(Strategy, Duration) -> F,
    ) -> ResultOf<T> {
        if !self.smart {
            return attempt(Micro, ms(4500)).await;
        }
        let known = self.store.get(h);
        if let Some(s) = known
            && let Ok(v) = attempt(s, ms(if s == Direct { 2200 } else { 3500 })).await
        {
            return Ok(v);
        }
        if self
            .failed
            .lock()
            .get(h)
            .is_some_and(|t| *t > Instant::now())
        {
            return Err("cooldown");
        }
        let slot = {
            let mut map = self.flights.lock();
            if map.len() > 2048 {
                map.retain(|_, w| w.strong_count() > 0)
            }
            if let Some(x) = map.get(h).and_then(|w| w.upgrade()) {
                x
            } else {
                let x = Arc::new(Slot::new());
                map.insert(h.to_string(), Arc::downgrade(&x));
                x
            }
        };
        let mut winner = None;
        let start = Instant::now();
        let selected = slot
            .get_or_init(|| async {
                let result = self.discover(h, known == Some(Direct), &attempt).await;
                match result {
                    Ok((v, s, staged)) => {
                        winner = Some(v);
                        if !staged {
                            self.store.edit(|r| r.record(h, s));
                            (self.log)(log_line(
                                h,
                                match s {
                                    Direct => "DIRECT",
                                    Micro => "MICRO_2B",
                                    Fast => "SPLIT_FAST",
                                    Record => "TLS_RECORD",
                                },
                                start.elapsed().as_millis(),
                            ))
                        }
                        Ok(s)
                    }
                    Err(why) => {
                        let mut failed = self.failed.lock();
                        if failed.len() >= 2048 {
                            failed.retain(|_, x| *x > Instant::now());
                            if failed.len() >= 2048 {
                                failed.clear()
                            }
                        }
                        failed.insert(h.into(), Instant::now() + ms(10000));
                        Err(why)
                    }
                }
            })
            .await;
        let s = (*selected)?;
        if let Some(v) = winner {
            Ok(v)
        } else {
            attempt(s, ms(4000)).await
        }
    }
    async fn discover<T: Send + 'static, F: Future<Output = ResultOf<T>> + Send + 'static>(
        self: &Arc<Self>,
        host: &str,
        skip: bool,
        attempt: &impl Fn(Strategy, Duration) -> F,
    ) -> ResultOf<(T, Strategy, bool)> {
        let mut micro = Box::pin(attempt(Micro, ms(3800)));
        let result = if skip {
            micro.await
        } else {
            let mut direct = Box::pin(attempt(Direct, ms(3500)));
            match timeout(ms(650), &mut direct).await {
                Ok(Ok(v)) => return Ok((v, Direct, false)),
                Ok(Err(_)) => micro.await,
                Err(_) => tokio::select! {
                    biased;
                    res = &mut direct => match res {
                        Ok(v) => return Ok((v,Direct,false)),
                        Err(_) => micro.await,
                    },
                    res = &mut micro => match res {
                        Ok(v) => {
                            let store=self.store.clone();
                            store.edit(|r|r.stage(host,Micro));
                            let h=host.to_owned();
                            let cancel=self.cancel.clone();
                            let log=self.log.clone();
                            let started=Instant::now();
                            self.background.spawn(async move {
                                tokio::select! {
                                    _=cancel.cancelled()=>store.edit(|r|r.discard(&h)),
                                    res=direct=>{
                                        let st=if res.is_ok(){Direct}else{Micro};
                                        store.edit(|r|r.settle(&h,st));
                                        let reason=if st==Direct{"DIRECT"}else{"MICRO_2B"};
                                        log(log_line(&h,reason,started.elapsed().as_millis()));
                                    }
                                }
                            });
                            return Ok((v,Micro,true))
                        },
                        Err(why)=>match direct.await {
                            Ok(v)=>return Ok((v,Direct,false)),
                            Err(_)=>Err(why),
                        }
                    }
                },
            }
        };
        match result {
            Ok(v) => Ok((v, Micro, false)),
            Err(why @ "connect_timeout")
            | Err(why @ "dns_error")
            | Err(why @ "connect_error")
            | Err(why @ "connect_refused")
            | Err(why @ "self_loop") => Err(why),
            // Some servers refuse a ClientHello that spans records, so this only
            // runs once the plain TCP split has failed.
            Err(why) => {
                for (mode, limit) in [(Record, 2500), (Fast, 1800)] {
                    if let Ok(v) = attempt(mode, ms(limit)).await {
                        return Ok((v, mode, false));
                    }
                }
                Err(why)
            }
        }
    }
}
#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn secondary_ip() {
    for gap in [250, 300] {
        let start = Instant::now();
        let v = race(
            vec!["[::1]:80".parse().unwrap(), "127.0.0.1:80".parse().unwrap()],
            ms(gap),
            |a| async move {
                if a.is_ipv6() {
                    sleep(ms(5000)).await
                }
                Ok(a)
            },
        )
        .await
        .unwrap();
        assert!(v.is_ipv4());
        assert_eq!(start.elapsed(), ms(gap));
    }
}
