#![forbid(unsafe_code)]
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use superdpi_core::{
    Strategy::*,
    http::{Body, invalid},
    *,
};
use tokio::{
    io::{self, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::{Duration, Instant, sleep, timeout},
};
use tokio_util::{sync::CancellationToken, task::TaskTracker};
mod resolver;
pub use resolver::{Forwarder, Resolver, wire};
mod strategy;
#[cfg(test)]
use strategy::classify;
mod transfer;
use transfer::*;
#[cfg(test)]
mod tests;
const fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}
const CONNECT: Duration = ms(4500);
pub type Log = Arc<dyn Fn(String) + Send + Sync>;
type ResultOf<T> = Result<T, &'static str>;
fn log_line(h: &str, why: &str, elapsed: u128) -> String {
    let name = if valid(h) && h.parse::<IpAddr>().is_err() {
        h
    } else {
        "-"
    };
    format!("{name} {why} {elapsed} ms")
}
type Slot = tokio::sync::OnceCell<ResultOf<Strategy>>;
struct State {
    port: u16,
    store: Arc<Store>,
    smart: bool,
    log: Log,
    resolver: Resolver,
    failed: Mutex<HashMap<String, Instant>>,
    flights: Mutex<HashMap<String, std::sync::Weak<Slot>>>,
    cancel: CancellationToken,
    background: TaskTracker,
}
impl State {
    fn new(port: u16, store: Arc<Store>, smart: bool, log: Log) -> Arc<Self> {
        Arc::new(Self {
            port,
            store,
            smart,
            log,
            resolver: Resolver::default(),
            failed: Mutex::default(),
            flights: Mutex::default(),
            cancel: CancellationToken::new(),
            background: TaskTracker::new(),
        })
    }
    async fn client(self: Arc<Self>, stream: TcpStream) -> io::Result<()> {
        let mut c = BufReader::new(stream);
        let head = timeout(ms(8000), header(&mut c)).await??;
        let req = http::parse(&head, self.port)?;
        let h = req.host;
        let port = req.port;
        if req.pac {
            let script = pac(self.port, &[]);
            c.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache, no-store, must-revalidate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{script}",script.len()).as_bytes()).await?;
            return Ok(());
        }
        if req.connect {
            c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
            if port == self.port && local(&h) {
                return Err(invalid());
            }
            let mut data = vec![0; 65536];
            let n = timeout(ms(8000), c.read(&mut data)).await??;
            data.truncate(n);
            if n == 0 {
                return Ok(());
            }
            if data[0] == 22 {
                timeout(ms(2000), async {
                    fill(&mut c, &mut data, 5).await?;
                    let len = u16::from_be_bytes([data[3], data[4]]) as usize;
                    if len == 0 || len > 16384 || data[1] != 3 {
                        return Err(invalid());
                    }
                    fill(&mut c, &mut data, len + 5).await
                })
                .await??;
                let start = Instant::now();
                data.shrink_to_fit();
                let hello = Arc::new(data);
                let establish = self.learn(&h, |strategy, limit| {
                    let state = self.clone();
                    let name = h.clone();
                    let hello = hello.clone();
                    async move { state.attempt(&name, port, &hello, strategy, limit).await }
                });
                tokio::pin!(establish);
                // On a cold visit, overlap the optional resolution with DIRECT.
                // Dropping the unused branch cancels DNS on a fast DIRECT win.
                let result = if self.smart
                    && self.store.get(&h).is_none()
                    && self
                        .failed
                        .lock()
                        .get(&h)
                        .is_none_or(|t| *t <= Instant::now())
                {
                    tokio::select! {
                        ready = &mut establish => ready,
                        _ = self.resolver.ips(&h) => establish.await,
                    }
                } else {
                    establish.await
                };
                let (mut upstream, response, tcp_ms) = result.map_err(|why| {
                    (self.log)(log_line(&h, why, start.elapsed().as_millis()));
                    invalid()
                })?;
                (self.log)(log_line(&h, "tcp_ready", tcp_ms));
                c.write_all(&response).await?;
                relay(&mut c, &mut upstream).await
            } else {
                let (mut server, _) = self
                    .open(&h, port, false, ms(5000))
                    .await
                    .map_err(|_| invalid())?;
                server.write_all(&data).await?;
                relay(c, server).await
            }
        } else {
            let alt = self.store.get(&h) != Some(Direct);
            let (mut server, _) = self
                .open(&h, port, alt, ms(5000))
                .await
                .map_err(|_| invalid())?;
            server.write_all(&http::rewrite(&head, alt)?).await?;
            timeout(
                ms(300000),
                exchange(c, BufReader::new(server), req.body, req.head),
            )
            .await?
        }
    }
}
pub struct Proxy {
    pub addr: SocketAddr,
    stop: CancellationToken,
    task: JoinHandle<()>,
}
impl Proxy {
    pub async fn start(port: u16, store: Arc<Store>, smart: bool, log: Log) -> io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let addr = listener.local_addr()?;
        let state = State::new(addr.port(), store, smart, log);
        let stop = state.cancel.clone();
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = state.cancel.cancelled() => break,
                    Some(_) = jobs.join_next(), if !jobs.is_empty() => (),
                    res = listener.accept(), if jobs.len() < 1024 => match res {
                        Ok((stream, _)) => {
                            let s = state.clone();
                            jobs.spawn(async move { let _ = s.client(stream).await; });
                        }
                        Err(_) => sleep(ms(50)).await,
                    }
                }
            }
            drop(listener);
            jobs.shutdown().await;
            state.background.close();
            state.background.wait().await;
        });
        Ok(Self { addr, stop, task })
    }
    pub async fn stop(mut self) {
        self.stop.cancel();
        let _ = (&mut self.task).await;
    }
}
impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.cancel()
    }
}

#[derive(Debug, Clone)]
pub struct Probe {
    pub host: String,
    pub elapsed: u128,
    pub code: Option<u16>,
}
pub async fn probe(host: String, proxy: Option<u16>, ip: Option<std::net::Ipv4Addr>) -> Probe {
    let start = Instant::now();
    let check = async {
        if !valid(&host) {
            return Err(invalid());
        }
        let tcp = if let Some(port) = proxy {
            let mut c = BufReader::new(TcpStream::connect(("127.0.0.1", port)).await?);
            c.write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .await?;
            if !header(&mut c).await?.starts_with(b"HTTP/1.1 200") {
                return Err(invalid());
            }
            c.into_inner()
        } else if let Some(ip) = ip {
            TcpStream::connect((ip, 443)).await?
        } else {
            TcpStream::connect((host.as_str(), 443)).await?
        };
        let mut tls = resolver::connector()
            .connect(host.clone().try_into().map_err(|_| invalid())?, tcp)
            .await?;
        tls.write_all(format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 SuperDPIProbe/1.0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        tls.flush().await?;
        let mut r = BufReader::new(tls);
        status(&header(&mut r).await?)
    };
    let code = timeout(ms(if proxy.is_some() { 6500 } else { 3200 }), check)
        .await
        .ok()
        .and_then(Result::ok);
    Probe {
        host,
        elapsed: start.elapsed().as_millis(),
        code,
    }
}
pub async fn probe_all(hosts: Vec<String>, port: Option<u16>, fallback: bool) -> Vec<Probe> {
    use futures::{StreamExt, stream};
    let r = Resolver::default();
    let resolver = &r;
    stream::iter(hosts)
        .map(|h| async move {
            let ip = if fallback && port.is_none() {
                resolver.ips(&h).await.into_iter().next()
            } else {
                None
            };
            probe(h, port, ip).await
        })
        .buffered(6)
        .collect()
        .await
}
pub async fn check_dns(h: &str) -> Option<bool> {
    let r = Resolver::default();
    let (a, b) = tokio::join!(
        r.ips(h),
        timeout(ms(4500), tokio::net::lookup_host((h, 443)))
    );
    if a.is_empty() {
        return None;
    }
    let ips = b
        .ok()
        .and_then(Result::ok)
        .into_iter()
        .flatten()
        .filter_map(|s| {
            if let IpAddr::V4(ip) = s.ip() {
                Some(ip)
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    Some(dns::suspect(&a, &ips))
}
