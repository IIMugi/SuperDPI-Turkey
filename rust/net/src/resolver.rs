use super::*;
use parking_lot::{Mutex, const_mutex};
use std::{
    collections::VecDeque,
    net::Ipv4Addr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

#[cfg(test)]
#[path = "resolver_tests.rs"]
mod tests;
const MAX_WORK: usize = 32;
const MAX_PENDING: usize = 512;
pub(crate) fn connector() -> TlsConnector {
    static CLIENT: std::sync::LazyLock<TlsConnector> = std::sync::LazyLock::new(|| {
        let root = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(
            deprecated,
            reason = "Explicit ring backend for MSVC without CMake. This backend only offers classical key agreement."
        )]
        let config = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(root)
        .with_no_client_auth();
        TlsConnector::from(Arc::new(config))
    });
    CLIENT.clone()
}
// rustls writes the first flight before polling for server data.
struct FirstFlight(TcpStream, bool);
impl AsyncRead for FirstFlight {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.1 = false;
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for FirstFlight {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        let n = if self.1 { 2.min(b.len()) } else { b.len() };
        Pin::new(&mut self.0).poll_write(cx, &b[..n])
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}
async fn doh(
    name: &'static str,
    addr: SocketAddr,
    q: &[u8],
    limit: Duration,
) -> io::Result<Vec<u8>> {
    let exchange = async {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let mut tls = connector()
            .connect(
                ServerName::try_from(name).map_err(|_| invalid())?,
                FirstFlight(tcp, true),
            )
            .await?;
        tls.write_all(format!("POST /dns-query HTTP/1.1\r\nHost: {name}\r\nAccept: application/dns-message\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",q.len()).as_bytes()).await?;
        tls.write_all(q).await?;
        tls.flush().await?;
        let mut r = BufReader::new(tls);
        let head = header(&mut r).await?;
        if !head.starts_with(b"HTTP/1.1 200 ") && !head.starts_with(b"HTTP/1.0 200 ") {
            return Err(invalid());
        }
        let mut out = Vec::new();
        match http::framing(&head, true)? {
            Body::Length(n) if n <= 65535 => {
                out.resize(n as usize, 0);
                r.read_exact(&mut out).await?;
            }
            Body::Chunked => loop {
                let (n, _) = chunk_size(&mut r).await?;
                if n == 0 {
                    break;
                }
                if n > 65535 - out.len() as u64 {
                    return Err(invalid());
                }
                let i = out.len();
                out.resize(i + n as usize, 0);
                r.read_exact(&mut out[i..]).await?;
                if r.read_u16().await? != 0x0d0a {
                    return Err(invalid());
                }
            },
            Body::UntilClose => {
                r.take(65536).read_to_end(&mut out).await?;
            }
            _ => return Err(invalid()),
        }
        Ok(out)
    };
    timeout(limit, exchange).await?
}
type Provider = (&'static str, [u8; 4]);
/// Every upstream is encrypted. There is deliberately no plaintext fallback.
const PROVIDERS: [Provider; 3] = [
    ("mozilla.cloudflare-dns.com", [162, 159, 61, 4]),
    ("mozilla.cloudflare-dns.com", [172, 64, 41, 4]),
    ("doh.opendns.com", [146, 112, 41, 2]),
];
/// Whether encrypted DNS answers. Lookups overlap, so one that started before
/// the latest answer may not report an outage when it finally times out.
struct Health(Mutex<(u64, bool)>);
impl Health {
    const fn new() -> Self {
        Self(const_mutex((0, false)))
    }
    fn begin(&self) -> u64 {
        self.0.lock().0
    }
    fn end(&self, began: u64, reached: bool) {
        let mut state = self.0.lock();
        if reached {
            *state = (state.0 + 1, false)
        } else if state.0 == began {
            state.1 = true
        }
    }
    fn down(&self) -> bool {
        self.0.lock().1
    }
}
static HEALTH: Health = Health::new();
/// True while no encrypted DNS provider answers.
pub fn dns_unreachable() -> bool {
    HEALTH.down()
}
/// Asks the providers in order and starts the next one early when the current one is slow.
/// The flag tells whether any provider completed an exchange, whatever its answer was.
async fn hedge<F: Future<Output = io::Result<Vec<u8>>>>(
    q: &[u8],
    limit: Duration,
    ask: impl Fn(Provider) -> F,
) -> (Option<Vec<u8>>, bool) {
    use futures::{StreamExt, stream::FuturesUnordered};
    let mut reached = false;
    let answer = timeout(limit, async {
        let mut rest = PROVIDERS.into_iter();
        let mut running = FuturesUnordered::new();
        loop {
            if let Some(p) = rest.next() {
                running.push(ask(p));
            } else if running.is_empty() {
                return None;
            }
            tokio::select! {
                Some(reply) = running.next() => if let Ok(raw) = reply {
                    reached = true;
                    if dns::answer(q, &raw).is_some() {
                        return Some(raw);
                    }
                },
                _ = sleep(ms(700)), if rest.len() > 0 => (),
            }
        }
    })
    .await
    .ok()
    .flatten();
    (answer, reached)
}
pub async fn wire(q: &[u8], limit: Duration) -> Option<Vec<u8>> {
    let began = HEALTH.begin();
    let (answer, reached) =
        hedge(q, limit, |(name, ip)| doh(name, (ip, 443).into(), q, limit)).await;
    HEALTH.end(began, reached);
    answer
}
#[derive(Default)]
struct Cache {
    data: HashMap<Vec<u8>, (Option<Vec<u8>>, Instant)>,
    order: VecDeque<Vec<u8>>,
}
impl Cache {
    fn put(&mut self, k: Vec<u8>, raw: Option<Vec<u8>>, ttl: u32) {
        self.order.retain(|x| x != &k);
        self.order.push_back(k.clone());
        self.data
            .insert(k, (raw, Instant::now() + Duration::from_secs(ttl.into())));
        if self.data.len() > 4096
            && let Some(key) = self.order.pop_front()
        {
            self.data.remove(&key);
        }
    }
    // A cached None suppresses a repeated proxy lookup after failure.
    fn get(&mut self, k: &[u8]) -> Option<Option<Vec<u8>>> {
        let (raw, until) = self.data.get(k)?;
        if *until <= Instant::now() {
            return None;
        }
        self.order.retain(|x| x != k);
        self.order.push_back(k.into());
        Some(raw.clone())
    }
}
type Flight = tokio::sync::OnceCell<Option<Vec<u8>>>;
#[derive(Default)]
struct Pool {
    cache: Mutex<Cache>,
    active: Mutex<HashMap<Vec<u8>, std::sync::Weak<Flight>>>,
}
impl Pool {
    async fn resolve<F: Future<Output = Option<Vec<u8>>>>(
        &self,
        q: &[u8],
        job: F,
        proxy: bool,
    ) -> Option<Vec<u8>> {
        let key = dns::key(q);
        let slot = {
            let mut m = self.active.lock();
            if let Some(v) = self.cache.lock().get(key) {
                return v;
            }
            if let Some(item) = m.get(key).and_then(|w| w.upgrade()) {
                item
            } else {
                if m.len() >= MAX_PENDING {
                    m.retain(|_, v| v.strong_count() > 0);
                }
                let c = Arc::new(Flight::new());
                m.insert(key.to_vec(), Arc::downgrade(&c));
                c
            }
        };
        slot.get_or_init(|| async {
            let raw = job.await;
            let answer = raw.as_deref().and_then(|bytes| dns::answer(q, bytes));
            let (value, ttl) = match answer {
                Some((ttl, _)) if !proxy => (raw, ttl.clamp(30, 600)),
                Some((ttl, ips)) if !ips.is_empty() => (raw, ttl.clamp(60, 300)),
                _ if proxy => (None, 3),
                _ => return None,
            };
            self.cache.lock().put(key.into(), value.clone(), ttl);
            value
        })
        .await
        .clone()
    }
}
pub struct Resolver {
    pool: Pool,
    work: Semaphore,
}
impl Default for Resolver {
    fn default() -> Self {
        Self {
            pool: Pool::default(),
            work: Semaphore::new(16),
        }
    }
}
impl Resolver {
    pub async fn ips(&self, host: &str) -> Vec<Ipv4Addr> {
        if let Ok(ip) = host.parse() {
            return vec![ip];
        }
        if local(host) || !host.contains('.') || !valid(host) {
            return vec![];
        }
        let Some(q) = dns::query(host) else {
            return vec![];
        };
        let answer = self
            .pool
            .resolve(
                &q,
                async {
                    timeout(ms(2800), async {
                        let _permit = self.work.acquire().await.ok()?;
                        wire(&q, ms(2600)).await
                    })
                    .await
                    .ok()
                    .flatten()
                },
                true,
            )
            .await;
        answer
            .and_then(|raw| dns::answer(&q, &raw))
            .map(|(_, ips)| ips)
            .unwrap_or_default()
    }
}
pub struct Forwarder {
    pub port: u16,
    pub ipv6: bool,
    stop: CancellationToken,
    task: JoinHandle<()>,
}
impl Forwarder {
    pub async fn start(port: u16) -> io::Result<Self> {
        Self::with(port, |q| async move { wire(&q, ms(3000)).await }).await
    }
    pub async fn with<F, Fut>(port: u16, resolve: F) -> io::Result<Self>
    where
        F: Fn(Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let v4 = UdpSocket::bind(("127.0.0.1", port)).await?;
        let port = v4.local_addr()?.port();
        let mut list = vec![v4];
        if let Ok(s) = UdpSocket::bind(("::1", port)).await {
            list.push(s)
        }
        let ipv6 = list.len() > 1;
        let stop = CancellationToken::new();
        let token = stop.clone();
        let task = tokio::spawn(async move {
            let hub = Arc::new((
                Pool::default(),
                Semaphore::new(MAX_PENDING),
                Semaphore::new(MAX_WORK),
                resolve,
            ));
            let mut listeners = JoinSet::new();
            for sock in list {
                let sock = Arc::new(sock);
                let h = hub.clone();
                listeners.spawn(async move {
                    let mut jobs = JoinSet::new();
                    let mut buf = vec![0; 65535];
                    loop {
                        let (n, peer) = tokio::select! {
                            Some(_) = jobs.join_next(), if !jobs.is_empty() => continue,
                            res = sock.recv_from(&mut buf) => match res {
                                Ok(pair) => pair,
                                Err(_) => continue,
                            }
                        };
                        if n < 12 || buf[2] & 128 != 0 {
                            continue;
                        }
                        let q = buf[..n].to_vec();
                        let s = sock.clone();
                        let h = h.clone();
                        if h.1.available_permits() == 0 || jobs.len() >= MAX_PENDING {
                            let _ = s.send_to(&dns::servfail(&q), peer).await;
                            continue;
                        }
                        jobs.spawn(async move {
                            let Ok(_pending) = h.1.try_acquire() else {
                                let _ = s.send_to(&dns::servfail(&q), peer).await;
                                return;
                            };
                            let work = async {
                                let _work = h.2.acquire().await.ok()?;
                                (h.3)(q.clone()).await
                            };
                            let mut result =
                                h.0.resolve(&q, work, false)
                                    .await
                                    .unwrap_or_else(|| dns::servfail(&q));
                            result[..2].copy_from_slice(&q[..2]);
                            let _ = s.send_to(&result, peer).await;
                        });
                    }
                });
            }
            token.cancelled().await;
            listeners.shutdown().await;
        });
        Ok(Self {
            port,
            ipv6,
            stop,
            task,
        })
    }
    pub async fn stop(mut self) {
        self.stop.cancel();
        let _ = (&mut self.task).await;
    }
}
impl Drop for Forwarder {
    fn drop(&mut self) {
        self.stop.cancel()
    }
}
