use super::*;
use tokio::io::AsyncBufRead;
use tokio_util::io::{InspectReader, InspectWriter};

async fn idle_timeout(mut last: tokio::sync::watch::Receiver<Instant>) {
    loop {
        let deadline = *last.borrow_and_update() + ms(300000);
        tokio::time::sleep_until(deadline).await;
        if !last.has_changed().unwrap_or(false) {
            return;
        }
    }
}
async fn line<R: AsyncBufRead + Unpin>(r: &mut R, b: &mut Vec<u8>) -> io::Result<()> {
    let left = 65536usize.checked_sub(b.len()).ok_or_else(invalid)?;
    if r.take(left as u64).read_until(b'\n', b).await? == 0 || !b.ends_with(b"\r\n") {
        return Err(invalid());
    }
    Ok(())
}
pub async fn header<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    loop {
        line(r, &mut b).await?;
        if b.ends_with(b"\r\n\r\n") {
            return Ok(b);
        }
    }
}
pub async fn fill<R: AsyncRead + Unpin>(r: &mut R, b: &mut Vec<u8>, n: usize) -> io::Result<()> {
    if b.len() < n {
        let i = b.len();
        b.resize(n, 0);
        r.read_exact(&mut b[i..]).await?;
    }
    Ok(())
}
pub fn status(head: &[u8]) -> io::Result<u16> {
    if !head.starts_with(b"HTTP/1.") {
        return Err(invalid());
    }
    std::str::from_utf8(head.get(9..12).ok_or_else(invalid)?)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(invalid)
}
pub async fn chunk_size<R: AsyncBufRead + Unpin>(r: &mut R) -> io::Result<(u64, Vec<u8>)> {
    let mut l = Vec::new();
    line(r, &mut l).await?;
    let n = std::str::from_utf8(&l)
        .ok()
        .and_then(|s| s.split(';').next())
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
        .ok_or_else(invalid)?;
    Ok((n, l))
}
async fn exact<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    n: u64,
) -> io::Result<()> {
    if io::copy(&mut r.take(n), w).await? != n {
        return Err(invalid());
    }
    Ok(())
}
async fn body<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
    mode: Body,
) -> io::Result<()> {
    match mode {
        Body::Length(n) => exact(r, w, n).await?,
        Body::UntilClose => {
            io::copy(r, w).await?;
        }
        Body::Upgrade => (),
        Body::Chunked => loop {
            let (n, l) = chunk_size(r).await?;
            w.write_all(&l).await?;
            if n == 0 {
                let mut tail = Vec::new();
                loop {
                    let old = tail.len();
                    line(r, &mut tail).await?;
                    if tail.len() == old + 2 {
                        break;
                    }
                }
                w.write_all(&tail).await?;
                break;
            }
            exact(r, w, n).await?;
            if r.read_u16().await? != 0x0d0a {
                return Err(invalid());
            }
            w.write_all(b"\r\n").await?;
        },
    }
    w.flush().await
}
pub async fn exchange(
    mut c: BufReader<TcpStream>,
    mut s: BufReader<TcpStream>,
    mode: Body,
    head: bool,
) -> io::Result<()> {
    // Stream both directions so 100 Continue can unblock the request body.
    let upgraded = {
        let (tick, last) = tokio::sync::watch::channel(Instant::now());
        let activity = |bytes: &[u8]| {
            if !bytes.is_empty() {
                tick.send_replace(Instant::now());
            }
        };
        let (cr, cw) = io::split(&mut c);
        let (sr, sw) = io::split(&mut s);
        let mut cr = BufReader::new(InspectReader::new(cr, activity));
        let mut sr = BufReader::new(InspectReader::new(sr, activity));
        let mut cw = InspectWriter::new(cw, activity);
        let mut sw = InspectWriter::new(sw, activity);
        let request = body(&mut cr, &mut sw, mode);
        let response = async {
            loop {
                let h = header(&mut sr).await?;
                let code = status(&h)?;
                let (response_body, h) = http::rewrite_with_body(&h, false)?;
                if code == 101 && mode == Body::Upgrade {
                    cw.write_all(&h).await?;
                    cw.write_all(sr.buffer()).await?;
                    return Ok::<_, io::Error>(true);
                }
                if (100..200).contains(&code) {
                    cw.write_all(&h).await?;
                    continue;
                }
                cw.write_all(&h).await?;
                if !head && !matches!(code, 204 | 304) {
                    body(&mut sr, &mut cw, response_body).await?
                }
                return Ok(false);
            }
        };
        let transfer = async {
            tokio::pin!(response);
            tokio::select! {r=&mut response=>r,r=request=>{r?;response.await}}
        };
        tokio::select! {
            result = transfer => result?,
            _ = idle_timeout(last) => return Ok(()),
        }
    };
    if upgraded {
        relay(c, s).await?
    }
    Ok(())
}
pub async fn relay<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin>(
    a: A,
    b: B,
) -> io::Result<()> {
    let (ar, aw) = io::split(a);
    let (br, bw) = io::split(b);
    let (tick, last) = tokio::sync::watch::channel(Instant::now());
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        mut r: R,
        mut w: W,
        tx: tokio::sync::watch::Sender<Instant>,
    ) -> io::Result<()> {
        let mut bytes = vec![0; 32768];
        loop {
            let n = r.read(&mut bytes).await?;
            if n == 0 {
                return w.shutdown().await;
            }
            tx.send_replace(Instant::now());
            w.write_all(&bytes[..n]).await?
        }
    }
    tokio::select! {
        _ = idle_timeout(last) => Ok(()),
        res = async { tokio::try_join!(pump(ar,bw,tick.clone()),pump(br,aw,tick)) } => res.map(|_|()),
    }
}
