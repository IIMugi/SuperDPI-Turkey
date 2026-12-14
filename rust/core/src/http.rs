use crate::{clean, local, valid};
use std::io::{Error, ErrorKind, Result};
pub fn invalid() -> Error {
    ErrorKind::InvalidData.into()
}
pub struct Request {
    pub host: String,
    pub port: u16,
    pub connect: bool,
    pub pac: bool,
    pub body: Body,
    pub head: bool,
}
#[derive(Clone, Copy, PartialEq)]
pub enum Body {
    Length(u64),
    Chunked,
    Upgrade,
    UntilClose,
}
fn lines(v: &[u8]) -> Result<impl Iterator<Item = &str>> {
    let h = std::str::from_utf8(v)
        .map_err(|_| invalid())?
        .strip_suffix("\r\n\r\n")
        .ok_or_else(invalid)?;
    if h.split("\r\n").any(|s| s.bytes().any(|b| b < 32 && b != 9)) {
        return Err(invalid());
    }
    Ok(h.split("\r\n"))
}
fn pair(s: &str) -> Result<(String, &str)> {
    let (k, v) = s.split_once(':').ok_or_else(invalid)?;
    if k.is_empty()
        || !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
    {
        return Err(invalid());
    }
    Ok((k.to_ascii_lowercase(), v.trim()))
}
fn authority(s: &str, default: u16) -> Result<(String, u16)> {
    let (h, p) = if s.ends_with(']') || !s.contains(':') {
        (s, default)
    } else {
        let (h, p) = s.rsplit_once(':').ok_or_else(invalid)?;
        (h, p.parse().map_err(|_| invalid())?)
    };
    let h = clean(h);
    if p == 0 || (!valid(&h) && h.parse::<std::net::Ipv6Addr>().is_err()) {
        return Err(invalid());
    }
    Ok((h, p))
}
pub fn framing(v: &[u8], response: bool) -> Result<Body> {
    let (mut len, mut chunk, mut upgrade, mut conn) = (None, false, false, false);
    for l in lines(v)?.skip(1) {
        let (k, s) = pair(l)?;
        match k.as_str() {
            "content-length" => {
                if len.is_some() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid());
                }
                len = Some(s.parse().map_err(|_| invalid())?)
            }
            "transfer-encoding" => {
                if chunk || !s.eq_ignore_ascii_case("chunked") {
                    return Err(invalid());
                }
                chunk = true
            }
            "upgrade" => upgrade = true,
            "connection" => {
                conn = s
                    .split(',')
                    .any(|x| x.trim().eq_ignore_ascii_case("upgrade"))
            }
            _ => (),
        }
    }
    if chunk && len.is_some() {
        return Err(invalid());
    }
    Ok(if upgrade && conn && !chunk && len.is_none() {
        Body::Upgrade
    } else if chunk {
        Body::Chunked
    } else if let Some(n) = len {
        Body::Length(n)
    } else if response {
        Body::UntilClose
    } else {
        Body::Length(0)
    })
}
pub fn parse(v: &[u8], listen: u16) -> Result<Request> {
    let mut iter = lines(v)?;
    let mut first = iter.next().ok_or_else(invalid)?.split(' ');
    let method = first.next().ok_or_else(invalid)?;
    let target = first.next().ok_or_else(invalid)?;
    if !matches!(first.next(), Some("HTTP/1.1" | "HTTP/1.0")) || first.next().is_some() {
        return Err(invalid());
    }
    let connect = method == "CONNECT";
    let mut hdr = None;
    for line in iter {
        let (k, x) = pair(line)?;
        if k == "host" && hdr.replace(x).is_some() {
            return Err(invalid());
        }
    }
    let (host, port) = if connect {
        authority(target, 443)?
    } else {
        authority(hdr.ok_or_else(invalid)?, 80)?
    };
    let mut path = target;
    if let Some(url) = target.strip_prefix("http://") {
        let (a, p) = url.split_once('/').unwrap_or((url, ""));
        if authority(a, 80)? != (host.clone(), port) {
            return Err(invalid());
        }
        path = if p == "proxy.pac" { "/proxy.pac" } else { "" };
    }
    let pac = method == "GET" && path == "/proxy.pac" && local(&host) && port == listen;
    Ok(Request {
        host,
        port,
        pac,
        connect,
        body: framing(v, false)?,
        head: method == "HEAD",
    })
}
pub fn rewrite(v: &[u8], obfuscate: bool) -> Result<Vec<u8>> {
    let mut iter = lines(v)?;
    let first = iter.next().ok_or_else(invalid)?;
    let upgrade = framing(v, false)? == Body::Upgrade;
    let mut out = format!("{first}\r\n");
    for line in iter {
        let (k, _) = pair(line)?;
        if matches!(
            k.as_str(),
            "proxy-authorization" | "proxy-authenticate" | "proxy-connection" | "keep-alive"
        ) || (!upgrade && matches!(k.as_str(), "connection" | "upgrade"))
        {
            continue;
        }
        if k == "host" && obfuscate {
            out.push_str("hoSt");
            out.push_str(&line[4..])
        } else {
            out.push_str(line)
        }
        out.push_str("\r\n")
    }
    if !upgrade {
        out.push_str("Connection: close\r\n")
    }
    out.push_str("\r\n");
    Ok(out.into_bytes())
}
