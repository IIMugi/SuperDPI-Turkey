use crate::{clean, local, valid};
use std::borrow::Cow;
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
fn lines(v: &[u8], response: bool) -> Result<Vec<Cow<'_, [u8]>>> {
    if !v.ends_with(b"\r\n\r\n") {
        return Err(invalid());
    }
    let mut lines: Vec<Cow<'_, [u8]>> = Vec::new();
    for raw in v[..v.len() - 2].split_inclusive(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r\n").ok_or_else(invalid)?;
        if line.is_empty() || line.iter().any(|&b| (b < 32 && b != 9) || b == 127) {
            return Err(invalid());
        }
        if matches!(line[0], b' ' | b'\t') {
            if !response || lines.len() < 2 {
                return Err(invalid());
            }
            let prev = lines.last_mut().ok_or_else(invalid)?.to_mut();
            prev.push(b' ');
            prev.extend_from_slice(line.trim_ascii_start());
        } else {
            lines.push(Cow::Borrowed(line));
        }
    }
    Ok(lines)
}
fn text(v: &[u8]) -> Result<&str> {
    std::str::from_utf8(v).map_err(|_| invalid())
}
fn pair(s: &[u8]) -> Result<(String, &[u8])> {
    let colon = s.iter().position(|&b| b == b':').ok_or_else(invalid)?;
    let k = text(&s[..colon])?;
    if k.is_empty()
        || !k
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
    {
        return Err(invalid());
    }
    Ok((k.to_ascii_lowercase(), s[colon + 1..].trim_ascii()))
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
    body(&lines(v, response)?, response)
}
fn body(lines: &[Cow<'_, [u8]>], response: bool) -> Result<Body> {
    let (mut len, mut chunk, mut upgrade, mut conn) = (None, false, false, false);
    for l in lines.iter().skip(1) {
        let (k, s) = pair(l)?;
        match k.as_str() {
            "content-length" => {
                for value in s.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
                    if value.is_empty()
                        || !value.iter().all(u8::is_ascii_digit)
                        || len.replace(value).is_some_and(|old| old != value)
                    {
                        return Err(invalid());
                    }
                }
            }
            "transfer-encoding" => {
                if chunk || !s.eq_ignore_ascii_case(b"chunked") {
                    return Err(invalid());
                }
                chunk = true
            }
            "upgrade" => upgrade = true,
            "connection" => {
                conn = s
                    .split(|&b| b == b',')
                    .any(|x| x.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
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
        Body::Length(text(n)?.parse().map_err(|_| invalid())?)
    } else if response {
        Body::UntilClose
    } else {
        Body::Length(0)
    })
}
pub fn parse(v: &[u8], listen: u16) -> Result<Request> {
    let lines = lines(v, false)?;
    let mut iter = lines.iter();
    let mut first = text(iter.next().ok_or_else(invalid)?)?.split(' ');
    let method = first.next().ok_or_else(invalid)?;
    let target = first.next().ok_or_else(invalid)?;
    if !matches!(first.next(), Some("HTTP/1.1" | "HTTP/1.0")) || first.next().is_some() {
        return Err(invalid());
    }
    let connect = method == "CONNECT";
    let mut hdr = None;
    for line in iter {
        let (k, x) = pair(line)?;
        if k == "host" && hdr.replace(text(x)?).is_some() {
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
        body: body(&lines, false)?,
        head: method == "HEAD",
    })
}
pub fn rewrite(v: &[u8], obfuscate: bool) -> Result<Vec<u8>> {
    rewrite_with_body(v, obfuscate).map(|(_, head)| head)
}
pub fn rewrite_with_body(v: &[u8], obfuscate: bool) -> Result<(Body, Vec<u8>)> {
    let response = v.starts_with(b"HTTP/");
    let lines = lines(v, response)?;
    let mode = body(&lines, response)?;
    let (first, fields) = lines.split_first().ok_or_else(invalid)?;
    let close = mode != Body::Upgrade && !(response && first.get(9) == Some(&b'1'));
    let mut out = Vec::with_capacity(v.len() + 20);
    out.extend_from_slice(first);
    out.extend_from_slice(b"\r\n");
    let mut sent_length = false;
    for line in fields {
        let (k, value) = pair(line)?;
        if matches!(
            k.as_str(),
            "proxy-authorization" | "proxy-authenticate" | "proxy-connection" | "keep-alive"
        ) || (close && matches!(k.as_str(), "connection" | "upgrade"))
        {
            continue;
        }
        if k == "content-length" {
            if sent_length {
                continue;
            }
            sent_length = true;
            if value.contains(&b',') {
                let Body::Length(n) = mode else {
                    return Err(invalid());
                };
                out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes());
                continue;
            }
        }
        if k == "host" && obfuscate {
            out.extend_from_slice(b"hoSt");
            out.extend_from_slice(&line[4..])
        } else {
            out.extend_from_slice(line)
        }
        out.extend_from_slice(b"\r\n")
    }
    if close {
        out.extend_from_slice(b"Connection: close\r\n")
    }
    out.extend_from_slice(b"\r\n");
    Ok((mode, out))
}
