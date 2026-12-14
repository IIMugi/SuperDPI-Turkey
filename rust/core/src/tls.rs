use crate::{Strategy, local};
use std::ops::Range;
use x509_parser::prelude::*;
fn take<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (v, r) = s.split_at_checked(n)?;
    *s = r;
    Some(v)
}
fn number(s: &mut &[u8], n: usize) -> Option<usize> {
    Some(take(s, n)?.iter().fold(0, |a, b| a * 256 + *b as usize))
}
fn field<'a>(s: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let len = number(s, n)?;
    take(s, len)
}
pub fn sni(input: &[u8]) -> Option<Range<usize>> {
    let mut s = input.strip_prefix(&[22, 3])?.get(1..)?;
    let mut r = field(&mut s, 2)?.strip_prefix(&[1])?;
    let mut body = field(&mut r, 3)?.get(34..)?;
    field(&mut body, 1)?;
    field(&mut body, 2)?;
    field(&mut body, 1)?;
    let mut exts = field(&mut body, 2)?;
    while !exts.is_empty() {
        let kind = number(&mut exts, 2)?;
        let mut x = field(&mut exts, 2)?;
        if kind == 0 {
            let mut names = field(&mut x, 2)?;
            while !names.is_empty() {
                let tag = number(&mut names, 1)?;
                let h = field(&mut names, 2)?;
                if tag == 0 && h.len() >= 2 {
                    let p = h.as_ptr() as usize - input.as_ptr() as usize;
                    return Some(p..p + h.len());
                }
            }
        }
    }
    None
}
pub fn parts(v: &[u8], s: Strategy) -> Vec<&[u8]> {
    if !v.starts_with(&[22, 3]) || v.len() < 6 {
        return vec![v];
    }
    match s {
        Strategy::Fast if v.len() >= 43 && v[5] == 1 => {
            let mid = sni(v)
                .filter(|r| r.len() >= 4)
                .map_or(17, |r| r.start + r.len() / 2);
            vec![&v[..2], &v[2..mid], &v[mid..]]
        }
        Strategy::Micro => {
            let end = (sni(v).map_or(240, |r| r.end) + 4).max(200).min(v.len());
            let mut a: Vec<_> = v[..end].chunks(2).collect();
            if end < v.len() {
                a.push(&v[end..])
            }
            a
        }
        _ => vec![v],
    }
}
fn matches(pattern: &str, h: &str) -> bool {
    let p = crate::clean(pattern);
    p == h
        || p.strip_prefix("*.").is_some_and(|suffix| {
            suffix.contains('.') && h.split_once('.').is_some_and(|(_, tail)| tail == suffix)
        })
}
fn bad_leaf(der: &[u8], h: &str) -> bool {
    let Ok((_, c)) = parse_x509_certificate(der) else {
        return true;
    };
    if c.issuer() == c.subject() {
        return true;
    }
    if let Ok(Some(san)) = c.subject_alternative_name() {
        let mut dns = san
            .value
            .general_names
            .iter()
            .filter_map(|n| {
                if let GeneralName::DNSName(d) = n {
                    Some(*d)
                } else {
                    None
                }
            })
            .peekable();
        if dns.peek().is_some() {
            return !dns.any(|d| matches(d, h));
        }
    }
    !c.subject()
        .iter_common_name()
        .any(|n| n.as_str().is_ok_and(|d| matches(d, h)))
}
pub fn fake(mut s: &[u8], host: &str) -> bool {
    if local(host) || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if s.len() >= 43 && s.starts_with(&[22, 3]) && s[5] != 2 {
        return true;
    }
    let mut clear = Vec::new();
    while s.len() >= 5 && s[0] == 22 {
        s = &s[3..];
        let Some(rec) = field(&mut s, 2) else { break };
        clear.extend_from_slice(rec);
    }
    let mut rest = clear.as_slice();
    while let Some(kind) = number(&mut rest, 1) {
        let Some(mut v) = field(&mut rest, 3) else {
            break;
        };
        if kind == 11
            && let Some(mut entries) = field(&mut v, 3)
            && let Some(cert) = field(&mut entries, 3)
        {
            return bad_leaf(cert, &crate::clean(host));
        }
    }
    false
}
