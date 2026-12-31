use crate::{Strategy, local};
use std::{borrow::Cow, ops::Range};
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
/// Rewrites the ClientHello as two TLS records that divide the server name.
/// Record framing is outside the handshake transcript, so the server hashes the same bytes.
fn split_record(v: &[u8]) -> Option<Vec<u8>> {
    let name = sni(v).filter(|r| r.len() >= 4)?;
    let mid = name.start + name.len() / 2;
    let end = 5 + u16::from_be_bytes([v[3], v[4]]) as usize;
    let mut out = Vec::with_capacity(v.len() + 5);
    for body in [&v[5..mid], v.get(mid..end)?] {
        out.extend_from_slice(&v[..3]);
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
    }
    out.extend_from_slice(&v[end..]);
    Some(out)
}
pub fn parts(v: &[u8], s: Strategy) -> Vec<Cow<'_, [u8]>> {
    if !v.starts_with(&[22, 3]) || v.len() < 6 {
        return vec![v.into()];
    }
    match s {
        Strategy::Fast if v.len() >= 43 && v[5] == 1 => {
            let mid = sni(v)
                .filter(|r| r.len() >= 4)
                .map_or(17, |r| r.start + r.len() / 2);
            vec![v[..2].into(), v[2..mid].into(), v[mid..].into()]
        }
        Strategy::Micro => {
            let end = (sni(v).map_or(240, |r| r.end) + 4).max(200).min(v.len());
            let mut a: Vec<_> = v[..end].chunks(2).map(Cow::from).collect();
            if end < v.len() {
                a.push(v[end..].into())
            }
            a
        }
        Strategy::Record => vec![split_record(v).map_or(v.into(), Cow::from)],
        _ => vec![v.into()],
    }
}
fn matches(pattern: &str, h: &str) -> bool {
    let p = crate::clean(pattern);
    p == h
        || p.strip_prefix("*.").is_some_and(|suffix| {
            suffix.contains('.') && h.split_once('.').is_some_and(|(_, tail)| tail == suffix)
        })
}
#[test]
fn malformed_leaf_is_neutral() {
    assert!(!bad_leaf(&[0x30, 3, 2], "target.example"));
}
#[test]
fn nameless_leaf_is_neutral() {
    // The TLS fixture's DER leaf starts after the handshake and length fields.
    let mut der = include_bytes!("../tests/fake.bin")[57..].to_vec();
    // Rename the SAN extension, leaving only the subject CN.
    der[192 - 57] = 0x7f;
    assert!(bad_leaf(&der, "target.example"));
    assert!(!bad_leaf(&der, "other.example"));
    // Change CN to organizationName without changing the DER lengths.
    der[146 - 57] = 10;
    let (_, leaf) = parse_x509_certificate(&der).unwrap();
    assert!(leaf.subject_alternative_name().unwrap().is_none());
    assert!(leaf.subject().iter_common_name().next().is_none());
    assert!(!bad_leaf(&der, "target.example"));
}
#[test]
fn self_issued_leaf_still_detected() {
    let data = include_bytes!("../tests/fake.bin");
    let mut der = data[57..].to_vec();
    // Copy subject into issuer and adjust the certificate and TBS lengths.
    der.splice(84 - 57..104 - 57, data[136..162].iter().copied());
    der[2] += 6;
    der[5] += 6;
    assert!(bad_leaf(&der, "other.example"));
}
fn bad_leaf(der: &[u8], h: &str) -> bool {
    let Ok((_, c)) = parse_x509_certificate(der) else {
        return false;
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
    let mut names = c
        .subject()
        .iter_common_name()
        .filter_map(|n| n.as_str().ok())
        .peekable();
    names.peek().is_some() && !names.any(|d| matches(d, h))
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
