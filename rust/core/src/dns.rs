use hickory_proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::net::Ipv4Addr;
pub fn query(host: &str) -> Option<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(host).ok()?, RecordType::A));
    msg.to_vec().ok()
}
pub fn key(q: &[u8]) -> &[u8] {
    q.get(2..).unwrap_or_default()
}
pub fn servfail(q: &[u8]) -> Vec<u8> {
    if let Ok(m) = Message::from_vec(q) {
        let mut r = Message::new();
        r.set_id(m.id())
            .set_message_type(MessageType::Response)
            .set_recursion_desired(m.recursion_desired())
            .set_recursion_available(true)
            .set_response_code(ResponseCode::ServFail)
            .add_queries(m.queries().to_vec());
        if let Ok(out) = r.to_vec() {
            return out;
        }
    }
    let mut v = vec![0; 12];
    if q.len() >= 3 {
        v[..2].copy_from_slice(&q[..2]);
        v[2] = 0x80 | (q[2] & 0x79);
        v[3] = 0x82
    }
    v
}
pub fn private(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.octets()[0] == 0
        || ip.is_multicast()
        || ip.is_broadcast()
}
pub fn suspect(a: &[Ipv4Addr], b: &[Ipv4Addr]) -> bool {
    !a.is_empty()
        && (b
            .iter()
            .any(|ip| private(*ip) || matches!(&ip.octets()[..2], [195, 175] | [212, 252]))
            || !a
                .iter()
                .any(|x| b.iter().any(|y| x.octets()[..2] == y.octets()[..2])))
}
pub fn answer(q: &[u8], raw: &[u8]) -> Option<(u32, Vec<Ipv4Addr>)> {
    let m = Message::from_vec(raw).ok()?;
    let ask = Message::from_vec(q).ok()?;
    if ask.query_count() != 1
        || ask.message_type() != MessageType::Query
        || m.message_type() != MessageType::Response
        || m.truncated()
        || m.id() != ask.id()
        || m.queries() != ask.queries()
        || !matches!(
            m.response_code(),
            ResponseCode::NoError | ResponseCode::NXDomain
        )
    {
        return None;
    }
    let ttl = m
        .answers()
        .iter()
        .chain(m.name_servers())
        .map(|r| r.ttl())
        .min()
        .unwrap_or(60);
    let mut owner = ask.queries().first()?.name();
    for _ in 0..16 {
        if let Some(alias) = m.answers().iter().find_map(|r| match r.data() {
            RData::CNAME(c) if r.name() == owner => Some(&c.0),
            _ => None,
        }) {
            owner = alias
        } else {
            break;
        }
    }
    let ips = m
        .answers()
        .iter()
        .filter_map(|r| match r.data() {
            RData::A(ip)
                if r.name() == owner
                    && !private(ip.0)
                    && m.response_code() == ResponseCode::NoError =>
            {
                Some(ip.0)
            }
            _ => None,
        })
        .collect();
    Some((ttl, ips))
}
