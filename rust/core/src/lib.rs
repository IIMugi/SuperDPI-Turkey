#![forbid(unsafe_code)]
pub mod dns;
pub mod http;
mod store;
pub mod tls;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::Path,
    sync::LazyLock,
};
pub use store::*;

pub fn clean(s: &str) -> String {
    s.trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase()
}
pub fn valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
pub fn domain(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let host = clean(
        s.strip_prefix("https://")
            .or_else(|| s.strip_prefix("http://"))
            .unwrap_or(&s)
            .split('/')
            .next()?,
    );
    (host.contains('.') && valid(&host)).then_some(host)
}
pub fn local(s: &str) -> bool {
    let s = clean(s);
    s == "localhost"
        || s.ends_with(".localhost")
        || s.parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback() || ip.to_canonical().is_unspecified())
}
pub fn base(s: &str) -> String {
    static SUFFIX: LazyLock<BTreeSet<String>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../data/suffix.json")).expect("suffix")
    });
    let s = clean(s);
    if s.parse::<IpAddr>().is_ok() {
        return s;
    }
    let mut dots = s.rmatch_indices('.');
    let Some((i, _)) = dots.nth(1) else { return s };
    if SUFFIX.contains(&s[i + 1..]) {
        return s[dots.next().map_or(0, |(i, _)| i + 1)..].into();
    }
    s[i + 1..].into()
}
pub fn pac(port: u16, extra: &[&str]) -> String {
    let mut names: Vec<String> =
        serde_json::from_str(include_str!("../data/pac.json")).expect("pac");
    names.extend(extra.iter().filter_map(|d| domain(d)).take(300));
    let map: BTreeMap<_, _> = names.into_iter().map(|s| (s, 1)).collect();
    let json = serde_json::to_string(&map).expect("domains");
    format!(
        r#"function FindProxyForURL(url, host) {{
 var h = host.toLowerCase().replace(/\.$/, "");
 if (isPlainHostName(h) || shExpMatch(h, "*.local") || shExpMatch(h, "127.*") ||
     shExpMatch(h, "192.168.*") || shExpMatch(h, "10.*")) return "DIRECT";
 var direct = {json};
 while (h) {{
   if (direct.hasOwnProperty(h)) return "DIRECT";
   var i = h.indexOf(".");
   if (i < 0) break;
   h = h.substring(i+1);
 }}
 return "PROXY 127.0.0.1:{port}; DIRECT";
}}
"#
    )
}

#[derive(Deserialize, Debug)]
pub struct CommandSpec {
    pub executable: String,
    pub args: Vec<String>,
    pub cwd: String,
}
#[derive(Deserialize, Debug)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub badge: String,
    pub priority: u8,
    pub requires_admin: bool,
    pub needs_clean_dns: bool,
    pub uses_native_proxy: bool,
    pub smart_autopilot: bool,
    pub commands: Vec<CommandSpec>,
}
pub fn profiles() -> &'static [Profile] {
    static LIST: LazyLock<Vec<Profile>> = LazyLock::new(|| {
        serde_json::from_str(include_str!("../data/profiles.json")).expect("profiles")
    });
    &LIST
}
pub fn profile(id: &str) -> &'static Profile {
    profiles()
        .iter()
        .find(|p| p.id == id)
        .unwrap_or(&profiles()[0])
}
pub fn game(exe: &str) -> Option<&'static str> {
    static G: LazyLock<BTreeMap<String, String>> =
        LazyLock::new(|| serde_json::from_str(include_str!("../data/games.json")).expect("games"));
    G.get(&exe.to_ascii_lowercase()).map(String::as_str)
}
pub fn isp(org: &str) -> String {
    let org = org.to_lowercase();
    let asn = org
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches("as");
    let list: Vec<(Vec<String>, String, String)> =
        serde_json::from_str(include_str!("../data/isp.json")).expect("isp");
    for (keys, name, _) in list {
        if keys[0] == asn || keys[1..].iter().any(|k| org.contains(k)) {
            return name;
        }
    }
    org.chars().filter(|c| !c.is_control()).take(34).collect()
}
pub fn modem(dir: &Path, rules: &BTreeMap<String, Strategy>, open: bool) -> String {
    let collect = |initial: &str, file: &str| {
        initial
            .lines()
            .chain(file.lines())
            .map(clean)
            .filter(|d| valid(d) && d.contains('.'))
            .map(|s| base(&s))
            .collect::<BTreeSet<_>>()
    };
    let read = |file: &str| std::fs::read_to_string(dir.join(file)).unwrap_or_default();
    let mut blocked = collect(SEED, &read("auto_blocked_hosts.txt"));
    let mut safe = collect(SAFE, &read("safe_direct_hosts.txt"));
    for (s, st) in rules {
        if valid(s) && s.contains('.') && base(s) == *s {
            if *st == Strategy::Direct {
                safe.insert(s.clone());
                blocked.remove(s);
            } else {
                blocked.insert(s.clone());
                safe.remove(s);
            }
        }
    }
    safe.retain(|d| !blocked.contains(d));
    let tpl = if open {
        include_str!("../data/openwrt.sh.in")
    } else {
        include_str!("../data/keenetic.sh.in")
    };
    tpl.replace('\r', "")
        .replace("{len(b_list)}", &blocked.len().to_string())
        .replace("{len(s_list)}", &safe.len().to_string())
        .replace(
            "{blocked_txt}",
            &blocked.into_iter().collect::<Vec<_>>().join("\n"),
        )
        .replace(
            "{safe_txt}",
            &safe.into_iter().collect::<Vec<_>>().join("\n"),
        )
}
