use proptest::prelude::*;
use std::{fs, sync::Arc};
use superdpi_core::{Strategy::*, *};
fn hello(name: &str) -> Vec<u8> {
    let mut v = vec![22, 3, 1, 0, 0, 1, 0, 0, 0, 3, 3];
    v.extend([0; 32]);
    v.extend([0, 0, 2, 19, 1, 1, 0]);
    let n = name.len() as u16;
    for x in [n + 9, 0, n + 5, n + 3] {
        v.extend(x.to_be_bytes())
    }
    v.push(0);
    v.extend(n.to_be_bytes());
    v.extend(name.as_bytes());
    let a = v.len() as u16;
    v[3..5].copy_from_slice(&(a - 5).to_be_bytes());
    v[7..9].copy_from_slice(&(a - 9).to_be_bytes());
    v
}
#[test]
fn sni_split() {
    let v = hello("test.example");
    assert_eq!(&v[tls::sni(&v).unwrap()], b"test.example");
    let parts = tls::parts(&v, Fast);
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].len(), 2);
    assert_eq!(parts.concat(), v);
    assert!(
        parts
            .iter()
            .all(|p| !p.windows(12).any(|w| w == b"test.example"))
    )
}
#[test]
fn record_split() {
    let mut v = hello("test.example");
    let end = v.len();
    v.extend(b"tail");
    let out = tls::parts(&v, Record).concat();
    // Rejoin the records the way a server does.
    let (mut rest, mut body, mut records) = (&out[..], vec![], 0);
    while rest.starts_with(&[22, 3, 1]) {
        let n = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        assert!(n > 0);
        assert!(!rest[5..5 + n].windows(12).any(|w| w == b"test.example"));
        body.extend_from_slice(&rest[5..5 + n]);
        rest = &rest[5 + n..];
        records += 1;
    }
    assert_eq!((records, rest), (2, &b"tail"[..]));
    assert_eq!(body, v[5..end]);
    // Nothing to hide, nothing to change.
    let short = hello("a.b");
    assert_eq!(tls::parts(&short, Record).concat(), short);
}
#[test]
fn odd_micro() {
    let mut v = hello(&"x".repeat(140));
    assert_eq!(tls::sni(&v).unwrap().end, 201);
    v.extend([1; 100]);
    assert_eq!(tls::parts(&v, Micro).concat(), v)
}
#[test]
fn fake_cert() {
    let v = include_bytes!("fake.bin");
    assert!(tls::fake(v, "target.example"));
    assert!(!tls::fake(v, "other.example"));
    assert!(!tls::fake(&v[..40], "target.example"));
}
proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]
    #[test]
    fn wire_fuzz(mut blob in proptest::collection::vec(any::<u8>(),0..1024)) {
        for mode in [Fast,Micro,Direct] {
            prop_assert_eq!(tls::parts(&blob,mode).concat(),&blob[..]);
        }
        tls::parts(&blob,Record);
        tls::fake(&blob,"x.example");
        dns::answer(&blob,&blob);
        http::parse(&blob,1).ok();
        http::rewrite(&blob,false).ok();
        http::framing(&blob,true).ok();
        if blob.len()>6 {
            blob[..6].copy_from_slice(&[22,3,1,0,128,1]);
            tls::sni(&blob);
        }
    }
}
#[test]
fn names() {
    for (a, b) in [
        ("www.xyz.tr", "xyz.tr"),
        ("a.b.com.tr.", "b.com.tr"),
        ("a.b.co.uk", "b.co.uk"),
        ("me.github.io", "me.github.io"),
        ("[::1]", "::1"),
        ("192.168.0.2", "192.168.0.2"),
    ] {
        assert_eq!(base(a), b)
    }
}
#[test]
fn loopback() {
    for n in [
        "a.localhost",
        "LOCALHOST.",
        "127.9.1.1",
        "::1",
        "[::1]",
        "::ffff:127.0.0.1",
        "0.0.0.0",
    ] {
        assert!(local(n))
    }
    assert!(!local("localhost.example"))
}
#[test]
fn removed_profile_falls_back() {
    let id = |raw: &str| Settings::parse(raw).active_profile_id;
    assert_eq!(
        id(r#"{"active_profile_id":"goodbyedpi_removed"}"#),
        "smart_autopilot_proxy"
    );
    assert_eq!(
        id(r#"{"active_profile_id":"native_anticheat_proxy"}"#),
        "native_anticheat_proxy"
    );
}
#[test]
fn mixed_settings() {
    let s = Settings::parse(
        r#"{"custom_domains":[null,"https://ABC.example/p"],"profile_scores":null,"game_guard_enabled":false,"auto_apply_doh":null}"#,
    );
    assert_eq!(s.domains().last().unwrap(), "abc.example");
    assert!(!s.game_guard_enabled && s.auto_apply_doh);
    assert_eq!(Settings::parse("[").domains().len(), 5)
}
#[test]
fn save_error() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("file");
    fs::write(&p, "x").unwrap();
    assert!(Settings::default().save(&p).is_err());
}
#[test]
fn provisional_keeps_previous() {
    let mut s = Routes::default();
    s.record("a.example", Direct);
    s.stage("a.example", Micro);
    assert_eq!(s.get("a.example"), Some(Micro));
    assert_eq!(s.saved["a.example"], Direct);
    s.stage("b.example", Micro);
    assert!(!s.saved.contains_key("b.example"))
}
#[test]
fn delete_exception() {
    let mut s = Routes::default();
    s.record("a.example", Micro);
    s.record("cdn.a.example", Direct);
    assert_eq!(s.get("cdn.a.example"), Some(Direct));
    assert_eq!(s.get("www.a.example"), Some(Micro));
    s.remove("cdn.a.example");
    assert_eq!(s.get("a.example"), Some(Micro))
}
#[test]
fn concurrent_store() {
    let t = tempfile::tempdir().unwrap();
    let s = Arc::new(Store::open(t.path()));
    std::thread::scope(|scope| {
        for i in 0..8 {
            let s = s.clone();
            scope.spawn(move || {
                for j in 0..50 {
                    s.edit(|r| r.record(&format!("n{i}-{j}.example"), Micro));
                }
            });
        }
    });
    s.flush().unwrap();
    assert_eq!(Store::open(t.path()).snapshot().len(), 400);
    let f = t.path().join("auto_blocked_hosts.txt");
    assert!(fs::read_to_string(f).unwrap().contains("discord.com"))
}
#[test]
fn seeded() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("auto_blocked_hosts.txt");
    fs::write(&f, "own.example\n").unwrap();
    seed(t.path()).unwrap();
    assert_eq!(fs::read_to_string(f).unwrap(), "own.example\n")
}
#[test]
fn git_privacy() {
    let repo = std::path::Path::new("../..");
    let rules = include_str!("../../../.gitignore");
    for f in [
        "settings.json",
        "auto_blocked_hosts.txt",
        "learned_domains.json",
        "dns_backup.json",
    ] {
        let name = format!("config/{f}");
        assert!(rules.lines().any(|l| l == name));
        if repo.join(".git").exists() {
            let out = std::process::Command::new("git")
                .current_dir(repo)
                .args(["ls-files", "--", &name])
                .output()
                .unwrap();
            assert!(out.status.success() && out.stdout.is_empty());
        }
    }
    assert!(!include_str!("../Cargo.toml").contains('@'))
}
#[test]
fn pac_rules() {
    let pac = pac(59999, &["extra.example", "bad'}"]);
    assert!(pac.contains("extra.example") && !pac.contains("bad'"));
    assert!(pac.contains("PROXY 127.0.0.1:59999; DIRECT"));
    assert!(pac.contains("substring") && pac.contains("google.com"));
    assert!(!pac.contains("endsWith"))
}
#[test]
fn ipv6_authority() {
    let p = http::parse(b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n", 5).unwrap();
    assert_eq!((p.host.as_str(), p.port), ("::1", 443))
}
#[test]
fn pac_origin() {
    assert!(
        !http::parse(
            b"GET http://remote.example/proxy.pac HTTP/1.1\r\nHost: remote.example\r\n\r\n",
            5
        )
        .unwrap()
        .pac
    )
}
#[test]
fn strip_proxy_auth() {
    let h=b"GET / HTTP/1.1\r\nHost: x.example\r\nConnection: keep-alive\r\nProxy-Authorization: test\r\nKeep-Alive: 1\r\n\r\n";
    let v = http::rewrite(h, true).unwrap();
    assert_eq!(
        v,
        b"GET / HTTP/1.1\r\nhoSt: x.example\r\nConnection: close\r\n\r\n"
    )
}
#[test]
fn upgrade() {
    let h =
        b"GET /ws HTTP/1.1\r\nHost: x.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
    assert_eq!(http::rewrite(h, false).unwrap(), h)
}
#[test]
fn dns_flags() {
    let q = dns::query("x.example").unwrap();
    let mut v = q.clone();
    v[2] ^= 1;
    assert_ne!(dns::key(&q), dns::key(&v));
    assert_eq!(dns::servfail(&q)[3] & 15, 2)
}
#[test]
fn nodata() {
    let q = dns::query("a.example").unwrap();
    for rc in [0, 3] {
        let mut v = q.clone();
        v[2] |= 128;
        v[3] = rc;
        assert!(dns::answer(&q, &v).is_some());
        v[2] |= 2;
        assert!(dns::answer(&q, &v).is_none());
    }
    assert!(dns::answer(&q, &dns::servfail(&q)).is_none())
}
#[test]
fn profile_contract() {
    assert_eq!(profiles().len(), 6);
    // Settings from 1.x may name a removed profile.
    assert_eq!(profile("gdpi_so_nativefrag").id, profiles()[0].id);
    for p in profiles() {
        assert!(p.uses_native_proxy || !p.commands.is_empty());
        assert_eq!(p.requires_admin, !p.commands.is_empty());
        for arg in p.commands.iter().flat_map(|c| &c.args) {
            // winws accepts at most 64 split positions.
            assert!(arg.split(',').count() <= 64);
        }
    }
    assert_eq!(profile("no").priority, 1)
}
#[test]
fn isp_modem() {
    assert_eq!(isp("AS9121 TTNet"), "Türk Telekom");
    assert_ne!(isp("AS19121 unknown"), "Türk Telekom");
    assert_eq!(isp("AS34984 Turkcell"), "Turkcell Superonline");
    let t = tempfile::tempdir().unwrap();
    let routes = [("target.example".into(), Micro), ("bad\nEOF".into(), Micro)]
        .into_iter()
        .collect();
    for open in [true, false] {
        let s = modem(t.path(), &routes, open);
        assert!(
            s.contains("target.example")
                && s.contains("multidisorder")
                && !s.contains("bad\n")
                && !s.contains("$(")
        );
        assert_eq!(s.contains("uci set zapret.config"), open)
    }
}

#[test]
fn pac_in_js() {
    // Optional evaluator for development only. Neither build nor exe needs Node.
    let js = format!(
        r#"
    function isPlainHostName(h) {{return h.indexOf('.')<0;}}
    function shExpMatch(s,p) {{return p[0]==='*'?s.endsWith(p.slice(1)):s.startsWith(p.slice(0,-1));}}
    {}
    for (const h of ['extra.example','x.extra.example','google.com','www.google.com','rr1.googlevideo.com'])
        if (FindProxyForURL('',h)!=='DIRECT') process.exit(2);
    for (const h of ['breakfast.com','notgoogle.com','evil.com.attacker.net','example.net'])
        if (!FindProxyForURL('',h).startsWith('PROXY ')) process.exit(3);
    "#,
        pac(60000, &["extra.example", "bad'}"])
    );
    match std::process::Command::new("node")
        .args(["-e", &js])
        .status()
    {
        Ok(rc) => assert!(rc.success()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => assert!(!js.contains("bad'")),
        Err(e) => panic!("{e}"),
    }
}
#[test]
fn on_disk_compatibility() {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    let file = p.join("learned_domains.json");
    fs::write(&file,r#"{"a.example":"SPLIT_FAST","b.example":"MICRO_2B","c.example":"DIRECT","d.example":"TLS_RECORD","new.example":"FUTURE","null.example":null}"#).unwrap();
    let store = Store::open(p);
    assert_eq!(store.get("www.a.example"), Some(Fast));
    assert_eq!(store.get("b.example"), Some(Micro));
    assert_eq!(store.get("d.example"), Some(Record));
    store.edit(|r| r.stage("a.example", Micro));
    store.edit(|r| r.record("d.example", Direct));
    store.flush().unwrap();
    let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(read()["a.example"], "SPLIT_FAST");
    assert_eq!(read()["new.example"], "FUTURE");
    store.edit(|r| r.settle("a.example", Direct));
    store.flush().unwrap();
    assert_eq!(read()["a.example"], "DIRECT");
    let cfg = Settings::parse(
        r#"{"active_profile_id":"native_anticheat_proxy","custom_domains":["x.example"],"extra":7,"last_scan_summary":"ığüşçöİ"}"#,
    );
    cfg.save(p).unwrap();
    let back = Settings::parse(&fs::read_to_string(p.join("settings.json")).unwrap());
    assert_eq!(back.last_scan_summary, "ığüşçöİ");
    assert_eq!(back.extra["extra"], 7);
}
#[test]
fn malformed_store_is_not_overwritten() {
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("learned_domains.json");
    fs::write(&path, "{").unwrap();
    let s = Store::open(d.path());
    s.edit(|r| r.record("new.example", Direct));
    assert!(s.flush().is_err());
    assert!(s.failed());
    assert_eq!(fs::read_to_string(path).unwrap(), "{");
}
#[test]
fn http_opaque_values() {
    let mut request = b"GET / HTTP/1.1\r\nHost: x.example\r\nCookie: k=".to_vec();
    request.extend(0x80..=0xff);
    let mut expected = request.clone();
    request.extend(b"\r\nProxy-Authorization: \xff\r\n\r\n");
    expected.extend(b"\r\nConnection: close\r\n\r\n");
    assert!(http::parse(&request, 5).is_ok());
    assert_eq!(http::rewrite(&request, false).unwrap(), expected);
    let response=b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment;\r\n \tfilename=\"caf\xe9\"\r\nLocation: /\xff\r\nContent-Length: 5\r\n\r\n";
    assert!(matches!(
        http::framing(response, true),
        Ok(http::Body::Length(5))
    ));
    assert_eq!(http::rewrite(response,false).unwrap(),b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"caf\xe9\"\r\nLocation: /\xff\r\nContent-Length: 5\r\nConnection: close\r\n\r\n");
    for bad in ["X: a\r\n b", "X: a\nb", "X: a\0b", "Y z: v"] {
        assert!(
            http::parse(
                format!("GET / HTTP/1.1\r\nHost: x.example\r\n{bad}\r\n\r\n").as_bytes(),
                5
            )
            .is_err()
        );
    }
}
#[test]
fn http_repeated_length() {
    for start in ["POST / HTTP/1.1\r\nHost: x.example", "HTTP/1.1 200 OK"] {
        for second in [
            "3",
            "3, 3",
            "4",
            "03",
            "3,4",
            "+3",
            "",
            "3\r\nTransfer-Encoding: chunked",
        ] {
            let h = format!("{start}\r\nContent-Length: 3\r\ncontent-length: {second}\r\n\r\n");
            let ok = matches!(second, "3" | "3, 3");
            assert_eq!(
                matches!(
                    http::framing(h.as_bytes(), start.starts_with("HTTP/")),
                    Ok(http::Body::Length(3))
                ),
                ok
            );
            let out = http::rewrite(h.as_bytes(), false);
            if ok {
                assert_eq!(
                    out.unwrap(),
                    format!("{start}\r\nContent-Length: 3\r\nConnection: close\r\n\r\n").as_bytes()
                );
            } else {
                assert!(out.is_err());
            }
        }
    }
}
#[test]
fn strict_http() {
    for h in [
        "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n",
    ] {
        assert!(http::parse(h.as_bytes(), 50000).is_err())
    }
    let head = b"GET / HTTP/1.1\r\nhost: example.com\r\n\r\n";
    assert!(
        http::rewrite(head, false)
            .unwrap()
            .windows(5)
            .any(|w| w == b"host:")
    );
}

#[test]
fn refresh_safe() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("learned_domains.json");
    let store = Store::open(dir.path());
    fs::write(&path, r#"{"mirror.example":"MICRO_2B"}"#).unwrap();
    store.refresh().unwrap();
    assert_eq!(store.get("mirror.example"), Some(Micro));
    fs::write(&path, "[").unwrap();
    assert!(store.refresh().is_err());
    assert_eq!(store.get("mirror.example"), Some(Micro));
}
