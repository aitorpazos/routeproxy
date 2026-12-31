use policy::Policy;

pub const PROFILE: &str = r#"
version = 1
default = "local"
unknown_ip = "deny"
[listen]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:8080"
dns = "127.0.0.1:1053"
pac = "127.0.0.1:8090"
[exits.local]
kind = "direct"
pac = "through"
dns = "system"
[exits.bypass]
kind = "direct"
pac = "skip"
dns = "system"
[exits.office]
kind = "socks5"
address = "192.0.2.10:1080"
dns = "tcp://192.0.2.53:53"
[[rules]]
regex = '^guard\.printer\.test$'
exit = "office"
[[rules]]
suffix = "Printer.Test."
exit = "bypass"
[[rules]]
exact = "bücher.test"
exit = "office"
[[rules]]
cidr = "2001:db8::/32"
exit = "office"
"#;

#[test]
fn route_normalized_names_by_first_matching_rule_and_ips_by_cidr() {
    let p = Policy::parse(PROFILE).unwrap();
    for (host, exit) in [
        ("GUARD.PRINTER.TEST.", "office"),
        ("printer.test", "bypass"),
        ("x.printer.test", "bypass"),
        ("notprinter.test", "local"),
        ("printer.test.example", "local"),
        ("BÜCHER.test.", "office"),
        ("xn--bcher-kva.test", "office"),
        ("[2001:DB8::7]", "office"),
    ] {
        assert_eq!(p.route(host).unwrap()[0].name, exit, "{host}");
    }
    for host in [
        "1.2.3.4",
        "::1",
        "127.1",
        "127.0.0.1.",
        "0x7f000001",
        "name..test",
        "name.test:80",
        " host.test",
    ] {
        assert!(p.route(host).is_err(), "{host}");
    }
    assert_eq!(p.listen.http.to_string(), "127.0.0.1:8080");
}

#[test]
fn wildcard_and_regex_keep_order_and_match_entire_normalized_hosts() {
    let text = format!(
        r#"{PROFILE}
[[rules]]
regex = '^guard\.example\.org$'
exit = "office"
[[rules]]
wildcard = "*.EXAMPLE.org."
exit = "bypass"
[[rules]]
wildcard = "db?.test"
exit = "office"
"#
    );
    let p = Policy::parse(&text).unwrap();
    for (host, exit) in [
        ("GUARD.example.org.", "office"),
        ("a.b.Example.ORG.", "bypass"),
        ("example.org", "local"),
        ("x.exampleXorg", "local"),
        ("x.example.org.test", "local"),
        ("db1.test", "office"),
        ("db11.test", "local"),
    ] {
        assert_eq!(p.route(host).unwrap()[0].name, exit, "{host}");
    }
    // Exercise the actual table emitted for the wildcard skip, not a JS regex.
    let pac = p.pac();
    let table = pac
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("if (walk(h, ")?
                .strip_suffix(")) return \"DIRECT\";")
        })
        .unwrap();
    let rows: Vec<Vec<i16>> = serde_json::from_str(table).unwrap();
    let matches = |host: &str| {
        let mut state = 0;
        for c in host.chars() {
            let col = "abcdefghijklmnopqrstuvwxyz0123456789-.".find(c).unwrap();
            state = rows[state as usize][col + 1];
            if state < 0 {
                return state == -2;
            }
        }
        rows[state as usize][0] == 1
    };
    assert!(matches("a.b.example.org"));
    assert!(!matches("example.org"));
    assert!(!matches("a.examplexorg"));
    assert!(!matches("a.example.org.test"));
    for bad in ["", "*.a..test", "é.test", "a*b:80", "[a].test", "_*.test"] {
        assert!(Policy::parse(&text.replace("db?.test", bad)).is_err());
    }
    assert!(Policy::parse(&text.replace("wildcard =", "exact='test'\nwildcard =")).is_err());
}

const TOR: &str = r#"
[exits.hidden]
kind = "tor"
address = "127.0.0.1:9050"
dns = "remote"
[[rules]]
suffix = "onion"
exit = "hidden"
"#;

#[test]
fn onion_never_uses_direct_skip_or_generic_proxy() {
    for name in ["local", "office", "bypass"] {
        let text = PROFILE.replace("default = \"local\"", &format!("default = \"{name}\""));
        for cfg in [
            text.clone(),
            format!("{text}\n[[rules]]\nsuffix='onion'\nexit='{name}'"),
        ] {
            let p = Policy::parse(&cfg).unwrap();
            for h in ["onion", "Foo.OnIoN.", "a.b.onion", "a。onion"] {
                assert!(p.route(h).is_err(), "{h} / {name}");
            }
            assert!(p.dns_routes("_srv.FOO.ONION.").is_err());
            assert_eq!(p.route("notonion").unwrap()[0].name, name);
            let pac = p.pac();
            assert!(pac.find("\"onion\"").unwrap() < pac.find("\"DIRECT\"").unwrap());
        }
    }
    let p = Policy::parse(&format!("{PROFILE}{TOR}")).unwrap();
    let d = p.explain("Foo.ONION.").unwrap();
    assert_eq!(d.host, "foo.onion");
    assert!(!d.browser_direct);
    assert_eq!(d.exits.len(), 1);
    assert_eq!(d.exits[0].kind, "tor");
    assert!(!p.pac().contains("9050"));
}

#[test]
fn tor_requires_private_loopback_bootstrap_and_remote_dns() {
    let text = format!("{PROFILE}{TOR}");
    assert!(Policy::parse(&text.replace("127.0.0.1:9050", "[::1]:9050")).is_ok());
    for bad in [
        "localhost",
        "192.0.2.1",
        "0.0.0.0",
        "bad.onion",
        "127.0.0.1.",
    ] {
        assert!(Policy::parse(&text.replace("127.0.0.1:9050", &format!("{bad}:9050"))).is_err());
    }
    for bad in [
        "system",
        "tcp://127.0.0.1:53",
        "remote\"\ndns_trust=\"shared",
    ] {
        assert!(Policy::parse(&text.replace("remote", bad)).is_err());
    }
    assert!(Policy::parse(&PROFILE.replace("192.0.2.10", "proxy.ONION.")).is_err());
    assert!(Policy::parse(&PROFILE.replace("system", "https://bad.Onion./dns-query")).is_err());
    assert!(Policy::parse(&format!("{PROFILE}\n[pac]\nadvertise='OnIoN:7890'")).is_err());
    assert!(Policy::parse(&format!("{PROFILE}\n[peer]\nrelay='https://x.Onion./'")).is_err());
    assert!(Policy::parse(&text.replace(":9050", ":1080")).is_err());
    assert!(Policy::parse(&text.replace(":9050", ":0")).is_err());
}

#[test]
fn imported_proxy_cannot_bypass_onion_guard_or_add_tor_fallback() {
    let cfg = format!(
        r#"{PROFILE}
[[pac.sources]]
path = "tests/fixtures/web.pac"
direct = "skip"
map = {{ "PROXY web.example:3128" = "office" }}
"#
    );
    let policy = Policy::parse(&cfg).unwrap();
    assert!(policy.route("other.onion").is_err());
    assert_eq!(policy.route("other.test").unwrap()[0].name, "office");
    let cfg = format!(
        r#"{PROFILE}{TOR}
[[pac.sources]]
path = "tests/fixtures/office.pac"
direct = "skip"
map = {{ "SOCKS5 office.example:1080" = "hidden", "SOCKS5 backup.example:1080" = "hidden" }}
"#
    );
    assert!(Policy::parse(&cfg).is_err());
}

#[test]
fn bad_candidates_leave_previous_policy_usable() {
    let p = Policy::parse(PROFILE).unwrap();
    for candidate in [
        PROFILE.replace("version = 1", "version = 2"),
        PROFILE.replace("exit = \"office\"", "exit = \"unknown\""),
        PROFILE.replace("^guard", "(?=a)^guard"),
        PROFILE.replace("2001:db8::/32", "2001:db8::/129"),
        PROFILE.replace("tcp://192.0.2.53:53", "system"),
    ] {
        assert!(Policy::parse(&candidate).is_err());
        assert_eq!(p.route("printer.test").unwrap()[0].name, "bypass");
    }
}

#[test]
fn pac_does_not_expose_upstreams_and_has_neither_implicit_fallback_nor_dns() {
    let pac = Policy::parse(PROFILE).unwrap().pac();
    assert!(pac.contains("PROXY 127.0.0.1:8080"));
    assert!(pac.contains("DIRECT"));
    for forbidden in ["192.0.2.", "; DIRECT", "dnsResolve", "myIpAddress"] {
        assert!(!pac.contains(forbidden), "{forbidden}");
    }
}
