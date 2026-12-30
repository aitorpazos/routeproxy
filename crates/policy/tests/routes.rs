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
