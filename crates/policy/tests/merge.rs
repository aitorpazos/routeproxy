use policy::Policy;

const BASE: &str = r#"
version = 1
default = "deny"
unknown_ip = "deny"
[listen]
socks5 = "127.0.0.1:1080"
http = "127.0.0.1:8080"
dns = "127.0.0.1:1053"
pac = "127.0.0.1:8090"
[exits.local]
kind = "direct"
dns = "tcp://192.0.2.53:53"
dns_trust = "public_lab"
[exits.office]
kind = "socks5"
address = "192.0.2.1:1080"
dns = "tcp://192.0.2.53:53"
dns_trust = "public_lab"
[exits.backup]
kind = "socks5"
address = "192.0.2.2:1080"
dns = "tcp://192.0.2.53:53"
dns_trust = "public_lab"
[exits.web]
kind = "http"
address = "192.0.2.3:3128"
dns = "https://resolver.example/dns-query"
[[rules]]
exact = "local.browser-skip.test"
exit = "local"
"#;
const FEEDS: &str = r#"
[[pac.sources]]
path = "tests/fixtures/office.pac"
direct = "continue"
map = { "SOCKS5 office.example:1080" = "office", "SOCKS5 backup.example:1080" = "backup" }
[[pac.sources]]
path = "tests/fixtures/web.pac"
direct = "skip"
map = { "PROXY web.example:3128" = "web" }
"#;

#[tokio::test]
async fn local_rules_first_then_ordered_feeds_and_direct_modes() {
    let profile = format!("{BASE}{FEEDS}");
    let p = Policy::load(&profile).await.unwrap();
    for (host, exit, direct) in [
        ("docs.test", "web", false),
        ("local.browser-skip.test", "local", false),
        ("any.browser-skip.test", "pac:skip", true),
        ("deceptiveoffice.test", "office", false), // dnsDomainIs is raw endsWith, unlike TOML suffix
        ("ci1.office-alt.test", "office", false),
        ("ci12.office-alt.test", "web", false),
        ("office.test.evil", "web", false),
        ("any.test", "web", false),
    ] {
        let d = p.explain(host).unwrap();
        assert_eq!(
            (d.exits[0].name.as_str(), d.browser_direct),
            (exit, direct),
            "{host}"
        );
    }
    let chain = p.route("office.test").unwrap();
    assert_eq!((&*chain[0].name, &*chain[1].name), ("office", "backup"));
    for (mode, direct) in [("through", false), ("skip", true)] {
        let profile = profile.replacen(
            "direct = \"continue\"",
            &format!("direct = \"{mode}\"\ndirect_exit = \"local\""),
            1,
        );
        let policy = Policy::parse(&profile).unwrap();
        let d = policy.explain("docs.test").unwrap();
        assert_eq!(
            (d.exits[0].name.as_str(), d.browser_direct),
            ("local", direct)
        );
    }
    assert!(p.route("192.0.2.1").is_err());
}

#[test]
fn invalid_or_cross_boundary_feeds_fail_closed() {
    let profile = format!("{BASE}{FEEDS}");
    for (candidate, error) in [
        (profile.replacen(", \"SOCKS5 backup.example:1080\" = \"backup\"", "", 1), "unmapped endpoint"),
        (profile.replace("address = \"192.0.2.2:1080\"\ndns = \"tcp://192.0.2.53:53\"\ndns_trust = \"public_lab\"", "address = \"192.0.2.2:1080\"\ndns = \"tcp://192.0.2.53:53\"\ndns_trust = \"private_lab\""), "DNS trust"),
        (profile.replace("tests/fixtures/office.pac", "tests/fixtures/missing.pac"), "stat PAC fixture"),
        (profile.replace("SOCKS5 office.example:1080", "SOCKS5 127.0.0.1:1080"), "endpoint overlaps a listener"),
        (profile.replace("path = \"tests/fixtures/office.pac\"", "url = \"http://example.test/office.pac\""), "invalid HTTPS endpoint"),
        (profile.replace("path = \"tests/fixtures/office.pac\"", "url = \"https://[::ffff:127.0.0.1]/office.pac\""), "public unicast"),
        (profile.replace("path = \"tests/fixtures/office.pac\"", "url = \"https://example.test/office.pac\""), "offline validation cannot fetch"),
    ] {
        let result = Policy::parse(&candidate).err().expect(error);
        assert!(format!("{result:#}").contains(error), "{result:#}");
    }
}

#[test]
fn a_nonportable_earlier_rule_cannot_expose_a_later_skip() {
    let profile = format!("{BASE}{FEEDS}").replace(
        "exact = \"local.browser-skip.test\"",
        r"regex = '\blocal\.browser-skip\.test\b'",
    );
    let error = Policy::parse(&profile)
        .err()
        .expect("unsupported preceding regex");
    assert!(format!("{error:#}").contains("replace with exact/suffix"));
    let profile = profile.replacen(
        "[[pac.sources]]",
        "[pac]\nall_through = true\n[[pac.sources]]",
        1,
    );
    let p = Policy::parse(&profile).unwrap();
    assert_eq!(p.route("local.browser-skip.test").unwrap()[0].name, "local");
    assert!(!p.explain("any.browser-skip.test").unwrap().browser_direct);
    assert!(!p.pac().contains("DIRECT"));
}

#[test]
fn trailing_direct_requires_explicit_same_boundary_passthrough() {
    let profile = format!("{BASE}{FEEDS}").replace("office.pac", "fallback.pac");
    assert!(
        format!("{:#}", Policy::parse(&profile).err().unwrap())
            .contains("explicit fallback_direct")
    );
    let profile = profile.replacen(
        "direct = \"continue\"",
        "direct = \"continue\"\nfallback_direct = \"local\"",
        1,
    );
    let p = Policy::parse(&profile).unwrap();
    let d = p.explain("fallback.test").unwrap();
    assert_eq!(
        d.exits.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["office", "local"]
    );
    assert!(!d.browser_direct);
    assert!(!p.pac().contains("; DIRECT"));
    let unsafe_profile =
        profile.replacen("dns_trust = \"public_lab\"", "dns_trust = \"different\"", 1);
    assert!(format!("{:#}", Policy::parse(&unsafe_profile).err().unwrap()).contains("DNS trust"));
}

#[tokio::test]
async fn expired_last_known_good_cannot_fall_through_but_keeps_local_rules() {
    let with_ttl = FEEDS.replacen(
        "direct = \"continue\"",
        "direct = \"continue\"\nmax_age_seconds = 1",
        1,
    );
    let p = Policy::load(&format!("{BASE}{with_ttl}")).await.unwrap();
    let before = p.explain("any.browser-skip.test").unwrap();
    assert!(before.browser_direct);
    assert!(p.pac().contains("getTime() <"));
    let bad_candidate = with_ttl.replace("office.pac", "missing.pac");
    assert!(
        Policy::load(&format!("{BASE}{bad_candidate}"))
            .await
            .is_err()
    );
    tokio::time::sleep(std::time::Duration::from_millis(1050)).await;
    assert!(
        format!("{:#}", p.route("any.browser-skip.test").unwrap_err()).contains("source 1 expired")
    );
    assert!(p.route("office.test").is_err());
    let local = p.explain("local.browser-skip.test").unwrap();
    assert_eq!(local.exits[0].name, "local");
    assert_eq!(local.generation, before.generation);
}
