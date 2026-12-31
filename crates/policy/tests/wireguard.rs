use base64::{Engine, engine::general_purpose::STANDARD};
use policy::Policy;
fn profile() -> String {
    let exit = |name: &str, n: u8| {
        format!(
            r#"
[exits.{name}]
kind="wireguard"
addresses=["10.0.0.8/32", "fd00::8/128"]
endpoint="vpn.example:51820"
private_key="{}"
public_key="{}"
preshared_key="{}"
allowed_ips=["10.0.0.0/8", "fd00::/8"]
dns="udp://10.0.0.1:53"
[[rules]]
suffix="{name}.test"
exit="{name}"
"#,
            STANDARD.encode([n; 32]),
            STANDARD.encode([n + 1; 32]),
            STANDARD.encode([n + 2; 32])
        )
    };
    format!(
        "{}{}{}",
        include_str!("../../../examples/routeproxy.toml"),
        exit("one", 2),
        exit("two", 5)
    )
}
#[test]
fn isolated_overlapping_exits() {
    let cfg = Policy::parse(&profile()).unwrap();
    for name in ["one", "two"] {
        let d = cfg.explain(&format!("git.{name}.test")).unwrap();
        assert_eq!(d.exits[0].name, name);
        assert!(!d.browser_direct);
        let wg = &cfg.wireguard[name];
        assert!(wg.allows("10.0.0.5".parse().unwrap()));
        assert!(wg.allows("fd00::10".parse().unwrap()));
        assert!(!wg.allows("192.0.2.1".parse().unwrap()));
        let output = format!("{d:?} {}", cfg.pac());
        assert!(!output.contains("vpn.example"));
        for b in 2..8 {
            assert!(!output.contains(&STANDARD.encode([b; 32])))
        }
    }
}
#[test]
fn reject_secret_leaks_and_unsafe_resolvers() {
    for bad in [
        "system",
        "udp://192.0.2.1:53",
        "https://resolver.example/query",
        "tcp://127.0.0.1:53",
    ] {
        assert!(Policy::parse(&profile().replace("udp://10.0.0.1:53", bad)).is_err())
    }
    let malformed = profile().replace(&STANDARD.encode([2; 32]), "SENSITIVE_TEST_MARKER");
    let err = Policy::parse(&malformed).err().unwrap();
    assert!(!format!("{err:#}").contains("SENSITIVE_TEST_MARKER"));
}
#[test]
fn pac_cannot_fallback_across_tunnels_with_equal_dns() {
    let file = std::env::temp_dir().join(format!("routeproxy-{}-wg.pac", std::process::id()));
    let mut f = std::fs::File::create_new(&file).unwrap();
    use std::io::Write;
    write!(f,"function FindProxyForURL(url,host) {{ return \"PROXY one.example:88; PROXY two.example:88\"; }}").unwrap();
    drop(f);
    let cfg = format!(
        r#"{}
[[pac.sources]]
path='{}'
direct="continue"
map={{"PROXY one.example:88"="one", "PROXY two.example:88"="two"}}
"#,
        profile(),
        file.display()
    );
    let result = Policy::parse(&cfg);
    std::fs::remove_file(file).unwrap();
    assert!(result.is_err());
}
