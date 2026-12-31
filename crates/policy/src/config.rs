use crate::{
    Action, Exit, Listen, Matcher, Policy, Rule, Source, fetch::Location, normalize_host, pac,
};
use anyhow::{Context, Result, bail, ensure};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u16,
    default: String,
    unknown_ip: String,
    listen: Listen,
    exits: BTreeMap<String, ExitConfig>,
    #[serde(default)]
    rules: Vec<RuleConfig>,
    #[serde(default)]
    pac: Pac,
    peer: Option<toml::Table>,
    #[serde(rename = "auth")]
    _auth: Option<toml::Table>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExitConfig {
    kind: String,
    pac: Option<DirectMode>,
    dns: String,
    address: Option<String>,
    peer_id: Option<String>,
    dns_trust: Option<String>,
    private_key: Option<String>,
    public_key: Option<String>,
    preshared_key: Option<String>,
    addresses: Option<Vec<ipnet::IpNet>>,
    allowed_ips: Option<Vec<ipnet::IpNet>>,
    endpoint: Option<String>,
    persistent_keepalive: Option<u16>,
    mtu: Option<usize>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Pac {
    #[serde(default)]
    sources: Vec<SourceConfig>,
    advertise: Option<String>,
    #[serde(default)]
    all_through: bool,
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DirectMode {
    Continue,
    Through,
    Skip,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceConfig {
    url: Option<String>,
    path: Option<String>,
    direct: DirectMode,
    #[serde(default)]
    map: BTreeMap<String, String>,
    fallback_direct: Option<String>,
    max_age_seconds: Option<u64>,
    direct_exit: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleConfig {
    exact: Option<String>,
    suffix: Option<String>,
    wildcard: Option<String>,
    regex: Option<String>,
    cidr: Option<String>,
    exit: String,
}

#[derive(Clone)]
pub(crate) struct ApprovedExit {
    pub(crate) exit: Exit,
    pub(crate) trust: Option<String>,
    skip: bool,
}

pub(crate) struct Feed {
    pub(crate) location: Location,
    pub(crate) direct: DirectMode,
    pub(crate) map: BTreeMap<String, ApprovedExit>,
    pub(crate) direct_exit: Exit,
    pub(crate) fallback: Option<ApprovedExit>,
    pub(crate) max_age: Option<Duration>,
}

pub(crate) struct Compiled {
    wireguard: BTreeMap<String, WireGuard>,
    pub(crate) feeds: Vec<Feed>,
    pub(crate) listen: Listen,
    local: Vec<Rule>,
    default: Action,
    unknown_ip: Action,
    advertised: String,
    all_through: bool,
}

impl Compiled {
    pub(crate) fn finish(self, sources: Vec<Source>) -> Result<Policy> {
        static GENERATION: AtomicU64 = AtomicU64::new(1);
        let browser = pac::emit(
            &self.local,
            &sources,
            &self.default,
            &self.advertised,
            self.all_through,
        )?;
        Ok(Policy {
            wireguard: self.wireguard,
            listen: self.listen,
            local: self.local,
            sources,
            default: self.default,
            unknown_ip: self.unknown_ip,
            browser,
            generation: GENERATION.fetch_add(1, Ordering::Relaxed),
            all_through: self.all_through,
        })
    }
}

pub(crate) fn compile(text: &str) -> Result<Compiled> {
    ensure!(text.len() <= 256 * 1024, "profile exceeds 256 KiB");
    let profile: Profile = toml::from_str(text).map_err(|error: toml::de::Error| {
        let line = error.span().map_or(1, |s| {
            text.as_bytes()[..s.start.min(text.len())]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1
        });
        anyhow::anyhow!("invalid profile TOML or schema at line {line}")
    })?;
    ensure!(profile.version == 1, "unsupported profile version");
    // The peer runtime bootstraps its relay outside destination routing.
    if let Some(relay) = profile.peer.as_ref().and_then(|peer| peer.get("relay")) {
        let url = Url::parse(relay.as_str().context("invalid peer relay")?)?;
        bootstrap_host(url.host_str().context("missing peer relay host")?)?;
    }
    ensure!(
        profile.exits.len() <= 64 && profile.rules.len() <= 512 && profile.pac.sources.len() <= 16,
        "profile exceeds policy count limit"
    );
    let listeners = profile.listen.addresses();
    for (i, listener) in listeners.iter().enumerate() {
        ensure!(
            listener.port() == 0
                || !listeners[..i]
                    .iter()
                    .any(|other| overlaps(*listener, *other)),
            "listener addresses overlap"
        );
    }
    let advertised = profile
        .pac
        .advertise
        .unwrap_or_else(|| profile.listen.http.to_string());
    let (advertise_host, advertise_port) = authority(&advertised).context("invalid PAC advertise address (set [pac] advertise for a wildcard or ephemeral HTTP listener)")?;
    ensure!(
        !advertise_host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_unspecified()),
        "PAC advertise address cannot be wildcard"
    );
    let advertised = format_authority(&advertise_host, advertise_port);

    let mut exits = BTreeMap::new();
    let mut wireguard = BTreeMap::new();
    for (name, value) in profile.exits {
        // These are also displayed in diagnostics; exclude control characters and reserve `deny`.
        ensure!(
            valid_key(&name) && name != "deny",
            "invalid or reserved exit name"
        );
        if value.kind == "wireguard" {
            let tunnel =
                WireGuard::parse(&value, &listeners).with_context(|| format!("exit {name}"))?;
            ensure!(
                !wireguard
                    .values()
                    .any(|other: &WireGuard| other.public_key == tunnel.public_key
                        && other.private_key == tunnel.private_key),
                "duplicate WireGuard key pair: use one named exit for all matching rules"
            );
            wireguard.insert(name.clone(), tunnel);
        } else {
            ensure!(
                value.private_key.is_none()
                    && value.public_key.is_none()
                    && value.preshared_key.is_none()
                    && value.addresses.is_none()
                    && value.allowed_ips.is_none()
                    && value.endpoint.is_none()
                    && value.persistent_keepalive.is_none()
                    && value.mtu.is_none(),
                "WireGuard settings require kind=wireguard"
            );
        }
        let exit =
            validate_exit(&name, value, &listeners).with_context(|| format!("exit {name}"))?;
        ensure!(
            exit.exit.address.as_deref() != Some(advertised.as_str()),
            "exit {name} points to the advertised proxy"
        );
        exits.insert(name, exit);
    }
    let action = |name: &str| -> Result<Action> {
        if name == "deny" {
            return Ok(Action {
                exits: Vec::new(),
                skip: false,
            });
        }
        let e = exits.get(name).context("unknown exit")?;
        Ok(Action {
            exits: vec![e.exit.clone()],
            skip: e.skip,
        })
    };
    let default = action(&profile.default).context("default")?;
    let unknown_ip = action(&profile.unknown_ip).context("unknown_ip")?;
    ensure!(
        profile.pac.all_through || !unknown_ip.skip,
        "IP bypass is not supported; use a through exit for unknown_ip"
    );
    let mut local = Vec::new();
    for (index, r) in profile.rules.into_iter().enumerate() {
        let id = format!("rules[{}]", index + 1);
        let result = (|| {
            let matcher = match (r.exact, r.suffix, r.wildcard, r.regex, r.cidr) {
                (Some(host), None, None, None, None) => Matcher::Exact(name_match(&host)?),
                (None, Some(host), None, None, None) => Matcher::Suffix(name_match(&host)?),
                (None, None, Some(glob), None, None) => {
                    let glob = glob.strip_suffix('.').unwrap_or(&glob);
                    ensure!(
                        glob.len() <= 253
                            && glob.split('.').all(|label| (1..=63).contains(&label.len())
                                && !label.starts_with('-')
                                && !label.ends_with('-')),
                        "invalid wildcard hostname"
                    );
                    Matcher::Regex(compile_glob(&glob.to_ascii_lowercase())?)
                }
                (None, None, None, Some(pattern), None) => Matcher::Regex(compile_regex(&pattern)?),
                (None, None, None, None, Some(net)) => {
                    Matcher::Cidr(net.parse().map_err(|_| anyhow::anyhow!("invalid CIDR"))?)
                }
                _ => bail!("specify exactly one of exact, suffix, wildcard, regex or cidr"),
            };
            let action = action(&r.exit)?;
            ensure!(
                profile.pac.all_through || !action.skip || !matches!(matcher, Matcher::Cidr(_)),
                "CIDR bypass is not supported; use a through exit"
            );
            Ok::<_, anyhow::Error>((matcher, action))
        })();
        let (matcher, action) = result.with_context(|| id.clone())?;
        local.push(Rule {
            matcher,
            action,
            id,
            next_source: false,
        });
    }
    let feeds = profile
        .pac
        .sources
        .into_iter()
        .enumerate()
        .map(|(i, s)| {
            validate_feed(s, &exits, &listeners, &advertised)
                .with_context(|| format!("PAC source {}", i + 1))
        })
        .collect::<Result<_>>()?;
    Ok(Compiled {
        wireguard,
        feeds,
        listen: profile.listen,
        local,
        default,
        unknown_ip,
        advertised,
        all_through: profile.pac.all_through,
    })
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn name_match(host: &str) -> Result<String> {
    let host = normalize_host(host)?;
    ensure!(
        host.parse::<IpAddr>().is_err(),
        "use CIDR for literal addresses"
    );
    Ok(host)
}

// Local wildcards and imported shExpMatch use the same anchored, bounded matcher.
pub(crate) fn compile_glob(glob: &str) -> Result<Regex> {
    let mut pattern = String::from("^");
    for c in glob.chars() {
        match c {
            '*' => pattern.push_str(".*"),
            '?' => pattern.push('.'),
            '.' => pattern.push_str(r"\."),
            '-' | 'a'..='z' | 'A'..='Z' | '0'..='9' => pattern.push(c),
            _ => bail!("expected ASCII hostname characters, '*' or '?'"),
        }
    }
    pattern.push('$');
    compile_regex(&pattern)
}

pub(crate) fn compile_regex(pattern: &str) -> Result<Regex> {
    ensure!(
        !pattern.is_empty() && pattern.len() <= 512,
        "invalid regex length"
    );
    RegexBuilder::new(pattern)
        .nest_limit(48)
        .size_limit(128 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .map_err(|_| {
            anyhow::anyhow!(
                "invalid or oversized regex (lookaround and backreferences are unsupported)"
            )
        })
}

pub(crate) fn authority(value: &str) -> Result<(String, u16)> {
    let (host, port) = value.rsplit_once(':').context("expected host:port")?;
    ensure!(
        !host.contains(':') || (host.starts_with('[') && host.ends_with(']')),
        "IPv6 authorities require brackets"
    );
    ensure!(
        !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()),
        "invalid port"
    );
    let port = port.parse::<u16>().context("invalid port")?;
    ensure!(port != 0, "port cannot be zero");
    Ok((bootstrap_host(host)?, port))
}

fn bootstrap_host(host: &str) -> Result<String> {
    let host = normalize_host(host)?;
    ensure!(!crate::is_onion(&host), "onion bootstrap is forbidden");
    Ok(host)
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && (a.ip().to_canonical() == b.ip().to_canonical()
            || a.ip().is_unspecified()
            || b.ip().is_unspecified())
}

pub(crate) fn check_loop(host: &str, port: u16, listeners: &[SocketAddr]) -> Result<()> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        ensure!(!ip.is_unspecified(), "unspecified endpoint address");
        // A wildcard listener includes all local addresses; without enumerating interfaces,
        // conservatively reject endpoints using its port.
        ensure!(
            !listeners
                .iter()
                .any(|l| overlaps(*l, SocketAddr::new(ip, port))
                    || (l.port() == port && l.ip().is_loopback() && ip.is_loopback())),
            "endpoint overlaps a listener"
        );
    } else {
        ensure!(
            !listeners.iter().any(|l| l.port() == port
                && (l.ip().is_unspecified()
                    || host == "localhost"
                    || host.ends_with(".localhost"))),
            "endpoint may overlap a listener"
        );
    }
    Ok(())
}

/// Secrets are deliberately excluded from Exit, Debug, PAC and route previews.
#[derive(PartialEq, Eq)]
pub struct WireGuard {
    pub private_key: zeroize::Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub endpoint: String,
    pub addresses: Vec<IpAddr>,
    pub allowed_ips: Vec<ipnet::IpNet>,
    pub persistent_keepalive: Option<u16>,
    pub mtu: usize,
}
impl WireGuard {
    pub fn allows(&self, ip: IpAddr) -> bool {
        !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.is_loopback()
            && ip == ip.to_canonical()
            && !self.addresses.contains(&ip)
            && self.addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4())
            && self.allowed_ips.iter().any(|net| net.contains(&ip))
    }
    fn parse(value: &ExitConfig, listeners: &[SocketAddr]) -> Result<Self> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use zeroize::Zeroizing;
        fn key(v: &str) -> Result<[u8; 32]> {
            let mut k = [0; 32];
            ensure!(
                STANDARD.decode_slice(v, &mut k).ok() == Some(32) && k != [0; 32],
                "expected nonzero 32-byte WireGuard key in standard Base64"
            );
            Ok(k)
        }
        let (host, port) = authority(value.endpoint.as_deref().context("missing endpoint")?)?;
        check_loop(&host, port, listeners)?;
        let addresses: Vec<_> = value
            .addresses
            .as_ref()
            .context("missing addresses")?
            .iter()
            .map(|n| n.addr())
            .collect();
        ensure!(
            !addresses.is_empty()
                && addresses.len() <= 2
                && addresses.iter().all(|ip| !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && ip.to_canonical() == *ip)
                && (addresses.len() == 1 || addresses[0].is_ipv4() != addresses[1].is_ipv4()),
            "use one unicast tunnel address per family"
        );
        let allowed_ips = value.allowed_ips.clone().context("missing allowed_ips")?;
        ensure!(
            !allowed_ips.is_empty()
                && allowed_ips.len() <= 1024
                && allowed_ips.iter().all(|n| n.addr() == n.network()),
            "expected canonical allowed_ips networks"
        );
        let mtu = value.mtu.unwrap_or(1380);
        ensure!(
            (1280..=1420).contains(&mtu),
            "WireGuard MTU must be 1280–1420"
        );
        let wg = Self {
            private_key: Zeroizing::new(key(value
                .private_key
                .as_deref()
                .context("missing private_key")?)?),
            public_key: key(value.public_key.as_deref().context("missing public_key")?)?,
            preshared_key: value
                .preshared_key
                .as_deref()
                .map(key)
                .transpose()?
                .map(Zeroizing::new),
            addresses,
            allowed_ips,
            endpoint: format_authority(&host, port),
            persistent_keepalive: value.persistent_keepalive.filter(|n| *n != 0),
            mtu,
        };
        let dns = validate_dns(&value.dns, &["udp", "tcp"], &[])?;
        let resolver = dns
            .split_once("://")
            .context("invalid resolver")?
            .1
            .parse::<SocketAddr>()?;
        ensure!(
            wg.allows(resolver.ip()),
            "WireGuard DNS must be within allowed_ips and have an interface address of the same family"
        );
        Ok(wg)
    }
}

fn validate_exit(
    name: &str,
    mut value: ExitConfig,
    listeners: &[SocketAddr],
) -> Result<ApprovedExit> {
    let skip = value.pac == Some(DirectMode::Skip);
    ensure!(
        value.pac != Some(DirectMode::Continue),
        "direct PAC mode must be through or skip"
    );
    if let Some(trust) = &value.dns_trust {
        ensure!(valid_key(trust), "invalid DNS trust identifier");
    }
    let (address, dns) = match value.kind.as_str() {
        #[cfg(target_os = "android")]
        "android_vpn" => {
            ensure!(
                matches!(
                    value.address.as_deref(),
                    Some("tailscale" | "zerotier" | "eos")
                ) && (if value.address.as_deref() == Some("eos") {
                    value.dns == "https://1.1.1.1/dns-query"
                } else {
                    value.dns == "none"
                }) && value.dns_trust.is_none()
                    && value.pac.is_none()
                    && value.peer_id.is_none(),
                "invalid Android companion VPN exit"
            );
            (value.address, value.dns)
        }
        "wireguard" => {
            ensure!(
                value.address.is_none()
                    && value.peer_id.is_none()
                    && value.pac.is_none()
                    && value.dns_trust.is_none(),
                "WireGuard requires an isolated DNS and routing boundary"
            );
            (None, validate_dns(&value.dns, &["udp", "tcp"], &[])?)
        }
        "direct" => {
            ensure!(
                value.address.is_none() && value.peer_id.is_none(),
                "direct exit cannot have address or peer_id"
            );
            (
                None,
                validate_dns(&value.dns, &["system", "tcp", "udp", "https"], listeners)?,
            )
        }
        "iroh" => {
            let peer = value
                .peer_id
                .as_ref()
                .context("iroh requires peer_id")?
                .parse::<iroh_base::EndpointId>()
                .map_err(|_| anyhow::anyhow!("invalid Iroh endpoint ID"))?;
            value.peer_id = Some(peer.to_string());
            ensure!(
                value.address.is_none() && value.pac.is_none() && value.dns == "peer",
                "iroh requires dns=peer and no address or PAC mode"
            );
            (None, value.dns)
        }
        "tor" => {
            ensure!(
                value.dns == "remote"
                    && value.dns_trust.is_none()
                    && value.peer_id.is_none()
                    && value.pac.is_none(),
                "Tor requires dns=remote and no trust, peer or PAC overrides"
            );
            let address = value.address.context("Tor requires address")?;
            let addr = address
                .parse::<SocketAddr>()
                .context("Tor requires a numeric loopback socket")?;
            ensure!(addr.ip().is_loopback(), "Tor must listen on loopback");
            let (host, port) = authority(&address)?;
            check_loop(&host, port, listeners)?;
            (Some(addr.to_string()), value.dns)
        }
        "socks5" | "http" => {
            ensure!(
                value.peer_id.is_none() && value.pac.is_none(),
                "proxy cannot have peer_id or PAC mode"
            );
            let addr = value.address.as_ref().context("proxy requires address")?;
            let (host, port) = authority(addr).context("invalid proxy address")?;
            check_loop(&host, port, listeners)?;
            let allowed = if value.kind == "socks5" {
                &["tcp", "https"][..]
            } else {
                &["https"][..]
            };
            (
                Some(format_authority(&host, port)),
                validate_dns(&value.dns, allowed, listeners)?,
            )
        }
        _ => bail!("unknown exit kind"),
    };
    Ok(ApprovedExit {
        exit: Exit {
            name: name.into(),
            kind: value.kind,
            dns,
            address,
            peer_id: value.peer_id,
        },
        trust: value.dns_trust,
        skip,
    })
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn validate_dns(dns: &str, allowed: &[&str], listeners: &[SocketAddr]) -> Result<String> {
    if dns == "system" && allowed.contains(&"system") {
        return Ok(dns.to_owned());
    }
    let (scheme, address) = dns
        .split_once("://")
        .context("DNS mode not supported by this exit kind")?;
    ensure!(
        allowed.contains(&scheme),
        "DNS mode not supported by this exit kind"
    );
    if scheme == "https" {
        let endpoint = https_url(dns)?;
        let (host, port) = url_address(&endpoint)?;
        check_loop(&host, port, listeners)?;
        Ok(endpoint.into())
    } else {
        let (host, port) = authority(address).context("invalid DNS server address")?;
        ensure!(
            host.parse::<IpAddr>().is_ok(),
            "plain DNS requires a resolver IP"
        );
        check_loop(&host, port, listeners)?;
        Ok(format!("{scheme}://{}", format_authority(&host, port)))
    }
}

pub(crate) fn https_url(text: &str) -> Result<Url> {
    ensure!(
        text.starts_with("https://")
            && text.len() <= 2048
            && !text
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'\\'),
        "invalid HTTPS endpoint"
    );
    let raw = text[8..].split(['/', '?', '#']).next().unwrap_or_default();
    ensure!(
        !raw.is_empty() && !raw.contains('@'),
        "HTTPS endpoint needs an authority without credentials"
    );
    let url = Url::parse(text).map_err(|_| anyhow::anyhow!("invalid HTTPS endpoint"))?;
    ensure!(
        url.fragment().is_none()
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "HTTPS endpoint needs a host without credentials or fragment"
    );
    Ok(url)
}

pub(crate) fn url_address(url: &Url) -> Result<(String, u16)> {
    let host = bootstrap_host(url.host_str().context("missing endpoint host")?)?;
    let port = url
        .port_or_known_default()
        .filter(|&p| p != 0)
        .context("invalid endpoint port")?;
    Ok((host, port))
}

pub(crate) fn proxy_token(token: &str) -> Result<(String, &str, String, u16)> {
    let mut parts = token.split_ascii_whitespace();
    let kind = parts.next().context("empty PAC result alternative")?;
    ensure!(
        matches!(kind, "PROXY" | "SOCKS" | "SOCKS5"),
        "unsupported PAC result directive"
    );
    let (host, port) = authority(parts.next().context("missing PAC proxy address")?)?;
    ensure!(
        parts.next().is_none(),
        "unexpected tokens in PAC result alternative"
    );
    Ok((
        format!("{kind} {}", format_authority(&host, port)),
        kind,
        host,
        port,
    ))
}

fn validate_feed(
    s: SourceConfig,
    exits: &BTreeMap<String, ApprovedExit>,
    listeners: &[SocketAddr],
    advertised: &str,
) -> Result<Feed> {
    let location = Location::parse(s.url.as_deref(), s.path.as_deref())?;
    if let Location::Https(url) = &location {
        let (host, port) = url_address(url)?;
        check_loop(&host, port, listeners)?;
        ensure!(
            (host, port) != authority(advertised)?,
            "PAC source points at advertised proxy"
        );
    }
    let max_age = s
        .max_age_seconds
        .or(matches!(location, Location::Https(_)).then_some(3600));
    ensure!(
        max_age.is_none_or(|n| (1..=86400).contains(&n)),
        "PAC source max_age_seconds outside 1..=86400"
    );
    ensure!(s.map.len() <= 64, "too many PAC endpoint mappings");
    let advertised = authority(advertised)?;
    let mut map = BTreeMap::new();
    for (token, target) in s.map {
        let (key, _, host, port) = proxy_token(&token).context("invalid PAC endpoint mapping")?;
        check_loop(&host, port, listeners)?;
        ensure!(
            (host, port) != advertised,
            "PAC mapping references advertised proxy"
        );
        let target = exits
            .get(&target)
            .context("PAC mapping references unknown exit")?;
        ensure!(
            target.exit.kind != "direct",
            "proxy directives cannot map to direct exits"
        );
        ensure!(
            map.insert(key, target.clone()).is_none(),
            "duplicate normalized PAC endpoint mapping"
        );
    }
    let direct_exit = if let Some(name) = s.direct_exit {
        let e = exits
            .get(&name)
            .context("direct_exit references unknown exit")?;
        ensure!(
            e.exit.kind == "direct" && s.direct != DirectMode::Continue,
            "direct_exit requires a direct exit and skip/through mode"
        );
        e.exit.clone()
    } else {
        Exit {
            name: match s.direct {
                DirectMode::Skip => "pac:skip",
                _ => "pac:through",
            }
            .into(),
            kind: "direct".into(),
            dns: "system".into(),
            address: None,
            peer_id: None,
        }
    };
    let fallback = if let Some(name) = s.fallback_direct {
        let e = exits
            .get(&name)
            .context("fallback_direct references unknown exit")?;
        ensure!(
            e.exit.kind == "direct" && !e.skip && e.trust.is_some(),
            "fallback_direct needs a non-skip direct exit with explicit dns_trust"
        );
        Some(e.clone())
    } else {
        None
    };
    Ok(Feed {
        location,
        direct: s.direct,
        map,
        direct_exit,
        fallback,
        max_age: max_age.map(Duration::from_secs),
    })
}
