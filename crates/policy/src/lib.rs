mod config;
pub use config::WireGuard;
mod fetch;
mod pac;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use regex::Regex;
use serde::Deserialize;
use std::{
    net::{IpAddr, SocketAddr},
    time::{Instant, SystemTime},
};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listen {
    pub socks5: SocketAddr,
    pub http: SocketAddr,
    pub dns: SocketAddr,
    pub pac: SocketAddr,
}

impl Listen {
    fn addresses(&self) -> [SocketAddr; 4] {
        [self.socks5, self.http, self.dns, self.pac]
    }
}

#[derive(Clone, Debug)]
pub struct Exit {
    pub name: String,
    pub kind: String,
    pub dns: String,
    pub address: Option<String>,
    pub peer_id: Option<String>,
}

#[derive(Clone, Debug)]
struct Action {
    exits: Vec<Exit>,
    skip: bool,
}

enum Matcher {
    Exact(String),
    Suffix(String),
    RawSuffix(String),
    Regex(Regex),
    Cidr(IpNet),
    Always,
}

struct Rule {
    matcher: Matcher,
    action: Action,
    id: String,
    next_source: bool,
}

struct Source {
    rules: Vec<Rule>,
    expires: Option<(Instant, SystemTime)>,
}

/// A successful decision; DNS path(s) are in the returned exits.
#[derive(Clone, Debug)]
pub struct Decision {
    pub host: String,
    pub rule: String,
    pub exits: Vec<Exit>,
    pub browser_direct: bool,
    pub generation: u64,
}

pub struct Policy {
    pub wireguard: std::collections::BTreeMap<String, WireGuard>,
    pub listen: Listen,
    local: Vec<Rule>,
    sources: Vec<Source>,
    default: Action,
    unknown_ip: Action,
    browser: String,
    generation: u64,
    all_through: bool,
}

impl Policy {
    /// Validate a local profile. HTTPS feeds require `load`; file feeds do not.
    pub fn parse(text: &str) -> Result<Self> {
        let compiled = config::compile(text)?;
        let mut sources = Vec::new();
        for (index, source) in compiled.feeds.iter().enumerate() {
            let result = fetch::read_local(&source.location).and_then(|text| {
                let expires = fetch::expiry(source.max_age);
                let mut source = pac::import(&text, source, index)?;
                source.expires = expires;
                Ok(source)
            });
            sources.push(result.with_context(|| format!("PAC source {}", index + 1))?);
        }
        compiled.finish(sources)
    }

    /// Fetch and validate all required feeds before returning an immutable snapshot.
    pub async fn load(text: &str) -> Result<Self> {
        let compiled = config::compile(text)?;
        let mut sources = Vec::new();
        for (index, feed) in compiled.feeds.iter().enumerate() {
            let result = async {
                let text = fetch::load(&feed.location, &compiled.listen.addresses()).await?;
                let expires = fetch::expiry(feed.max_age);
                let mut source = pac::import(&text, feed, index)?;
                source.expires = expires;
                Ok::<_, anyhow::Error>(source)
            };
            sources.push(
                result
                    .await
                    .with_context(|| format!("PAC source {}", index + 1))?,
            );
        }
        compiled.finish(sources)
    }

    pub fn route(&self, host: &str) -> Result<Vec<Exit>> {
        Ok(self.explain(host)?.exits)
    }

    pub fn explain(&self, host: &str) -> Result<Decision> {
        self.decide(normalize_host(host)?)
    }
    pub fn refresh_after(&self) -> Option<std::time::Duration> {
        self.sources
            .iter()
            .filter_map(|s| {
                s.expires
                    .map(|(at, _)| at.saturating_duration_since(Instant::now()) / 2)
            })
            .min()
    }
    pub fn dns_routes(&self, name: &str) -> Result<Vec<Exit>> {
        if !name.contains('_') {
            return self.route(name);
        }
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        ensure!(
            name.len() <= 253
                && name.split('.').all(|label| (1..=63).contains(&label.len())
                    && label
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))),
            "invalid DNS question name"
        );
        Ok(self.decide(name)?.exits)
    }
    fn decide(&self, host: String) -> Result<Decision> {
        let ip = host.parse::<IpAddr>().ok();
        ensure!(
            !ip.is_some_and(|ip| ip.is_unspecified()
                || ip.is_multicast()
                || ip == IpAddr::V4(std::net::Ipv4Addr::BROADCAST)),
            "route denied: unsafe destination address"
        );
        let decision = |rule: &str, action: &Action| {
            ensure!(!action.exits.is_empty(), "route denied by {rule}");
            // Apply after selection, never skip a denied match to try another route.
            ensure!(
                !is_onion(&host) || matches!(action.exits.as_slice(), [exit] if exit.kind == "tor"),
                "route denied: onion requires a dedicated Tor exit"
            );
            Ok(Decision {
                host: host.clone(),
                rule: rule.to_owned(),
                exits: action.exits.clone(),
                browser_direct: ip.is_none() && action.skip && !self.all_through,
                generation: self.generation,
            })
        };
        for rule in &self.local {
            let matches = match (&rule.matcher, ip) {
                (Matcher::Cidr(net), Some(ip)) => net.contains(&ip),
                (_, None) => rule.matcher.matches(&host),
                _ => false,
            };
            if matches {
                return decision(&rule.id, &rule.action);
            }
        }
        if ip.is_some() {
            return decision("unknown_ip", &self.unknown_ip);
        }
        for (index, source) in self.sources.iter().enumerate() {
            ensure!(
                source
                    .expires
                    .is_none_or(|(time, wall)| Instant::now() < time && SystemTime::now() < wall),
                "route denied: PAC source {} expired",
                index + 1
            );
            for rule in &source.rules {
                if rule.matcher.matches(&host) {
                    if rule.next_source {
                        break;
                    }
                    return decision(&rule.id, &rule.action);
                }
            }
        }
        decision("default", &self.default)
    }

    pub fn pac(&self) -> String {
        self.browser.clone()
    }
}

impl Matcher {
    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(exact) => host == exact,
            Self::Suffix(suffix) => {
                host == suffix || host.strip_suffix(suffix).is_some_and(|p| p.ends_with('.'))
            }
            Self::RawSuffix(suffix) => host.ends_with(suffix),
            Self::Regex(regex) => regex.is_match(host),
            Self::Cidr(_) => false,
            Self::Always => true,
        }
    }
}

/// Test the final label of a canonical host or ASCII DNS question.
pub fn is_onion(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .rsplit('.')
        .next()
        .is_some_and(|label| label.eq_ignore_ascii_case("onion"))
}

/// Canonical destination form. This does not resolve any names.
pub fn normalize_host(host: &str) -> Result<String> {
    ensure!(
        !host.is_empty() && host.len() <= 1024,
        "invalid host length"
    );
    if let Some(inner) = host.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
        return Ok(inner
            .parse::<std::net::Ipv6Addr>()
            .context("invalid IPv6 literal")?
            .to_canonical()
            .to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip.to_canonical().to_string());
    }
    ensure!(
        !host
            .bytes()
            .any(|b| b.is_ascii() && !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))),
        "invalid host character"
    );
    let name = host
        .strip_suffix(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}'])
        .unwrap_or(host);
    let ascii =
        idna::domain_to_ascii_strict(name).map_err(|_| anyhow::anyhow!("invalid IDNA host"))?;
    ensure!(
        !ascii.is_empty() && ascii.len() <= 253,
        "invalid DNS name length"
    );
    for label in ascii.split('.') {
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
            "invalid DNS label"
        );
    }
    let tail = ascii.rsplit('.').next().unwrap_or_default();
    if tail.bytes().all(|b| b.is_ascii_digit())
        || tail
            .strip_prefix("0x")
            .is_some_and(|x| x.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        bail!("ambiguous address literal");
    }
    Ok(ascii)
}
