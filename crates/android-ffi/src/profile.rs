use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
};

use anyhow::{Result, anyhow, ensure};
use policy::Policy;
use toml::Value;

use crate::{mapping, vpn};

fn parse(text: &str) -> Result<Value> {
    ensure!(text.len() <= 256 * 1024, "Profile exceeds 256 KiB.");
    toml::from_str(text).map_err(|error| {
        let line = error.span().map_or(1, |span| {
            text.as_bytes()[..span.start.min(text.len())]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                + 1
        });
        anyhow!("Invalid TOML near line {line}.")
    })
}

pub struct Offline {
    pub policy: Policy,
    pub auth: Option<vpn::SocksAuth>,
    pub has_feeds: bool,
}

pub fn validate(text: &str) -> Result<Offline> {
    let mut raw = parse(text)?;
    if let Some(peer) = raw.get("peer") {
        let table = peer
            .as_table()
            .ok_or_else(|| anyhow!("[peer] must be a table."))?;
        if let Some(enabled) = table.get("enabled") {
            ensure!(
                enabled.as_bool() == Some(false),
                "Android cannot serve as a peer exit; set peer.enabled = false."
            );
        }
    }
    companion(&raw)?;
    let mut has_feeds = false;
    let mut advertised = None;
    if let Some(pac) = raw.get_mut("pac").and_then(Value::as_table_mut) {
        advertised = pac
            .get("advertise")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(sources) = pac.remove("sources") {
            let sources = sources
                .as_array()
                .ok_or_else(|| anyhow!("Expected a list of PAC sources."))?;
            ensure!(
                sources.iter().all(|source| source.get("path").is_none()
                    && source
                        .get("url")
                        .and_then(Value::as_str)
                        .is_some_and(|url| url.starts_with("https://"))),
                "Android supports HTTPS PAC sources only."
            );
            // Live start/reload validate and fetch all required sources in the engine.
            has_feeds = !sources.is_empty();
        }
    }
    let auth = raw
        .get("auth")
        .map(|auth| -> Result<_> {
            let get = |key| {
                auth.get(key)
                    .and_then(Value::as_str)
                    .filter(|s| (1..=255).contains(&s.len()))
            };
            let username = get("username")
                .filter(|s| !s.contains(':'))
                .ok_or_else(|| anyhow!("Invalid [auth] username."))?;
            let password = get("password").ok_or_else(|| anyhow!("Invalid [auth] password."))?;
            ensure!(
                auth.as_table().is_some_and(|t| t.len() == 2),
                "Unknown [auth] option."
            );
            Ok(vpn::SocksAuth {
                username: username.as_bytes().into(),
                password: password.as_bytes().into(),
            })
        })
        .transpose()?;
    let local = toml::to_string(&raw).map_err(|_| anyhow!("Invalid profile."))?;
    let policy = Policy::parse(&local).map_err(|_| {
        anyhow!("Policy rejected. Check listener addresses, exit definitions and rule references.")
    })?;
    let mut ports = HashSet::new();
    for addr in [
        policy.listen.socks5,
        policy.listen.http,
        policy.listen.dns,
        policy.listen.pac,
    ] {
        ensure!(
            addr.ip().is_loopback() && addr.port() >= 1024,
            "Use only unprivileged loopback listeners (127.0.0.1 or ::1)."
        );
        ensure!(
            ports.insert(addr),
            "Each listener needs a unique address and port."
        );
    }
    ensure!(
        advertised.is_none_or(|value| value.parse::<SocketAddr>().ok() == Some(policy.listen.http)),
        "Android PAC must advertise its local HTTP listener."
    );
    Ok(Offline {
        policy,
        auth,
        has_feeds,
    })
}

pub fn companion(raw: &Value) -> Result<String> {
    let mut selected = String::new();
    if let Some(exits) = raw.get("exits").and_then(Value::as_table) {
        for (_, v) in exits {
            if v.get("kind").and_then(Value::as_str) == Some("android_vpn") {
                let provider = v.get("address").and_then(Value::as_str).unwrap_or_default();
                ensure!(
                    matches!(provider, "tailscale" | "zerotier" | "eos")
                        && (selected.is_empty() || selected == provider),
                    "Use only one external VPN provider per profile."
                );
                selected = provider.into();
            }
        }
    }
    Ok(selected)
}
pub fn companion_name(text: &str) -> Result<String> {
    companion(&parse(text)?)
}
pub fn effective(text: &str, resolver: &str, vpn: bool) -> Result<String> {
    let mut raw = parse(text)?;
    if !companion(&raw)?.is_empty() {
        ensure!(
            !vpn && engine::companion::available(),
            "Stop RouteProxy, connect the external VPN and start in Explicit proxy mode."
        );
    }
    let Some(exits) = raw.get_mut("exits").and_then(Value::as_table_mut) else {
        return Ok(text.to_owned());
    };
    let addr = resolver.parse::<IpAddr>().ok().filter(|ip| {
        !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !mapping::synthetic_address(*ip)
            && !vpn::is_virtual_resolver(*ip)
    });
    for (_, exit) in exits.iter_mut() {
        let Some(table) = exit.as_table_mut() else {
            continue;
        };
        if table.get("kind").and_then(Value::as_str) != Some("direct")
            || table.get("dns").and_then(Value::as_str) != Some("system")
        {
            continue;
        }
        if let Some(ip) = addr {
            table.insert(
                "dns".into(),
                Value::String(format!("udp://{}", SocketAddr::new(ip, 53))),
            );
        } else {
            ensure!(
                !vpn,
                "No usable underlying DNS server. Disable strict Android Private DNS or configure a resolver explicitly for each direct exit."
            );
        }
    }
    toml::to_string(&raw).map_err(|_| anyhow!("Invalid profile."))
}
