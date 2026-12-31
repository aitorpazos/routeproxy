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
/// Merge without replacing existing exits, comments, relay or discovery settings.
pub fn pair(text: &str, id: &str, suffix: &str, address: &str) -> Result<String> {
    use toml_edit::{ArrayOfTables, DocumentMut, Item, Table, value};
    ensure!(
        id.len() == 64 && id.bytes().all(|c| c.is_ascii_hexdigit()),
        "Use the exit’s full 64-character hexadecimal Iroh ID."
    );
    let id = id.to_ascii_lowercase();
    let domain =
        policy::normalize_host(suffix).map_err(|_| anyhow!("Enter a domain such as home.test."))?;
    let original = validate(text)?;
    let mut doc = text
        .parse::<DocumentMut>()
        .map_err(|_| anyhow!("Check the existing profile syntax."))?;
    let peer = doc
        .entry("peer")
        .or_insert(Item::Table(Table::new()))
        .as_table_mut()
        .ok_or_else(|| anyhow!("Use a [peer] table for pairing."))?;
    let relay_only = peer.get("relay_only").and_then(Item::as_bool) == Some(true);
    let relay = peer
        .get("relay")
        .and_then(Item::as_str)
        .is_some_and(|s| s.starts_with("https://") && s.len() > 8);
    let discovery = peer.get("discovery").and_then(Item::as_bool) == Some(true);
    ensure!(
        !relay_only || relay,
        "Relay-only mode requires an approved HTTPS relay."
    );
    let existing = peer
        .get("direct")
        .and_then(Item::as_table_like)
        .and_then(|d| d.get(&id))
        .and_then(Item::as_str)
        .map(str::to_owned);
    let input = if address.is_empty() {
        existing.as_deref().unwrap_or_default()
    } else {
        address
    };
    if input.is_empty() {
        ensure!(
            relay || discovery,
            "Enter the exit’s UDP address or configure a shared relay first. Its ID alone is not an address."
        );
    } else {
        ensure!(
            !relay_only,
            "This profile is relay-only. Leave the address blank."
        );
        let addr = input
            .parse::<SocketAddr>()
            .map_err(|_| anyhow!("Use a numeric IP and UDP port, e.g. 192.0.2.15:35410."))?;
        let ip = addr.ip().to_canonical();
        ensure!(
            addr.port() != 0
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip != IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
            "Enter the exit’s reachable IP and a nonzero UDP port."
        );
        if let Some(old) = existing {
            ensure!(
                old.parse::<SocketAddr>().ok() == Some(addr),
                "This ID already has another address. Edit [peer.direct] to change it."
            );
        } else {
            peer.entry("direct")
                .or_insert(Item::Table(Table::new()))
                .as_table_like_mut()
                .ok_or_else(|| anyhow!("Check [peer.direct]."))?
                .insert(&id, value(addr.to_string()));
        }
    }
    let exits = doc
        .get_mut("exits")
        .and_then(Item::as_table_mut)
        .ok_or_else(|| anyhow!("Use named exit tables in the profile."))?;
    let known = exits
        .iter()
        .find(|(_, v)| {
            v.get("kind").and_then(Item::as_str) == Some("iroh")
                && v.get("peer_id").and_then(Item::as_str) == Some(id.as_str())
        })
        .map(|(n, _)| n.to_owned());
    let name = if let Some(name) = known {
        name
    } else {
        let name = format!("peer_{}", &id[..12]);
        ensure!(
            !exits.contains_key(&name),
            "The generated exit name is taken. Rename it before pairing."
        );
        let mut exit = Table::new();
        exit["kind"] = value("iroh");
        exit["peer_id"] = value(id);
        exit["dns"] = value("peer");
        exits.insert(&name, Item::Table(exit));
        name
    };
    if !original
        .policy
        .route(&domain)
        .is_ok_and(|r| r.first().is_some_and(|e| e.name == name))
    {
        let rules = doc
            .entry("rules")
            .or_insert(Item::ArrayOfTables(ArrayOfTables::new()))
            .as_array_of_tables_mut()
            .ok_or_else(|| anyhow!("Use [[rules]] tables to add a domain."))?;
        let mut rule = Table::new();
        rule["suffix"] = value(domain.clone());
        rule["exit"] = value(name.clone());
        rules.push(rule);
    }
    let next = doc.to_string();
    let checked = validate(&next)?;
    ensure!(
        checked
            .policy
            .route(&domain)
            .is_ok_and(|r| r.first().is_some_and(|e| e.name == name)),
        "An earlier rule blocks this route. Review rule order."
    );
    Ok(next)
}
