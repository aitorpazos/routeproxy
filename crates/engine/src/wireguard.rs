//! One lazy userspace stack per named exit, shared across unchanged reloads.
use crate::{Snapshot, dns, egress::Pipe};
use anyhow::{Context, Result, bail, ensure};
use policy::{Exit, Policy, WireGuard};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{sync::OnceCell, time::timeout};
use wgstack::{Config, Tunnel};

pub(super) struct Tunnels(BTreeMap<String, Arc<OnceCell<Tunnel>>>);
impl Tunnels {
    pub fn new(policy: &Policy, old: Option<&Snapshot>) -> Self {
        Self(
            policy
                .wireguard
                .iter()
                .map(|(name, cfg)| {
                    let cell = old
                        .filter(|s| s.policy.wireguard.get(name) == Some(cfg))
                        .and_then(|s| s.tunnels.0.get(name))
                        .cloned()
                        .unwrap_or_default();
                    (name.clone(), cell)
                })
                .collect(),
        )
    }
}
impl Snapshot {
    pub(super) fn wg_config(&self, e: &Exit) -> Result<&WireGuard> {
        self.policy
            .wireguard
            .get(&e.name)
            .context("unknown WireGuard exit")
    }
    pub(super) async fn tunnel(&self, e: &Exit, target: SocketAddr) -> Result<&Tunnel> {
        let c = self.wg_config(e)?;
        ensure!(c.allows(target.ip()), "target outside WireGuard policy");
        let cell = self.tunnels.0.get(&e.name).context("missing tunnel")?;
        cell.get_or_try_init(|| async {
            // Only the OUTER peer address is bootstrapped on the host. Inner names
            // never reach this resolver. Use a numeric endpoint for split DNS.
            let endpoint = timeout(Duration::from_secs(4), tokio::net::lookup_host(&c.endpoint))
                .await??
                .next()
                .context("peer has no address")?;
            ensure!(
                !endpoint.ip().is_multicast() && !endpoint.ip().is_unspecified(),
                "invalid WireGuard endpoint"
            );
            Tunnel::start(Config {
                private_key: *c.private_key,
                public_key: c.public_key,
                preshared_key: c.preshared_key.as_deref().copied(),
                endpoint,
                addresses: c.addresses.clone(),
                allowed_ips: c.allowed_ips.clone(),
                persistent_keepalive: c.persistent_keepalive,
                mtu: c.mtu,
            })
            .await
        })
        .await
    }
    pub(super) async fn wg_udp(&self, e: &Exit, target: SocketAddr) -> Result<wgstack::Datagram> {
        self.tunnel(e, target).await?.udp(target).await
    }
    pub(super) async fn wg_tcp(&self, e: &Exit, target: SocketAddr) -> Result<Pipe> {
        Ok(Box::new(
            self.tunnel(e, target).await?.connect(target).await?,
        ))
    }
    pub(super) async fn wg_connect(&self, e: &Exit, h: &str, p: u16) -> Result<Pipe> {
        let cfg = self.wg_config(e)?;
        let targets = dns::resolve(self, e, h, p).await?;
        for addr in targets.into_iter().filter(|a| cfg.allows(a.ip())).take(4) {
            if let Ok(Ok(stream)) = timeout(Duration::from_secs(4), self.wg_tcp(e, addr)).await {
                return Ok(stream);
            }
        }
        bail!("no reachable address inside WireGuard policy")
    }
}
