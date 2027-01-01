//! Shared RouteProxy listeners. A connection owns one immutable policy generation.
mod cache;
#[cfg(target_os = "android")]
pub mod companion;
mod dns;
mod egress;
mod http;
mod socks;
mod vpn;
mod wireguard;
pub use socks::VpnDatagram;
pub use vpn::{IpFlow, VpnRouter};

use anyhow::{Context, Result, ensure};
pub use peer::peer_id;
use policy::Policy;
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{OnceCell, oneshot, watch},
    task::{JoinHandle, JoinSet},
};

const HANDSHAKE: Duration = Duration::from_secs(20);
const MAX_SESSIONS: usize = 512;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    username: String,
    password: String,
}
impl Auth {
    fn matches(&self, user: &[u8], pass: &[u8]) -> bool {
        bool::from(self.username.as_bytes().ct_eq(user) & self.password.as_bytes().ct_eq(pass))
    }
}
#[derive(Deserialize)]
struct Options {
    auth: Option<Auth>,
    peer: Option<toml::Value>,
}
struct Endpoint {
    peer: OnceCell<peer::Peer>,
    dir: PathBuf,
    config: Option<toml::Value>,
}
struct Snapshot {
    tunnels: wireguard::Tunnels,
    cache: cache::Cache,
    policy: Policy,
    auth: Option<Auth>,
    endpoint: Arc<Endpoint>,
    text: String,
    generation: u64,
    resolver: Option<std::net::SocketAddr>,
}
impl Snapshot {
    async fn peer(&self) -> Result<&peer::Peer> {
        self.endpoint
            .peer
            .get_or_try_init(|| peer::Peer::start(&self.text, &self.endpoint.dir))
            .await
    }
    async fn load(text: &str, dir: &Path, old: Option<&Self>) -> Result<Arc<Self>> {
        let Options { auth, peer } =
            toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid engine options"))?;
        if let Some(a) = &auth {
            ensure!(
                (1..=255).contains(&a.username.len())
                    && (1..=255).contains(&a.password.len())
                    && !a.username.contains(':'),
                "invalid proxy credentials"
            );
        }
        let policy = Policy::load(text).await?;
        let l = &policy.listen;
        ensure!(
            l.dns.ip().is_loopback() && l.pac.ip().is_loopback(),
            "DNS and PAC require loopback"
        );
        ensure!(
            auth.is_some() || (l.http.ip().is_loopback() && l.socks5.ip().is_loopback()),
            "nonlocal proxy requires auth"
        );
        if let Some(enabled) = peer.as_ref().and_then(|v| v.get("enabled")) {
            ensure!(enabled.is_bool(), "peer.enabled must be a boolean");
        }
        let endpoint = if let Some(prev) = old {
            let p = &prev.policy.listen;
            ensure!(
                (p.http, p.socks5, p.dns, p.pac) == (l.http, l.socks5, l.dns, l.pac),
                "listener changes require restart"
            );
            ensure!(prev.endpoint.config == peer, "peer changes require restart");
            prev.endpoint.clone()
        } else {
            Arc::new(Endpoint {
                peer: OnceCell::new(),
                dir: dir.into(),
                config: peer,
            })
        };
        let snap = Arc::new(Self {
            tunnels: wireguard::Tunnels::new(&policy, old),
            policy,
            auth,
            endpoint,
            text: text.into(),
            generation: old.map_or(1, |s| s.generation + 1),
            resolver: dns::system_resolver(),
            cache: Default::default(),
        });
        Ok(snap)
    }
}
#[derive(Default)]
struct Stats {
    requests: AtomicU64,
    errors: AtomicU64,
}
pub struct Running {
    current: watch::Sender<Arc<Snapshot>>,
    stats: Arc<Stats>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}
impl Running {
    pub async fn reload(&mut self, text: &str) -> Result<()> {
        let old = self.current.borrow().clone();
        let next = Snapshot::load(text, &old.endpoint.dir, Some(&old)).await?;
        self.current.send_replace(next);
        Ok(())
    }
    /// The VPN adapter may synthesize a local address only for a dedicated Tor route.
    /// TCP still passes through policy again when the client connects.
    pub fn is_tor_route(&self, host: &str) -> bool {
        self.current
            .borrow()
            .policy
            .route(host)
            .is_ok_and(|routes| matches!(routes.as_slice(), [exit] if exit.kind == "tor"))
    }
    pub fn stats(&self) -> String {
        format!(
            "generation={} requests={} errors={}",
            self.current.borrow().generation,
            self.stats.requests.load(Relaxed),
            self.stats.errors.load(Relaxed)
        )
    }
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
    }
}
pub async fn start(text: &str, data_dir: &Path) -> Result<Running> {
    let snap = Snapshot::load(text, data_dir, None).await?;
    let socks = TcpListener::bind(snap.policy.listen.socks5)
        .await
        .context("bind SOCKS5")?;
    let http = TcpListener::bind(snap.policy.listen.http)
        .await
        .context("bind HTTP")?;
    let pac = TcpListener::bind(snap.policy.listen.pac)
        .await
        .context("bind PAC")?;
    let dns = TcpListener::bind(snap.policy.listen.dns)
        .await
        .context("bind DNS")?;
    let udp = Arc::new(
        tokio::net::UdpSocket::bind(dns.local_addr()?)
            .await
            .context("bind UDP")?,
    );
    // Do not expose a peer exit if any local bind failed.
    if snap
        .endpoint
        .config
        .as_ref()
        .and_then(|p| p.get("enabled"))
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        snap.peer().await?;
    }
    let mut buf = vec![0; 65535];
    let endpoint = snap.endpoint.clone();
    let (current, rx) = watch::channel(snap);
    let (stop, mut done) = oneshot::channel();
    let stats = Arc::new(Stats::default());
    let counters = stats.clone();
    let refresh_tx = current.clone();
    let mut refresh_rx = rx.clone();
    let task = tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        let snapshot = || rx.borrow().clone();
        let refresh = async move {
            loop {
                let prev = refresh_rx.borrow_and_update().clone();
                let Some(delay) = prev.policy.refresh_after() else {
                    if refresh_rx.changed().await.is_err() {
                        break;
                    }
                    continue;
                };
                tokio::select! { _=refresh_rx.changed()=>continue, _=tokio::time::sleep(delay.max(Duration::from_millis(300)))=>{} }
                match Snapshot::load(&prev.text, &prev.endpoint.dir, Some(&prev)).await {
                    Ok(next) => {
                        refresh_tx.send_if_modified(|now| {
                            if !Arc::ptr_eq(now, &prev) {
                                return false;
                            }
                            *now = next;
                            true
                        });
                    }
                    Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            }
        };
        tokio::pin!(refresh);
        loop {
            let ready = jobs.len() < MAX_SESSIONS;
            tokio::select! {
                _ = &mut done => break,
                _ = &mut refresh => break,
                Some(result) = jobs.join_next(), if !jobs.is_empty() => {
                    if !matches!(result, Ok(Ok(()))) {
                        counters.errors.fetch_add(1, Relaxed);
                    }
                    continue;
                }
                Ok((stream, _)) = socks.accept(), if ready => {
                    jobs.spawn(socks::serve(stream, snapshot()));
                }
                Ok((stream, _)) = http.accept(), if ready => {
                    jobs.spawn(http::serve(stream, snapshot(), false));
                }
                Ok((stream, _)) = pac.accept(), if ready => {
                    jobs.spawn(http::serve(stream, snapshot(), true));
                }
                Ok((stream, _)) = dns.accept(), if ready => {
                    jobs.spawn(dns::tcp(stream, snapshot()));
                }
                Ok((n, src)) = udp.recv_from(&mut buf), if ready => {
                    jobs.spawn(dns::udp(udp.clone(), src, snapshot(), buf[..n].to_vec()));
                }
            }
            counters.requests.fetch_add(1, Relaxed);
        }
        drop((socks, http, pac, dns));
        // Give in-flight responses a bounded chance to flush, then cancel
        // long-lived tunnels before closing their shared peer transport.
        let drain = async { while jobs.join_next().await.is_some() {} };
        let _ = tokio::time::timeout(Duration::from_millis(250), drain).await;
        jobs.shutdown().await;
        if let Some(p) = endpoint.peer.get() {
            p.stop().await;
        }
    });
    Ok(Running {
        current,
        stats,
        stop,
        task,
    })
}
