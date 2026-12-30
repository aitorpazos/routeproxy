//! Authenticated RouteProxy transport. Configuration and framing: see README.md.
mod acl;
mod client;
mod exit;
mod resolver;

use acl::Client;
use anyhow::{Context, Result, ensure};
use iroh::{Endpoint, EndpointId, RelayConfig, RelayMode, RelayUrl, SecretKey, endpoint::presets};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinHandle,
};

const ALPN: &[u8] = b"routeproxy/1";
const CONNECT: u8 = 1;
const DNS: u8 = 2;
const SETUP: Duration = Duration::from_secs(15);

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    enabled: bool,
    bind: Option<SocketAddr>,
    direct: HashMap<EndpointId, SocketAddr>,
    relay: Option<RelayUrl>,
    relay_only: bool,
    discovery: bool,
    clients: Vec<Client>,
}
#[derive(Deserialize)]
struct Profile {
    #[serde(default)]
    peer: Config,
}

fn identity(dir: &Path) -> Result<SecretKey> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)?;
    let path = dir.join("peer.key");
    if !path.try_exists()? {
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(&SecretKey::generate().to_bytes())?;
        tmp.as_file().sync_all()?;
        if let Err(e) = tmp.persist_noclobber(&path)
            && e.error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.error.into());
        }
    }
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "peer.key must be owner-only"
        );
    }
    ensure!(
        meta.is_file() && meta.len() == 32,
        "invalid peer identity file"
    );
    let mut bytes = [0; 32];
    file.read_exact(&mut bytes)?;
    Ok(SecretKey::from_bytes(&bytes))
}

pub fn peer_id(dir: &Path) -> Result<String> {
    Ok(identity(dir)?.public().to_string())
}

pub struct Peer {
    endpoint: Endpoint,
    direct: HashMap<EndpointId, SocketAddr>,
    relay: Option<RelayUrl>,
    server: Option<JoinHandle<()>>,
}
impl Peer {
    pub async fn start(text: &str, dir: &Path) -> Result<Self> {
        let Profile { peer: cfg } =
            toml::from_str(text).map_err(|_| anyhow::anyhow!("invalid peer configuration"))?;
        ensure!(
            !cfg.enabled || !cfg.clients.is_empty(),
            "peer exit requires clients"
        );
        ensure!(
            !cfg.relay_only || (cfg.relay.is_some() && cfg.bind.is_none() && cfg.direct.is_empty()),
            "relay_only requires a relay and no direct sockets"
        );
        let mut clients = HashMap::new();
        for client in cfg.clients {
            client.validate()?;
            ensure!(
                clients.insert(client.id, client).is_none(),
                "duplicate client"
            );
        }
        if cfg.enabled {
            // Probe each distinct DNS/TCP endpoint without sending a target question.
            let mut resolvers = HashMap::new();
            tokio::time::timeout(SETUP, async {
                for client in clients.values_mut() {
                    let addr = client.resolver;
                    if let Some(ready) = resolvers.get(&addr) {
                        client.ready = std::sync::Arc::clone(ready);
                    } else {
                        let socket = tokio::net::TcpStream::connect(addr)
                            .await
                            .context("peer resolver unreachable")?;
                        *client.ready.lock().await = Some(socket);
                        resolvers.insert(addr, client.ready.clone());
                    }
                }
                Ok::<_, anyhow::Error>(())
            })
            .await??;
        }
        let mut builder = if cfg.discovery {
            Endpoint::builder(presets::N0)
        } else {
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
        };
        if let Some(url) = &cfg.relay {
            ensure!(
                url.scheme() == "https"
                    || (url.scheme() == "http" && url.host_str() == Some("127.0.0.1")),
                "expected HTTPS relay"
            );
            builder = builder.relay_mode(RelayMode::Custom(
                RelayConfig::new(url.clone(), None).into(),
            ));
        }
        if cfg.relay_only {
            builder = builder.clear_ip_transports();
        }
        if let Some(addr) = cfg.bind {
            builder = builder.clear_ip_transports().bind_addr(addr)?;
        }
        if cfg.enabled {
            builder = builder.alpns(vec![ALPN.to_vec()]);
        }
        let endpoint = builder.secret_key(identity(dir)?).bind().await?;
        let server = cfg
            .enabled
            .then(|| tokio::spawn(exit::serve(endpoint.clone(), clients)));
        Ok(Self {
            endpoint,
            direct: cfg.direct,
            relay: cfg.relay,
            server,
        })
    }
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint
            .bound_sockets()
            .into_iter()
            .min_by_key(|s| s.is_ipv6())
            .context("no direct socket")
    }
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
    }
    pub async fn stop(&self) {
        if let Some(task) = &self.server {
            task.abort();
        }
        self.endpoint.close().await;
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        if let Some(task) = &self.server {
            task.abort();
        }
    }
}
