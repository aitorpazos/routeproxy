use super::{addr, encode, upstream};
use crate::{HANDSHAKE, Snapshot, dns, egress};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    ops::Range,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Mutex, mpsc, watch},
    task::JoinSet,
    time::timeout,
};

const MAX_PACKET: usize = 65535;

/// A UDP association pinned to one policy decision and one remote endpoint.
/// Dropping it closes the association. The caller owns flow expiry; DNS ports
/// 53 and 853 are reserved and never opened by this adapter.
pub struct VpnDatagram {
    path: Path,
    receive: Mutex<Vec<u8>>,
    // Keep the selected generation (and any userspace WireGuard tunnel) alive.
    _snapshot: Arc<Snapshot>,
}

impl VpnDatagram {
    pub(crate) async fn open(snapshot: Arc<Snapshot>, host: &str, port: u16) -> Result<Self> {
        ensure!(port != 0, "invalid UDP port");
        ensure!(!matches!(port, 53 | 853), "protected UDP port");
        let path = timeout(HANDSHAKE, open(&snapshot, host, port)).await??;
        Ok(Self {
            path,
            receive: Mutex::new(Vec::new()),
            _snapshot: snapshot,
        })
    }

    /// Send one datagram; the returned length excludes any relay framing.
    pub async fn send(&self, data: &[u8]) -> Result<usize> {
        self.path.send(data).await
    }

    /// Receive one datagram without relay framing. A datagram that does not
    /// fit in `buf` is consumed and reported as an error, never truncated.
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        let mut wire = self.receive.lock().await;
        wire.resize(MAX_PACKET, 0);
        let payload = self.path.recv(&mut wire).await?;
        let n = payload.len();
        ensure!(n <= buf.len(), "UDP receive buffer too small");
        buf[..n].copy_from_slice(&wire[payload]);
        Ok(n)
    }
}

// A control socket owns all of its flows. Connected UDP sockets restrict
// responses to the selected destination (or the negotiated parent relay).
pub(super) async fn associate(
    mut t: TcpStream,
    s: Arc<Snapshot>,
    host: String,
    port: u16,
) -> Result<()> {
    let peer = t.peer_addr()?.ip();
    let requested = host.parse::<IpAddr>()?;
    ensure!(
        requested.is_unspecified() || requested == peer,
        "invalid UDP endpoint"
    );
    let socket = Arc::new(UdpSocket::bind((t.local_addr()?.ip(), 0)).await?);
    let local = socket.local_addr()?;
    let mut reply = vec![5, 0, 0];
    encode(&mut reply, &local.ip().to_string(), local.port())?;
    t.write_all(&reply).await?;
    let mut src_port = port;
    let mut buf = vec![0; MAX_PACKET];
    let mut jobs = JoinSet::new();
    let mut flows: HashMap<(String, u16), mpsc::Sender<Vec<u8>>> = HashMap::new();
    loop {
        tokio::select! {
            _ = t.read_u8() => break,
            Some(_) = jobs.join_next(), if !jobs.is_empty() => {
                flows.retain(|_, tx| !tx.is_closed());
            }
            packet = socket.recv_from(&mut buf) => {
                let (n, src) = packet?;
                if src.ip() != peer || (src_port != 0 && src_port != src.port())
                    || n < 7 || buf[..3] != [0, 0, 0] {
                    continue;
                }
                let mut body = &buf[3..n];
                let Ok((h, p)) = addr(&mut body).await else { continue };
                if p == 0 { continue }
                src_port = src.port();
                let key = (h, p);
                if let Some(tx) = flows.get(&key).filter(|tx| !tx.is_closed()) {
                    let _ = tx.try_send(body.to_vec());
                    continue;
                }
                if jobs.len() >= 32 { continue }
                let (tx, rx) = mpsc::channel(8);
                let _ = tx.try_send(body.to_vec());
                flows.insert(key.clone(), tx);
                jobs.spawn(flow(s.clone(), socket.clone(), src, key, rx));
            }
        }
    }
    jobs.shutdown().await;
    Ok(())
}
enum Out {
    Socket(UdpSocket),
    Tunnel(wgstack::Datagram),
}
impl Out {
    async fn send(&self, b: &[u8]) -> Result<usize> {
        match self {
            Self::Socket(s) => Ok(s.send(b).await?),
            Self::Tunnel(s) => s.send(b).await,
        }
    }
    async fn recv(&self, b: &mut [u8]) -> Result<usize> {
        match self {
            Self::Socket(s) => Ok(s.recv(b).await?),
            Self::Tunnel(s) => s.recv(b).await,
        }
    }
}
struct Path {
    out: Out,
    relay: Option<Relay>,
    header: Vec<u8>,
}
struct Relay {
    control: TcpStream,
    closed: watch::Sender<bool>,
    host: String,
    port: u16,
    resolved: OnceLock<IpAddr>,
}
impl Relay {
    async fn closed(&self) {
        // Either direction may detect closure and wake the other. Serialize
        // the nonblocking read with publishing closure so neither can consume
        // an unexpected control byte without the other seeing a closed state.
        let mut closed = self.closed.subscribe();
        loop {
            tokio::select! {
                biased;
                _ = closed.wait_for(|closed| *closed) => return,
                ready = self.control.readable() => {
                    self.closed.send_if_modified(|closed| {
                        if *closed {
                            return false;
                        }
                        *closed = ready.is_err() || !matches!(
                            self.control.try_read(&mut [0; 1]),
                            Err(e) if e.kind() == ErrorKind::WouldBlock
                        );
                        *closed
                    });
                }
            }
        }
    }

    async fn payload_offset(&self, packet: &[u8]) -> Option<usize> {
        let mut data = packet.strip_prefix(&[0, 0, 0])?;
        let (source, port) = addr(&mut data).await.ok()?;
        if port != self.port {
            return None;
        }
        let matches = match (self.host.parse::<IpAddr>(), source.parse::<IpAddr>()) {
            (Ok(expected), Ok(actual)) => expected == actual.to_canonical(),
            (Err(_), Err(_)) => source == self.host,
            // A relay may return the address it resolved instead of the name.
            // Trust the first such reply from this dedicated relay association,
            // then reject other IPs without ever looking up the name locally.
            (Err(_), Ok(actual)) => {
                let actual = actual.to_canonical();
                safe_destination(actual) && *self.resolved.get_or_init(|| actual) == actual
            }
            _ => false,
        };
        matches.then_some(packet.len() - data.len())
    }
}
impl Path {
    async fn send(&self, data: &[u8]) -> Result<usize> {
        if let Some(relay) = &self.relay {
            ensure!(
                data.len() <= MAX_PACKET - self.header.len(),
                "UDP packet too large"
            );
            let mut wire = self.header.clone();
            wire.extend_from_slice(data);
            tokio::select! {
                biased;
                _ = relay.closed() => bail!("SOCKS UDP control closed"),
                sent = self.out.send(&wire) => ensure!(sent? == wire.len(), "short UDP send"),
            }
            Ok(data.len())
        } else {
            self.out.send(data).await
        }
    }

    // Return the payload range while leaving the complete frame available to
    // the SOCKS listener, which must keep the relay's source address on wire.
    async fn recv(&self, wire: &mut [u8]) -> Result<Range<usize>> {
        let Some(relay) = &self.relay else {
            return Ok(0..self.out.recv(wire).await?);
        };
        loop {
            let n = tokio::select! {
                biased;
                _ = relay.closed() => bail!("SOCKS UDP control closed"),
                received = self.out.recv(wire) => received?,
            };
            if let Some(offset) = relay.payload_offset(&wire[..n]).await {
                return Ok(offset..n);
            }
        }
    }
}

fn safe_destination(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && ip != IpAddr::V4(Ipv4Addr::BROADCAST)
}

async fn open(s: &Snapshot, h: &str, p: u16) -> Result<Path> {
    let h = egress::normalize(h)?;
    let exits = s.policy.route(&h)?;
    // An unsupported or failed first exit is a denial, not a direct fallback.
    let e = exits.first().context("empty route")?;
    let mut header = vec![0, 0, 0];
    let (target, relay) = match e.kind.as_str() {
        "wireguard" => {
            let cfg = s.wg_config(e)?;
            let target = dns::resolve(s, e, &h, p)
                .await?
                .into_iter()
                .find(|a| safe_destination(a.ip().to_canonical()) && cfg.allows(a.ip()))
                .context("no target inside WireGuard policy")?;
            encode(&mut header, &target.ip().to_string(), p)?;
            return Ok(Path {
                out: Out::Tunnel(s.wg_udp(e, target).await?),
                relay: None,
                header,
            });
        }
        "direct" => {
            let target = *dns::resolve(s, e, &h, p)
                .await?
                .first()
                .context("no target")?;
            ensure!(
                safe_destination(target.ip().to_canonical()),
                "unsafe UDP destination"
            );
            encode(&mut header, &target.ip().to_string(), p)?;
            (target, None)
        }
        "socks5" => {
            let mut parent =
                TcpStream::connect(e.address.as_deref().context("missing parent")?).await?;
            let ip = parent.peer_addr()?.ip();
            let (relay, port) = upstream(
                &mut parent,
                3,
                if ip.is_ipv4() { "0.0.0.0" } else { "::" },
                0,
            )
            .await?;
            let relay = relay.parse::<IpAddr>()?;
            ensure!(
                port != 0 && (relay.is_unspecified() || relay.to_canonical() == ip.to_canonical()),
                "unexpected parent relay"
            );
            encode(&mut header, &h, p)?;
            (
                SocketAddr::new(ip, port),
                Some(Relay {
                    control: parent,
                    closed: watch::Sender::new(false),
                    host: h,
                    port: p,
                    resolved: OnceLock::new(),
                }),
            )
        }
        _ => bail!("route has no datagram capability"),
    };
    let out = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    out.connect(target).await?;
    Ok(Path {
        out: Out::Socket(out),
        relay,
        header,
    })
}
async fn flow(
    s: Arc<Snapshot>,
    socket: Arc<UdpSocket>,
    src: SocketAddr,
    (h, p): (String, u16),
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> Result<()> {
    if p == 53 {
        // DNS interception normally routes by question, not by relay destination.
        // Never reinterpret a packet addressed to a Tor-only resolver as local DNS.
        ensure!(
            !policy::is_onion(&h)
                && !s
                    .policy
                    .route(&h)
                    .is_ok_and(|exits| exits.iter().any(|e| e.kind == "tor")),
            "Tor has no datagram capability"
        );
        let mut header = vec![0, 0, 0];
        encode(&mut header, &h, p)?;
        while let Some(data) = timeout(HANDSHAKE, rx.recv()).await? {
            let mut b = header.clone();
            b.extend(dns::answer(&s, &data, true).await?);
            socket.send_to(&b, src).await?;
        }
        return Ok(());
    }
    let path = timeout(HANDSHAKE, open(&s, &h, p)).await??;
    let mut buf = vec![0; MAX_PACKET];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => break,
            data = rx.recv() => {
                let Some(data) = data else { break };
                path.send(&data).await?;
            }
            packet = path.recv(&mut buf) => {
                let payload = packet?;
                if path.relay.is_some() {
                    socket.send_to(&buf[..payload.end], src).await?;
                } else {
                    let mut b = path.header.clone();
                    b.extend(&buf[payload]);
                    socket.send_to(&b, src).await?;
                }
            }
        }
    }
    Ok(())
}
