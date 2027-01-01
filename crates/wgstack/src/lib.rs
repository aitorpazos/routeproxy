//! In-process WireGuard transport with a private IP stack per exit.

mod device;
mod raw;
mod stream;

pub use raw::RawFlow;

use anyhow::{Result, bail, ensure};
use boringtun::noise::{Tunn, TunnResult};
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc};
use tokio::time::{MissedTickBehavior, interval};
use tokio_smoltcp::smoltcp::iface;
use tokio_smoltcp::smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use tokio_smoltcp::{Net, NetConfig};
use tokio_util::sync::CancellationToken;

pub struct Config {
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub addresses: Vec<IpAddr>,
    pub allowed_ips: Vec<IpNet>,
    pub persistent_keepalive: Option<u16>,
    pub mtu: usize,
}

/// Owns the UDP endpoint and reactors. Dropping this handle closes all its flows.
pub struct Tunnel {
    nets: Vec<(IpAddr, Net)>,
    outgoing: mpsc::Sender<Vec<u8>>,
    raw: raw::Routes,
    allowed: Arc<[IpNet]>,
    mtu: usize,
    task: tokio::task::JoinHandle<()>,
    closed: CancellationToken,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.closed.cancel();
        self.task.abort();
    }
}

fn permits(allowed: &[IpNet], ip: IpAddr) -> bool {
    allowed.iter().any(|net| net.contains(&ip))
}

fn wildcard(target: SocketAddr) -> SocketAddr {
    if target.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0; 16], 0).into()
    }
}

impl Tunnel {
    /// Handshake is demand-driven. Success means the local transport is ready,
    /// not that the peer has authenticated yet.
    pub async fn start(config: Config) -> Result<Self> {
        let socket = UdpSocket::bind(wildcard(config.endpoint)).await?;
        Self::start_on(config, socket).await
    }

    async fn start_on(config: Config, socket: UdpSocket) -> Result<Self> {
        let mtu = config.mtu;
        ensure!(!config.addresses.is_empty(), "missing tunnel address");
        ensure!(!config.allowed_ips.is_empty(), "missing allowed IPs");
        ensure!((576..=65475).contains(&mtu), "invalid tunnel MTU");
        ensure!(
            config.private_key != [0; 32] && config.public_key != [0; 32],
            "invalid WireGuard key"
        );
        // Connected UDP pins both the outer source address and port.
        socket.connect(config.endpoint).await?;
        let (tx, rx) = mpsc::channel(device::QUEUE);
        let mut nets = Vec::new();
        let mut incoming = Vec::new();
        for addr in config.addresses {
            let ip = IpAddress::from(addr);
            ensure!(ip.is_unicast(), "invalid tunnel address");
            ensure!(addr.is_ipv4() || mtu >= 1280, "IPv6 requires MTU >= 1280");
            // Net has one local address. Its default route is entirely virtual:
            // Medium::Ip has no neighbor resolution or link-layer gateway.
            let (link, input) = device::Link::new(mtu, tx.clone());
            let mut iface = iface::Config::new(HardwareAddress::Ip);
            iface.random_seed = rand::random();
            let cidr = IpCidr::new(ip, if addr.is_ipv4() { 32 } else { 128 });
            let mut cfg = NetConfig::new(iface, cidr, vec![ip]);
            cfg.buffer_size.udp_rx_size = mtu.max(8192);
            cfg.buffer_size.udp_tx_size = mtu.max(8192);
            nets.push((addr, Net::new(link, cfg)));
            incoming.push((addr, input));
        }
        let peer = Tunn::new(
            config.private_key.into(),
            config.public_key.into(),
            config.preshared_key,
            config.persistent_keepalive,
            rand::random(),
            None,
        );
        let allowed: Arc<[IpNet]> = config.allowed_ips.into();
        let raw = raw::Routes::default();
        let driver = Driver {
            socket,
            peer,
            incoming,
            raw: raw.clone(),
            allowed: allowed.clone(),
            mtu,
        };
        let closed = CancellationToken::new();
        let guard = closed.clone().drop_guard();
        let task = tokio::spawn(async move {
            let _guard = guard;
            driver.run(rx, config.endpoint.ip()).await;
        });
        Ok(Self {
            nets,
            outgoing: tx,
            raw,
            allowed,
            mtu,
            task,
            closed,
        })
    }

    fn net(&self, target: SocketAddr) -> Result<&Net> {
        ensure!(!self.closed.is_cancelled(), "tunnel closed");
        ensure!(
            target.port() != 0 && IpAddress::from(target.ip()).is_unicast(),
            "invalid tunnel target"
        );
        ensure!(
            permits(&self.allowed, target.ip()),
            "target outside allowed IPs"
        );
        // Prefer the first configured source in the target address family.
        self.nets
            .iter()
            .find(|(ip, _)| ip.is_ipv4() == target.is_ipv4())
            .map(|(_, net)| net)
            .ok_or_else(|| anyhow::anyhow!("no tunnel address for target family"))
    }

    pub async fn connect(
        &self,
        target: SocketAddr,
    ) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static + use<>> {
        let net = self.net(target)?;
        tokio::select! {
            _ = self.closed.cancelled() => bail!("tunnel closed"),
            result = net.tcp_connect(target) => Ok(stream::Stream::new(result?, &self.closed)),
        }
    }

    pub async fn udp(&self, target: SocketAddr) -> Result<Datagram> {
        let net = self.net(target)?;
        Ok(Datagram {
            socket: net.udp_bind(wildcard(target)).await?,
            target,
            mtu: self.mtu,
            receive: Mutex::new(vec![0; self.mtu]),
            send: Mutex::new(()),
            closed: self.closed.clone(),
        })
    }
}

pub struct Datagram {
    socket: tokio_smoltcp::UdpSocket,
    target: SocketAddr,
    mtu: usize,
    // smoltcp registers only one waker per direction.
    receive: Mutex<Vec<u8>>,
    send: Mutex<()>,
    closed: CancellationToken,
}

impl Datagram {
    pub async fn send(&self, b: &[u8]) -> Result<usize> {
        let headers = if self.target.is_ipv4() { 28 } else { 48 };
        ensure!(b.len() <= self.mtu - headers, "datagram exceeds tunnel MTU");
        let _lock = self.send.lock().await;
        tokio::select! {
            biased;
            _ = self.closed.cancelled() => bail!("tunnel closed"),
            result = self.socket.send_to(b, self.target) => Ok(result?),
        }
    }

    pub async fn recv(&self, b: &mut [u8]) -> Result<usize> {
        let mut buf = self.receive.lock().await;
        loop {
            let (len, src) = tokio::select! {
                biased;
                _ = self.closed.cancelled() => bail!("tunnel closed"),
                result = self.socket.recv_from(&mut buf) => result?,
            };
            if src == self.target {
                let n = len.min(b.len());
                b[..n].copy_from_slice(&buf[..n]);
                return Ok(n);
            }
        }
    }
}

struct Driver {
    socket: UdpSocket,
    peer: Tunn,
    incoming: Vec<(IpAddr, mpsc::Sender<Vec<u8>>)>,
    raw: raw::Routes,
    allowed: Arc<[IpNet]>,
    mtu: usize,
}

impl Driver {
    fn deliver(&self, packet: &[u8], source: IpAddr) {
        if packet.len() > self.mtu || !permits(&self.allowed, source) {
            return;
        }
        let Some((ip, payload)) = raw::parse(packet, source) else {
            return;
        };
        if !matches!(ip.protocol, 6 | 17) {
            self.raw.deliver(ip, payload);
        } else if let Some((_, tx)) = self.incoming.iter().find(|(addr, _)| *addr == ip.local) {
            // Drop on congestion rather than blocking the peer's timers or TX.
            let _ = tx.try_send(packet.to_vec());
        }
    }

    async fn run(mut self, mut outgoing: mpsc::Receiver<Vec<u8>>, endpoint: IpAddr) {
        let mut timer = interval(Duration::from_millis(250));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut wire = vec![0; 65536];
        let mut scratch = vec![0; 65536];
        loop {
            let result = tokio::select! {
                _ = timer.tick() => self.peer.update_timers(&mut scratch),
                packet = outgoing.recv() => {
                    let Some(packet) = packet else { return };
                    let dst = Tunn::dst_address(&packet);
                    if packet.len() > self.mtu || !dst.is_some_and(|ip| permits(&self.allowed, ip)) {
                        continue;
                    }
                    self.peer.encapsulate(&packet, &mut scratch)
                }
                received = self.socket.recv(&mut wire) => {
                    let n = match received {
                        Ok(0) => continue,
                        Ok(n) => n,
                        Err(_) => {
                            // Connected UDP can report transient ICMP errors.
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            continue;
                        }
                    };
                    let mut result = self.peer.decapsulate(Some(endpoint), &wire[..n], &mut scratch);
                    // A handshake can release multiple queued IP packets.
                    while let TunnResult::WriteToNetwork(bytes) = result {
                        let _ = self.socket.send(bytes).await;
                        result = self.peer.decapsulate(None, &[], &mut scratch);
                    }
                    result
                }
            };
            match result {
                TunnResult::WriteToNetwork(bytes) => {
                    let _ = self.socket.send(bytes).await;
                }
                TunnResult::WriteToTunnelV4(packet, src) => self.deliver(packet, src.into()),
                TunnResult::WriteToTunnelV6(packet, src) => self.deliver(packet, src.into()),
                TunnResult::Done | TunnResult::Err(_) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests;
