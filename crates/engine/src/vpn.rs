//! In-process VPN adapter. A selected backend is authoritative for the whole flow.
use crate::{Running, Snapshot, VpnDatagram, dns};
use anyhow::{Context, Result, bail, ensure};
use std::{net::IpAddr, sync::Arc};
use tokio::sync::watch;

#[derive(Clone)]
pub struct VpnRouter(watch::Receiver<Arc<Snapshot>>);
impl Running {
    pub fn vpn_router(&self) -> VpnRouter {
        VpnRouter(self.current.subscribe())
    }
}
impl VpnRouter {
    pub async fn changed(&mut self) {
        let _ = self.0.changed().await;
    }
    fn current(&self) -> Result<Arc<Snapshot>> {
        ensure!(self.0.has_changed().is_ok(), "proxy stopped");
        Ok(self.0.borrow().clone())
    }
    pub async fn udp(&self, host: &str, port: u16) -> Result<VpnDatagram> {
        let host = policy::normalize_host(host)?;
        VpnDatagram::open(self.current()?, &host, port).await
    }
    pub async fn ip(
        &self,
        source: IpAddr,
        dest: IpAddr,
        host: &str,
        protocol: u8,
    ) -> Result<IpFlow> {
        ensure!(
            source.is_ipv4() == dest.is_ipv4() && !matches!(protocol, 6 | 17),
            "invalid IP flow"
        );
        let s = self.current()?;
        let host = policy::normalize_host(host)?;
        let choices = s.policy.route(&host)?;
        let e = choices.first().context("missing exit")?;
        let echo = matches!((dest.is_ipv4(), protocol), (true, 1) | (false, 58));
        ensure!(
            e.kind == "wireguard" || (echo && e.kind == "direct"),
            "unsupported IP protocol for exit"
        );
        // Port 0 is only a placeholder for address lookup, never dialled.
        let targets = dns::resolve(&s, e, &host, 0).await?;
        let target = targets
            .iter()
            .map(|a| a.ip())
            .find(|ip| {
                ip.is_ipv4() == dest.is_ipv4()
                    && !ip.is_multicast()
                    && !ip.is_unspecified()
                    && (e.kind != "wireguard" || s.wg_config(e).is_ok_and(|c| c.allows(*ip)))
            })
            .context("no permitted IP")?;
        let inner = match e.kind.as_str() {
            "wireguard" => Transport::WireGuard(
                s.tunnel(e, (target, 0).into())
                    .await?
                    .raw(source, dest, target, protocol)
                    .await?,
            ),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            "direct" => Transport::Echo(Echo::new(source, dest, target).await?),
            _ => bail!("no applicable transport"),
        };
        Ok(IpFlow {
            inner,
            _snapshot: s,
        })
    }
}

pub struct IpFlow {
    inner: Transport,
    _snapshot: Arc<Snapshot>,
}
enum Transport {
    WireGuard(wgstack::RawFlow),
    #[cfg(any(target_os = "android", target_os = "linux"))]
    Echo(Echo),
}
impl IpFlow {
    pub async fn send(&self, data: &[u8]) -> Result<usize> {
        match &self.inner {
            Transport::WireGuard(t) => t.send(data).await,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            Transport::Echo(t) => t.send(data).await,
        }
    }
    pub async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        match &self.inner {
            Transport::WireGuard(t) => t.recv(buf).await,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            Transport::Echo(t) => t.recv(buf).await,
        }
    }
}

// Linux/Android ping sockets, not privileged raw sockets. The kernel assigns
// its own identifier; map replies back to the application's echo identifier.
#[cfg(any(target_os = "android", target_os = "linux"))]
struct Echo {
    socket: tokio::net::UdpSocket,
    source: IpAddr,
    dest: IpAddr,
    pending: std::sync::Mutex<std::collections::HashMap<u16, ([u8; 2], std::time::Instant)>>,
}
#[cfg(any(target_os = "android", target_os = "linux"))]
impl Echo {
    async fn new(source: IpAddr, dest: IpAddr, target: IpAddr) -> Result<Self> {
        use socket2::{Domain, Protocol, Socket, Type};
        let (family, proto) = if dest.is_ipv4() {
            (Domain::IPV4, Protocol::ICMPV4)
        } else {
            (Domain::IPV6, Protocol::ICMPV6)
        };
        let socket = Socket::new(family, Type::DGRAM, Some(proto))?;
        socket.set_nonblocking(true)?;
        let socket = tokio::net::UdpSocket::from_std(socket.into())?;
        socket.connect((target, 0)).await?;
        Ok(Self {
            socket,
            source,
            dest,
            pending: Default::default(),
        })
    }
    fn checksum(&self, data: &[u8]) -> u16 {
        let sum = |b: &[u8]| {
            b.chunks(2)
                .map(|p| u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)]) as u32)
                .sum::<u32>()
        };
        let mut total = sum(data);
        if let (IpAddr::V6(a), IpAddr::V6(b)) = (self.source, self.dest) {
            total += sum(&a.octets()) + sum(&b.octets()) + data.len() as u32 + 58;
        }
        while total > 65535 {
            total = (total >> 16) + (total & 65535)
        }
        !(total as u16)
    }
    async fn send(&self, data: &[u8]) -> Result<usize> {
        ensure!(
            (8..=65535).contains(&data.len())
                && data[0] == if self.dest.is_ipv4() { 8 } else { 128 }
                && data[1] == 0
                && self.checksum(data) == 0,
            "expected valid echo request"
        );
        let seq = u16::from_be_bytes([data[6], data[7]]);
        {
            let mut pending = self.pending.lock().unwrap();
            pending.retain(|_, (_, at)| at.elapsed().as_secs() < 15);
            ensure!(
                pending.len() < 128 && !pending.contains_key(&seq),
                "duplicate or busy echo flow"
            );
            pending.insert(seq, ([data[4], data[5]], std::time::Instant::now()));
        }
        Ok(self.socket.send(data).await?)
    }
    async fn recv(&self, buf: &mut [u8]) -> Result<usize> {
        loop {
            let n = self.socket.recv(buf).await?;
            if n < 8 || buf[0] != if self.dest.is_ipv4() { 0 } else { 129 } || buf[1] != 0 {
                continue;
            }
            let seq = u16::from_be_bytes([buf[6], buf[7]]);
            if let Some((id, at)) = self.pending.lock().unwrap().remove(&seq)
                && at.elapsed().as_secs() < 15
            {
                buf[4..6].copy_from_slice(&id);
                buf[2..4].fill(0);
                let sum = self.checksum(&buf[..n]);
                buf[2..4].copy_from_slice(&sum.to_be_bytes());
                return Ok(n);
            }
        }
    }
}
