//! Datagram paths share the current engine snapshot, without a second proxy hop.
//! Handle non-TCP/UDP before ipstack: its generic v6 reply path hardcodes UDP.
use super::*;
use anyhow::Context as _;
use std::collections::HashMap;
use tokio::sync::{Mutex as AsyncMutex, mpsc};

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
struct Key {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
}
pub(super) struct Packet(Key, Vec<u8>);
fn checksum(b: &[u8]) -> u16 {
    let mut sum = b
        .chunks_exact(2)
        .map(|p| u16::from_be_bytes([p[0], p[1]]) as u32)
        .sum::<u32>();
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535)
    }
    !(sum as u16)
}
// Return true if consumed or deliberately discarded. No partial datagrams.
pub(super) fn intercept(b: &[u8], tx: &mpsc::Sender<Packet>) -> bool {
    let (src, dst, proto, offset): (IpAddr, IpAddr, u8, usize) = match b.first().map(|n| n >> 4) {
        Some(4)
            if b.len() >= 20
                && b[0] == 0x45
                && b[8] != 0
                && b[6] & !0x40 == 0
                && b[7] == 0
                && usize::from(u16::from_be_bytes([b[2], b[3]])) == b.len()
                && checksum(&b[..20]) == 0 =>
        {
            (
                Ipv4Addr::new(b[12], b[13], b[14], b[15]).into(),
                Ipv4Addr::new(b[16], b[17], b[18], b[19]).into(),
                b[9],
                20,
            )
        }
        Some(6)
            if b.len() >= 40
                && b[7] != 0
                && usize::from(u16::from_be_bytes([b[4], b[5]])) + 40 == b.len() =>
        {
            (
                Ipv6Addr::from(<[u8; 16]>::try_from(&b[8..24]).unwrap()).into(),
                Ipv6Addr::from(<[u8; 16]>::try_from(&b[24..40]).unwrap()).into(),
                b[6],
                40,
            )
        }
        _ => return true,
    };
    if !(src == IpAddr::V4(Ipv4Addr::new(10, 87, 0, 2))
        || src == IpAddr::V6(Ipv6Addr::new(0xfd96, 0x7270, 0x6f75, 0x7464, 0, 0, 0, 2)))
    {
        return true;
    }
    if matches!(proto, 6 | 17) {
        return false;
    }
    if !matches!(proto, 0 | 43 | 44 | 51 | 59 | 60 | 135 | 139 | 140 | 255)
        && !is_virtual_resolver(dst)
        && b.len() > offset
        && let Ok(slot) = tx.try_reserve()
    {
        slot.send(Packet(Key { src, dst, proto }, b[offset..].to_vec()));
    }
    true
}
impl Key {
    fn reply(self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut packet = match (self.dst, self.src) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                ensure!(payload.len() <= MTU - 20, "oversize packet");
                let mut h = vec![0; 20];
                h[0] = 0x45;
                h[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
                h[6] = 0x40;
                h[8] = 64;
                h[9] = self.proto;
                h[12..16].copy_from_slice(&from.octets());
                h[16..20].copy_from_slice(&to.octets());
                let sum = checksum(&h);
                h[10..12].copy_from_slice(&sum.to_be_bytes());
                h
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                ensure!(payload.len() <= MTU - 40, "oversize packet");
                let mut h = vec![0; 40];
                h[0] = 0x60;
                h[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
                h[6] = self.proto;
                h[7] = 64;
                h[8..24].copy_from_slice(&from.octets());
                h[24..40].copy_from_slice(&to.octets());
                h
            }
            _ => return Err(anyhow!("mixed address families")),
        };
        packet.extend_from_slice(payload);
        Ok(packet)
    }
}
fn host(ip: IpAddr, map: &dns::SharedMap) -> Result<String> {
    ensure!(!is_virtual_resolver(ip), "reserved address");
    if synthetic_address(ip) {
        map.as_ref()
            .and_then(|m| m.lock().ok()?.hostname(ip, Instant::now()))
            .context("unknown or expired virtual address")
    } else {
        Ok(ip.to_string())
    }
}
async fn router() -> Result<engine::VpnRouter> {
    // Do not lose a new flow just because the UI is sampling counters.
    // Bound the wait: shutdown may own the session and cancel this task.
    let slot = timeout(Duration::from_secs(2), crate::SESSION.lock()).await?;
    Ok(slot
        .as_ref()
        .and_then(|s| s.running.as_ref())
        .context("engine offline")?
        .vpn_router())
}

pub(super) async fn udp(
    mut stream: ipstack::IpStackUdpStream,
    map: dns::SharedMap,
    count: &Counters,
) -> Result<()> {
    let dest = stream.peer_addr();
    // Check TTL at admission, then pin this tuple. Mapping slots are never
    // reassigned, so a long-lived QUIC flow can outlast the DNS answer.
    let name = host(dest.ip(), &map)?;
    let mut router = router().await?;
    let path = timeout(IO_TIMEOUT, router.udp(&name, dest.port())).await??;
    count.udp.fetch_add(1, Relaxed);
    let mut tx = [0; MTU];
    let mut rx = [0; MTU];
    let limit = MTU - if dest.is_ipv4() { 28 } else { 48 };
    loop {
        tokio::select! {
            _=router.changed()=>return Ok(()),
            _=tokio::time::sleep(IO_TIMEOUT)=>return Ok(()),
            result=stream.read(&mut tx)=>{
                let n=match result{Err(e) if e.kind()==io::ErrorKind::TimedOut=>return Ok(()),other=>other?};
                ensure!(timeout(IO_TIMEOUT,path.send(&tx[..n])).await??==n,"short datagram");
            }
            result=path.recv(&mut rx)=>{
                let n=result?;ensure!(n<=limit,"oversize datagram");
                ensure!(timeout(IO_TIMEOUT,stream.write(&rx[..n])).await??==n,"short datagram reply");
            }
        }
    }
}

pub(super) struct Dispatch {
    writer: Arc<AsyncMutex<PacketFd>>,
    routes: HashMap<Key, mpsc::Sender<Vec<u8>>>,
}
impl Dispatch {
    pub fn new(writer: PacketFd) -> Self {
        Self {
            writer: Arc::new(AsyncMutex::new(writer)),
            routes: HashMap::new(),
        }
    }
    pub fn push(
        &mut self,
        Packet(key, data): Packet,
        jobs: &mut JoinSet<()>,
        map: &dns::SharedMap,
        count: &Arc<Counters>,
    ) -> bool {
        self.routes.retain(|_, tx| !tx.is_closed());
        if let Some(tx) = self.routes.get(&key) {
            return tx.try_send(data).is_ok();
        }
        if jobs.len() >= MAX_FLOWS || self.routes.len() >= 64 {
            return false;
        }
        let (tx, rx) = mpsc::channel(8);
        if tx.try_send(data).is_err() {
            return false;
        }
        self.routes.insert(key, tx);
        let writer = self.writer.clone();
        let count = count.clone();
        let map = map.clone();
        jobs.spawn(async move {
            if pump(key, rx, writer, map, &count).await.is_err() {
                count.blocked.fetch_add(1, Relaxed);
            }
        });
        true
    }
}
async fn pump(
    key: Key,
    mut rx: mpsc::Receiver<Vec<u8>>,
    writer: Arc<AsyncMutex<PacketFd>>,
    map: dns::SharedMap,
    count: &Counters,
) -> Result<()> {
    let name = host(key.dst, &map)?;
    let mut router = router().await?;
    let flow = timeout(IO_TIMEOUT, router.ip(key.src, key.dst, &name, key.proto)).await??;
    count.ip.fetch_add(1, Relaxed);
    let mut buf = [0; MTU];
    loop {
        tokio::select! {
            _=router.changed()=>return Ok(()),
            _=tokio::time::sleep(IO_TIMEOUT)=>return Ok(()),
            msg=rx.recv()=>{
                let Some(payload)=msg else{return Ok(())};
                ensure!(timeout(IO_TIMEOUT,flow.send(&payload)).await??==payload.len(),"short IP send");
            }
            result=flow.recv(&mut buf)=>{
                let n=result?;
                let reply=key.reply(&buf[..n])?;
                timeout(IO_TIMEOUT,async {writer.lock().await.write_all(&reply).await}).await??;
            }
        }
    }
}
