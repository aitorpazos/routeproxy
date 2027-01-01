//! Payload-only unicast flows. The only network writer is the tunnel driver.
use super::{Tunnel, permits};
use anyhow::{Result, bail, ensure};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_smoltcp::smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpAddress, Ipv4Packet, Ipv6Packet};
use tokio_util::sync::CancellationToken;

const MAX_FLOWS: usize = 128;
const DEPTH: usize = 8;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct Key {
    pub local: IpAddr,
    remote: IpAddr,
    pub protocol: u8,
}

#[derive(Clone, Default)]
pub(super) struct Routes(Arc<Mutex<HashMap<Key, mpsc::Sender<Vec<u8>>>>>);

impl Routes {
    pub fn deliver(&self, key: Key, payload: &[u8]) {
        let Some(tx) = self.0.lock().unwrap().get(&key).cloned() else {
            return;
        };
        // Never block the WireGuard reactor and never queue malformed echoes.
        if let Ok(slot) = tx.try_reserve()
            && valid(key.remote, key.local, key.protocol, payload)
        {
            slot.send(payload.to_vec());
        }
    }
}

/// One exclusive (tunnel address, real target, IP protocol) subscription.
/// Keep it alive for all packets of that mapping. A second mapping, even via
/// another DNS alias, cannot be distinguished on the wire and is rejected.
/// Dropping the handle unregisters it and discards queued packets. As with UDP,
/// late network replies cannot be distinguished after tuple reuse.
pub struct RawFlow {
    key: Key,
    source: IpAddr,
    dest: IpAddr,
    mtu: usize,
    routes: Routes,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    closed: CancellationToken,
}

impl Drop for RawFlow {
    fn drop(&mut self) {
        self.routes.0.lock().unwrap().remove(&self.key);
    }
}

fn unicast(ip: IpAddr) -> bool {
    IpAddress::from(ip).is_unicast()
        && !ip.is_loopback()
        && match ip {
            IpAddr::V4(addr) => !matches!(addr.octets()[0], 0 | 240..=255),
            IpAddr::V6(addr) => addr.to_ipv4_mapped().is_none(),
        }
}

impl Tunnel {
    /// Register an authorized TUN source -> original destination (possibly a
    /// synthetic DNS address), resolved to `target` by the caller. All addresses
    /// must have the same family. Only the real target is checked against
    /// allowed_ips; the caller must enforce app/DNS policy before registering.
    ///
    /// Supports echo requests/replies, GRE, ESP, SCTP and opaque protocols that
    /// tolerate address translation. No IP options, fragments, extension chains,
    /// AH, TCP, UDP, DCCP, UDP-Lite or cross-family translation. No inner negotiation,
    /// decryption or rewriting of embedded addresses. At most 128 registrations
    /// per tunnel, each buffering eight packets; overflow drops new arrivals.
    pub async fn raw(
        &self,
        source: IpAddr,
        dest: IpAddr,
        target: IpAddr,
        protocol: u8,
    ) -> Result<RawFlow> {
        ensure!(!self.closed.is_cancelled(), "tunnel closed");
        ensure!(
            [source, dest, target]
                .into_iter()
                .all(|ip| unicast(ip) && ip.is_ipv4() == target.is_ipv4()),
            "invalid raw address or address family"
        );
        ensure!(permits(&self.allowed, target), "target outside allowed IPs");
        ensure!(
            match protocol {
                1 => target.is_ipv4(),
                58 => target.is_ipv6(),
                // DCCP and UDP-Lite also require pseudo-header translation.
                0 | 6 | 17 | 33 | 43 | 44 | 51 | 59 | 60 | 135 | 136 | 139 | 140 | 255 => false,
                _ => true,
            },
            "unsupported raw IP protocol"
        );
        let &(local, _) = self
            .nets
            .iter()
            .find(|(ip, _)| ip.is_ipv4() == target.is_ipv4())
            .ok_or_else(|| anyhow::anyhow!("no tunnel address for target family"))?;
        let key = Key {
            local,
            remote: target,
            protocol,
        };
        let mut routes = self.raw.0.lock().unwrap();
        ensure!(routes.len() < MAX_FLOWS, "raw flow limit reached");
        ensure!(!routes.contains_key(&key), "ambiguous raw flow");
        let (tx, rx) = mpsc::channel(DEPTH);
        routes.insert(key, tx);
        Ok(RawFlow {
            key,
            source,
            dest,
            mtu: self.mtu,
            routes: self.raw.clone(),
            outgoing: self.outgoing.clone(),
            incoming: AsyncMutex::new(rx),
            closed: self.closed.clone(),
        })
    }
}

impl RawFlow {
    /// Queue a complete IP payload (no IP header), with its original checksums.
    /// Success is local queue admission, not confirmation of remote delivery.
    pub async fn send(&self, payload: &[u8]) -> Result<usize> {
        let key = self.key;
        let header = if key.local.is_ipv4() { 20 } else { 40 };
        ensure!(payload.len() <= self.mtu - header, "raw packet exceeds MTU");
        ensure!(
            valid(self.source, self.dest, key.protocol, payload),
            "invalid raw payload"
        );
        let slot = tokio::select! {
            biased;
            _ = self.closed.cancelled() => bail!("tunnel closed"),
            slot = self.outgoing.reserve() => slot?,
        };
        let mut packet = vec![0; header + payload.len()];
        let len = packet.len() as u16;
        match (key.local, key.remote) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut ip = Ipv4Packet::new_unchecked(&mut packet[..]);
                ip.set_version(4);
                ip.set_header_len(20);
                ip.set_total_len(len);
                ip.set_dont_frag(true);
                ip.set_hop_limit(64);
                ip.set_next_header(key.protocol.into());
                ip.set_src_addr(src);
                ip.set_dst_addr(dst);
                ip.fill_checksum();
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut ip = Ipv6Packet::new_unchecked(&mut packet[..]);
                ip.set_version(6);
                ip.set_payload_len(payload.len() as u16);
                ip.set_hop_limit(64);
                ip.set_next_header(key.protocol.into());
                ip.set_src_addr(src);
                ip.set_dst_addr(dst);
            }
            _ => unreachable!(),
        }
        packet[header..].copy_from_slice(payload);
        translate(key.local, key.remote, key.protocol, &mut packet[header..]);
        slot.send(packet);
        Ok(payload.len())
    }

    /// Receive one complete payload translated to original destination -> TUN
    /// source. A short buffer discards the packet and returns an error.
    pub async fn recv(&self, out: &mut [u8]) -> Result<usize> {
        let mut rx = self.incoming.lock().await;
        let packet = tokio::select! {
            biased;
            _ = self.closed.cancelled() => bail!("tunnel closed"),
            packet = rx.recv() => packet.ok_or_else(|| anyhow::anyhow!("raw flow closed"))?,
        };
        let n = packet.len();
        ensure!(n <= out.len(), "short raw receive buffer");
        out[..n].copy_from_slice(&packet);
        translate(self.dest, self.source, self.key.protocol, &mut out[..n]);
        Ok(n)
    }
}

fn translate(src: IpAddr, dst: IpAddr, protocol: u8, data: &mut [u8]) {
    if let (IpAddr::V6(src), IpAddr::V6(dst), 58) = (src, dst, protocol) {
        Icmpv6Packet::new_unchecked(data).fill_checksum(&src, &dst);
    }
}

// Validate what we terminate or rewrite. Other protocol bodies are opaque:
// e.g. SCTP CRC and GRE checksum exclude the outer addresses, ESP is sealed.
fn valid(src: IpAddr, dst: IpAddr, protocol: u8, data: &[u8]) -> bool {
    match (src, dst, protocol) {
        (_, _, 1) => {
            matches!(data, [0 | 8, 0, _, _, _, _, _, _, ..])
                && Icmpv4Packet::new_unchecked(data).verify_checksum()
        }
        (IpAddr::V6(src), IpAddr::V6(dst), 58) => {
            matches!(data, [128 | 129, 0, _, _, _, _, _, _, ..])
                && Icmpv6Packet::new_unchecked(data).verify_checksum(&src, &dst)
        }
        (_, _, 47) => gre(data),
        // SPI + sequence number, followed by at least the two trailer octets.
        (_, _, 50) => data.len() >= 10 && data[..4] != [0; 4],
        (_, _, 132) => sctp(data),
        _ => !data.is_empty(),
    }
}

fn gre(data: &[u8]) -> bool {
    let &[flags, version, hi, lo, ..] = data else {
        return false;
    };
    match version {
        // GREv0: checksum, key and sequence each add one word. No source routing.
        0 if flags & !0xb0 == 0 => data.len() > 4 + 4 * flags.count_ones() as usize,
        // Enhanced GRE (PPTP): mandatory key, optional sequence and ACK.
        1 | 0x81 if [hi, lo] == [0x88, 0x0b] && matches!(flags, 0x20 | 0x30) => {
            let header = 8 + 4 * usize::from(flags == 0x30) + 4 * usize::from(version == 0x81);
            data.len() >= header
                && data.len() - header == usize::from(u16::from_be_bytes([data[4], data[5]]))
        }
        _ => false,
    }
}

fn sctp(data: &[u8]) -> bool {
    if data.len() < 16 || data[..2] == [0; 2] || data[2..4] == [0; 2] {
        return false;
    }
    let mut chunks = &data[12..];
    while let [_, _, hi, lo, ..] = chunks {
        let len = usize::from(u16::from_be_bytes([*hi, *lo]));
        if len < 4 || len.next_multiple_of(4) > chunks.len() {
            return false;
        }
        chunks = &chunks[len.next_multiple_of(4)..];
    }
    chunks.is_empty()
}

/// Only accept complete base headers, even for authenticated peers. Check
/// lengths before slicing and bind the actual header to WireGuard's source.
pub(super) fn parse(packet: &[u8], remote: IpAddr) -> Option<(Key, &[u8])> {
    let (local, protocol, payload) = match remote {
        IpAddr::V4(src) => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if packet[0] != 0x45
                || usize::from(ip.total_len()) != packet.len()
                || packet[6] & !0x40 != 0
                || packet[7] != 0
                || ip.src_addr() != src
                || ip.hop_limit() == 0
                || !ip.verify_checksum()
            {
                return None;
            }
            (ip.dst_addr().into(), ip.next_header().into(), &packet[20..])
        }
        IpAddr::V6(src) => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if ip.version() != 6
                || usize::from(ip.payload_len()) + 40 != packet.len()
                || ip.src_addr() != src
                || ip.hop_limit() == 0
            {
                return None;
            }
            (ip.dst_addr().into(), ip.next_header().into(), &packet[40..])
        }
    };
    Some((
        Key {
            local,
            remote,
            protocol,
        },
        payload,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_payload_headers() {
        let src = IpAddr::from([10, 1, 0, 1]);
        let dst = IpAddr::from([10, 1, 0, 2]);
        // Truncated GRE key, reserved ESP SPI, missing SCTP ports or short chunk.
        assert!(!valid(src, dst, 47, &[0x20, 0, 8, 0, 1]));
        assert!(!valid(src, dst, 50, &[0; 20]));
        assert!(!valid(src, dst, 132, &[0; 16]));
        let mut sctp = [0; 16];
        sctp[1] = 1;
        sctp[3] = 2;
        sctp[15] = 5;
        assert!(!valid(src, dst, 132, &sctp));
    }

    #[test]
    fn reject_truncated_and_inconsistent_headers() {
        for src in [IpAddr::from([10, 1, 0, 1]), IpAddr::from([1; 16])] {
            let mut packet = [0; 48];
            if src.is_ipv4() {
                packet[0] = 0x45;
                packet[3] = 48;
                packet[8] = 64;
                packet[9] = 253;
                packet[12..16].copy_from_slice(&[10, 1, 0, 1]);
                Ipv4Packet::new_unchecked(&mut packet[..]).fill_checksum();
            } else {
                packet[0] = 0x60;
                packet[5] = 8;
                packet[6] = 253;
                packet[7] = 64;
                packet[8..24].fill(1);
            }
            assert!(parse(&packet, src).is_some());
            for n in 0..packet.len() {
                assert!(parse(&packet[..n], src).is_none());
            }
            assert!(parse(&[&packet[..], &[0]].concat(), src).is_none());
        }
    }
}
