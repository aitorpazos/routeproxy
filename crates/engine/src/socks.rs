mod udp;
use crate::{HANDSHAKE, Snapshot, egress};
use anyhow::{Result, bail, ensure};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    time::timeout,
};
pub use udp::VpnDatagram;

async fn field(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let mut b = vec![0; r.read_u8().await? as usize];
    r.read_exact(&mut b).await?;
    Ok(b)
}
async fn addr(r: &mut (impl AsyncRead + Unpin)) -> Result<(String, u16)> {
    let h = match r.read_u8().await? {
        1 => Ipv4Addr::from(r.read_u32().await?).to_string(),
        4 => Ipv6Addr::from(r.read_u128().await?).to_string(),
        3 => egress::normalize(std::str::from_utf8(&field(r).await?)?)?,
        _ => bail!("bad address"),
    };
    Ok((h, r.read_u16().await?))
}
async fn handshake(t: &mut TcpStream, s: &Snapshot) -> Result<(u8, String, u16)> {
    ensure!(t.read_u8().await? == 5, "bad version");
    let methods = field(t).await?;
    let method = if s.auth.is_some() { 2 } else { 0 };
    if !methods.contains(&method) {
        t.write_all(&[5, 255]).await?;
        bail!("authentication required")
    }
    t.write_all(&[5, method]).await?;
    if let Some(a) = &s.auth {
        ensure!(t.read_u8().await? == 1, "bad auth");
        let ok = a.matches(&field(t).await?, &field(t).await?);
        t.write_all(&[1, (!ok) as u8]).await?;
        ensure!(ok, "authentication failed");
    }
    ensure!(t.read_u8().await? == 5, "bad request");
    let cmd = t.read_u8().await?;
    ensure!(t.read_u8().await? == 0, "bad reserved byte");
    let (h, p) = addr(t).await?;
    Ok((cmd, h, p))
}
pub(crate) async fn serve(mut t: TcpStream, s: Arc<Snapshot>) -> Result<()> {
    let (cmd, h, p) = timeout(HANDSHAKE, handshake(&mut t, &s)).await??;
    let mut reply = [5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if cmd == 3 {
        return udp::associate(t, s, h, p).await;
    }
    if cmd != 1 {
        reply[1] = 7;
        t.write_all(&reply).await?;
        bail!("unsupported command")
    }
    let Ok(Ok((mut out, _))) = timeout(HANDSHAKE, egress::connect(&s, &h, p, false)).await else {
        reply[1] = 5;
        t.write_all(&reply).await?;
        bail!("upstream unavailable")
    };
    t.write_all(&reply).await?;
    copy_bidirectional(&mut t, &mut out).await?;
    Ok(())
}
fn encode(b: &mut Vec<u8>, h: &str, p: u16) -> Result<()> {
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            b.push(1);
            b.extend(ip.octets())
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            b.push(4);
            b.extend(ip.octets())
        }
        Err(_) => {
            b.extend([3, h.len().try_into()?]);
            b.extend(h.as_bytes())
        }
    }
    b.extend(p.to_be_bytes());
    Ok(())
}
pub(crate) async fn upstream(t: &mut TcpStream, cmd: u8, h: &str, p: u16) -> Result<(String, u16)> {
    t.write_all(&[5, 1, 0]).await?;
    ensure!(t.read_u16().await? == 0x0500, "parent auth rejected");
    let mut b = vec![5, cmd, 0];
    encode(&mut b, h, p)?;
    t.write_all(&b).await?;
    ensure!(
        t.read_u16().await? == 0x0500 && t.read_u8().await? == 0,
        "SOCKS parent rejected"
    );
    addr(t).await
}
