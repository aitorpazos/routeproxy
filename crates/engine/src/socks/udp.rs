use super::{addr, encode, upstream};
use crate::{HANDSHAKE, Snapshot, dns};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

// A control socket owns all of its flows. Connected UDP sockets restrict
// responses to the selected destination (or the authenticated parent relay).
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
    let mut buf = vec![0; 65535];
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
    control: Option<TcpStream>,
    header: Vec<u8>,
}
async fn open(s: &Snapshot, h: &str, p: u16) -> Result<Path> {
    let exits = s.policy.route(h)?;
    let e = exits.first().context("empty route")?;
    let mut header = vec![0, 0, 0];
    let (target, control) = match e.kind.as_str() {
        "wireguard" => {
            let cfg = s.wg_config(e)?;
            let target = dns::resolve(s, e, h, p)
                .await?
                .into_iter()
                .find(|a| cfg.allows(a.ip()))
                .context("no target inside WireGuard policy")?;
            encode(&mut header, &target.ip().to_string(), p)?;
            return Ok(Path {
                out: Out::Tunnel(s.wg_udp(e, target).await?),
                control: None,
                header,
            });
        }
        "direct" => {
            let target = *dns::resolve(s, e, h, p)
                .await?
                .first()
                .context("no target")?;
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
                relay.is_unspecified() || relay == ip,
                "unexpected parent relay"
            );
            encode(&mut header, h, p)?;
            (SocketAddr::new(ip, port), Some(parent))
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
        control,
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
    let Path {
        out,
        mut control,
        header,
    } = timeout(HANDSHAKE, open(&s, &h, p)).await??;
    let parent = control.is_some();
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => break,
            _ = async { if let Some(t) = &mut control { let _ = t.read_u8().await; } }, if parent => break,
            data = rx.recv() => {
                let Some(data) = data else { break };
                if parent {
                    let mut b = header.clone();
                    b.extend(data);
                    out.send(&b).await?;
                } else {
                    out.send(&data).await?;
                }
            }
            packet = out.recv(&mut buf) => {
                let n = packet?;
                if parent {
                    if n >= 7 && buf[..3] == [0, 0, 0] && addr(&mut &buf[3..n]).await.is_ok() {
                        socket.send_to(&buf[..n], src).await?;
                    }
                } else {
                    let mut b = header.clone();
                    b.extend(&buf[..n]);
                    socket.send_to(&b, src).await?;
                }
            }
        }
    }
    Ok(())
}
