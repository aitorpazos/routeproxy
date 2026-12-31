use crate::Snapshot;
use anyhow::{Context, Result, bail, ensure};
use policy::Exit;
pub(crate) use policy::normalize_host as normalize;
use std::net::SocketAddr;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub(crate) trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
pub(crate) type Pipe = Box<dyn Transport>;

pub(crate) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
pub(crate) async fn connect(
    s: &Snapshot,
    host: &str,
    port: u16,
    forward: bool,
) -> Result<(Pipe, bool)> {
    ensure!(port != 0, "invalid port");
    let routes = s.policy.route(host)?;
    for e in routes {
        let absolute = forward && e.kind == "http";
        let attempt = async {
            #[cfg(target_os = "android")]
            if e.kind == "android_vpn" {
                let mut targets = crate::dns::resolve(s, &e, host, port).await?;
                for target in targets.drain(..) {
                    if let Ok(stream) =
                        crate::companion::connect(&target.ip().to_string(), target.port()).await
                    {
                        return Ok(Box::new(stream) as Pipe);
                    }
                }
                bail!("no reachable VPN address")
            }
            if e.kind == "wireguard" {
                return s.wg_connect(&e, host, port).await;
            }
            if e.kind == "direct" {
                let targets = crate::dns::resolve(s, &e, host, port).await?;
                return Ok(Box::new(TcpStream::connect(&targets[..]).await?) as Pipe);
            }
            dial(s, &e, host, port, absolute).await
        };
        if let Ok(Ok(stream)) = timeout(std::time::Duration::from_secs(8), attempt).await {
            return Ok((stream, absolute));
        }
    }
    bail!("connection failed")
}
pub(crate) async fn dial(
    s: &Snapshot,
    e: &Exit,
    host: &str,
    port: u16,
    absolute: bool,
) -> Result<Pipe> {
    ensure!(e.kind == "tor" || !policy::is_onion(host), "Tor required");
    match e.kind.as_str() {
        #[cfg(target_os = "android")]
        "android_vpn" => Ok(Box::new(crate::companion::connect(host, port).await?)),
        "wireguard" => s.wg_tcp(e, SocketAddr::new(host.parse()?, port)).await,
        "direct" => Ok(Box::new(TcpStream::connect((host, port)).await?)),
        "iroh" => Ok(Box::new(
            s.peer()
                .await?
                .connect(e.peer_id.as_deref().context("missing peer")?, host, port)
                .await?,
        )),
        "socks5" | "tor" | "http" => {
            let mut t = TcpStream::connect(e.address.as_deref().context("missing proxy")?).await?;
            if e.kind != "http" {
                crate::socks::upstream(&mut t, 1, host, port).await?;
            } else if !absolute {
                let a = authority(host, port);
                t.write_all(format!("CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n\r\n").as_bytes())
                    .await?;
                // Do not consume any early tunnel payload with the response header.
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    ensure!(buf.len() < 16384, "large CONNECT header");
                    buf.push(t.read_u8().await?);
                }
                let mut headers = [httparse::EMPTY_HEADER; 96];
                let mut r = httparse::Response::new(&mut headers);
                ensure!(
                    r.parse(&buf)?.is_complete() && matches!(r.code, Some(200..=299)),
                    "CONNECT rejected"
                );
            }
            Ok(Box::new(t))
        }
        _ => bail!("unsupported transport"),
    }
}
