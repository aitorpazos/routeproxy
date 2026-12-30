mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::{Duration, timeout},
};
#[tokio::test]
async fn relay_bound_to_tcp_session() -> Result<()> {
    timeout(Duration::from_secs(8), exercise(None)).await?
}

#[tokio::test]
async fn datagrams_follow_the_socks_parent() -> Result<()> {
    let (cfg, [port, _, _, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let parent = engine::start(&cfg, dir.path()).await?;
    timeout(Duration::from_secs(8), exercise(Some(port))).await??;
    assert!(parent.stats().contains("requests=1 "));
    parent.stop().await;
    Ok(())
}

async fn exercise(parent: Option<u16>) -> Result<()> {
    let (cfg, [s, _, _, _]) = common::profile();
    let cfg = match parent {
        Some(port) => {
            cfg.replace("unknown_ip=\"local\"", "unknown_ip=\"parent\"")
                + &format!(
                    "\n[exits.parent]\nkind='socks5'\naddress='127.0.0.1:{port}'\ndns='tcp://192.0.2.53:53'\n"
                )
        }
        None => cfg,
    };
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let mut control = TcpStream::connect(("127.0.0.1", s)).await?;
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut reply = [0; 12];
    control.read_exact(&mut reply).await?;
    assert_eq!(&reply[..6], &[5, 0, 5, 0, 0, 1]);
    let port = u16::from_be_bytes([reply[10], reply[11]]);
    let origin = UdpSocket::bind("127.0.0.1:0").await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(("127.0.0.1", port)).await?;
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend(origin.local_addr()?.port().to_be_bytes());
    packet.extend(b"hello");
    client.send(&packet).await?;
    let mut b = [0; 64];
    let (n, src) = origin.recv_from(&mut b).await?;
    assert_eq!(&b[..n], b"hello");
    origin.send_to(&b[..n], src).await?;
    let n = client.recv(&mut b).await?;
    assert_eq!(&b[..n], packet);
    drop(control);
    run.stop().await;
    let _again = UdpSocket::bind(("127.0.0.1", port)).await?;
    Ok(())
}
