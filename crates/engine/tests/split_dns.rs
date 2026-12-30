mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
const QUERY: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03git\x04home\x04test\0\0\x10\0\x01";
#[tokio::test]
async fn txt_nxdomain_reload_and_fail_closed() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(12), split()).await?
}
async fn split() -> Result<()> {
    let (cfg, [_, _, d, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let a = UdpSocket::bind("127.0.0.1:0").await?;
    let b = TcpListener::bind("127.0.0.1:0").await?;
    let mut run = engine::start(
        &cfg.replace("system", &format!("udp://{}", a.local_addr()?)),
        dir.path(),
    )
    .await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(("127.0.0.1", d)).await?;
    client.send(QUERY).await?;
    let mut buf = [0; 512];
    let (n, src) = a.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], QUERY);
    buf[2] = 0x81;
    buf[3] = 0x83;
    a.send_to(&buf[..n], src).await?;
    let mut resp = [0; 512];
    let m = client.recv(&mut resp).await?;
    assert_eq!(&resp[..m], &buf[..n]);
    run.reload(&cfg.replace("system", &format!("tcp://{}", b.local_addr()?)))
        .await?;
    let mut t = TcpStream::connect(("127.0.0.1", d)).await?;
    t.write_u16(n as u16).await?;
    t.write_all(QUERY).await?;
    let (mut server, _) = b.accept().await?;
    assert_eq!(server.read_u16().await? as usize, n);
    server.read_exact(&mut buf[..n]).await?;
    assert_eq!(&buf[..n], QUERY);
    buf[2] = 0x81;
    buf[3] = 0x80;
    server.write_u16(n as u16).await?;
    server.write_all(&buf[..n]).await?;
    assert_eq!(t.read_u16().await? as usize, n);
    t.read_exact(&mut resp[..n]).await?;
    assert_eq!(&resp[..n], &buf[..n]);
    drop(b);
    client.send(QUERY).await?;
    client.recv(&mut resp).await?;
    assert_eq!(resp[3] & 15, 2);
    run.stop().await;
    Ok(())
}
