mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::{Duration, timeout},
};
const WIRE: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03git\x04home\x04test\0\0\x41\0\x01";

#[tokio::test]
async fn doh_connect_uses_remote_hostname_and_rejects_plaintext() -> Result<()> {
    timeout(Duration::from_secs(10), doh()).await?
}
async fn doh() -> Result<()> {
    let (cfg, [_, _, d, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let proxy = TcpListener::bind("127.0.0.1:0").await?;
    let cfg = cfg.replace("default=\"local\"", "default=\"web\"")
        + &format!(
            "\n[exits.web]\nkind='http'\naddress='{}'\ndns='https://private-resolver.test/dns-query'\n",
            proxy.local_addr()?
        );
    let run = engine::start(&cfg, dir.path()).await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(("127.0.0.1", d)).await?;
    client.send(WIRE).await?;
    let (mut t, _) = proxy.accept().await?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(t.read_u8().await?)
    }
    assert!(head.starts_with(b"CONNECT private-resolver.test:443 HTTP/1.1\r\n"));
    t.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
    assert_eq!(t.read_u8().await?, 22);
    t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await?;
    let mut b = [0; 512];
    client.recv(&mut b).await?;
    assert_eq!(b[3] & 15, 2);
    run.stop().await;
    Ok(())
}
#[tokio::test]
async fn truncated_udp_retries_same_resolver_tcp() -> Result<()> {
    timeout(Duration::from_secs(10), retry()).await?
}
async fn retry() -> Result<()> {
    let (cfg, [_, _, d, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let udp = UdpSocket::bind(tcp.local_addr()?).await?;
    let run = engine::start(
        &cfg.replace("system", &format!("udp://{}", tcp.local_addr()?)),
        dir.path(),
    )
    .await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(("127.0.0.1", d)).await?;
    client.send(WIRE).await?;
    let mut buf = [0; 512];
    let (n, src) = udp.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], WIRE);
    buf[2] = 0x83;
    udp.send_to(&buf[..n], src).await?;
    let (mut server, _) = tcp.accept().await?;
    assert_eq!(server.read_u16().await? as usize, n);
    server.read_exact(&mut buf[..n]).await?;
    assert_eq!(&buf[..n], WIRE);
    buf[2] = 0x81;
    buf[3] = 0x80;
    server.write_u16(n as u16).await?;
    server.write_all(&buf[..n]).await?;
    let mut resp = [0; 512];
    let m = client.recv(&mut resp).await?;
    assert_eq!(&buf[..n], &resp[..m]);
    run.stop().await;
    Ok(())
}
