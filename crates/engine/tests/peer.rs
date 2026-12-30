mod common;
use anyhow::{Context, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};

#[tokio::test]
async fn private_zone_through_paired_exit() -> Result<()> {
    timeout(Duration::from_secs(40), exercise()).await?
}
async fn exercise() -> Result<()> {
    let server = tempfile::tempdir()?;
    let client = tempfile::tempdir()?;
    let id = engine::peer_id(server.path())?;
    let allowed = engine::peer_id(client.path())?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    let resolver = TcpListener::bind("127.0.0.1:0").await?;
    let server_profile = format!(
        "[peer]\nenabled=true\n[[peer.clients]]\nid='{allowed}'\ncidrs=['127.0.0.1/32']\nports=[{port}]\nresolver='{}'",
        resolver.local_addr()?
    );
    let exit = peer::Peer::start(&server_profile, server.path()).await?;
    let (cfg, [_, h, d, _]) = common::profile();
    let cfg = cfg
        + &format!(
            r#"
[exits.home]
kind="iroh"
peer_id="{id}"
dns="peer"
[[rules]]
suffix="home.test"
exit="home"
[peer.direct]
"{id}"="127.0.0.1:{}"
"#,
            exit.local_addr()?.port()
        );
    let run = engine::start(&cfg, client.path()).await?;
    let query = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x03git\x04home\x04test\0\0\x01\0\x01";
    let fixture = tokio::spawn(serve_zone(resolver, query));
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(("127.0.0.1", d)).await?;
    udp.send(query).await?;
    let mut buf = [0; 512];
    let n = udp.recv(&mut buf).await?;
    assert!(buf[..n].ends_with(&[127, 0, 0, 1]));
    let mut browser = TcpStream::connect(("127.0.0.1", h)).await?;
    browser.write_all(format!("GET http://git.home.test:{port}/private HTTP/1.1\r\nHost: git.home.test:{port}\r\n\r\n").as_bytes()).await?;
    let deadline = Duration::from_secs(10);
    timeout(deadline, fixture)
        .await
        .context("exit resolver")???;
    let (mut remote, _) = timeout(deadline, origin.accept())
        .await
        .context("origin connect")??;
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(
            timeout(deadline, remote.read_u8())
                .await
                .context("request")??,
        );
    }
    assert!(request.starts_with(b"GET /private HTTP/1.1"));
    remote
        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await?;
    remote.shutdown().await?;
    let mut response = String::new();
    timeout(deadline, browser.read_to_string(&mut response))
        .await
        .context("browser response")??;
    assert!(response.ends_with("ok"));
    timeout(deadline, exit.stop()).await.context("exit stop")?;
    udp.send(query).await?;
    timeout(deadline, udp.recv(&mut buf))
        .await
        .context("offline DNS")??;
    assert_eq!(buf[3] & 15, 2);
    timeout(deadline, run.stop()).await.context("engine stop")?;
    Ok(())
}
async fn serve_zone(resolver: TcpListener, query: &[u8]) -> Result<()> {
    let mut answered = 0;
    while answered < 2 {
        let (mut s, _) = resolver.accept().await?;
        // Peer startup may probe the resolver before the first query.
        let length = match s.read_u16().await {
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => continue,
            result => result?,
        };
        let mut q = vec![0; length as usize];
        s.read_exact(&mut q).await?;
        assert_eq!(&q[12..], &query[12..]);
        q[2] = 0x81;
        q[3] = 0x80;
        q[7] = 1;
        q.extend_from_slice(b"\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\x7f\0\0\x01");
        s.write_u16(q.len() as u16).await?;
        s.write_all(&q).await?;
        answered += 1;
    }
    Ok(())
}
