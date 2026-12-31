mod common;
use anyhow::Result;
use hickory_proto::{
    op::{Message, Query, ResponseCode},
    rr::{Name, RecordType},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};

#[tokio::test]
async fn only_tor_receives_connect_and_no_resolver_receives_questions() -> Result<()> {
    timeout(Duration::from_secs(8), exercise()).await?
}

async fn exercise() -> Result<()> {
    let tor = TcpListener::bind("127.0.0.1:0").await?;
    let resolver = UdpSocket::bind("127.0.0.1:0").await?;
    let (cfg, [s, h, d, _]) = common::profile();
    let cfg = cfg.replace("system", &format!("udp://{}", resolver.local_addr()?))
        + &format!(
            r#"
[exits.hidden]
kind="tor"
address="{}"
dns="remote"
[[rules]]
exact="fixture.onion"
exit="hidden"
[[rules]]
wildcard="*.private.test"
exit="hidden"
"#,
            tor.local_addr()?
        );
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let mut client = TcpStream::connect(("127.0.0.1", h)).await?;
    client
        .write_all(b"CONNECT Fixture.ONION.:443 HTTP/1.1\r\nHost: fixture.onion:443\r\n\r\nping")
        .await?;
    let (mut peer, _) = tor.accept().await?;
    let mut buf = [0; 512];
    peer.read_exact(&mut buf[..3]).await?;
    assert_eq!(&buf[..3], &[5, 1, 0]);
    peer.write_all(&[5, 0]).await?;
    peer.read_exact(&mut buf[..4]).await?;
    assert_eq!(&buf[..4], &[5, 1, 0, 3]);
    let n = usize::from(peer.read_u8().await?);
    peer.read_exact(&mut buf[..n]).await?;
    assert_eq!(&buf[..n], b"fixture.onion");
    assert_eq!(peer.read_u16().await?, 443);
    peer.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    peer.read_exact(&mut buf[..4]).await?;
    assert_eq!(&buf[..4], b"ping");

    let mut denied = TcpStream::connect(("127.0.0.1", h)).await?;
    denied
        .write_all(b"CONNECT other.onion:80 HTTP/1.1\r\nHost: other.onion:80\r\n\r\n")
        .await?;
    denied.read_exact(&mut buf[..12]).await?;
    assert_eq!(&buf[..12], b"HTTP/1.1 502");

    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    udp.connect(("127.0.0.1", d)).await?;
    let mut tcp = TcpStream::connect(("127.0.0.1", d)).await?;
    for name in [
        "OnIoN.",
        "_srv.Other.Onion.",
        "fixture.onion.",
        "x.private.test.",
    ] {
        let mut q = Message::new();
        q.set_id(73)
            .add_query(Query::query(Name::from_ascii(name)?, RecordType::AAAA));
        let wire = q.to_vec()?;
        udp.send(&wire).await?;
        let n = udp.recv(&mut buf).await?;
        let answer = Message::from_vec(&buf[..n])?;
        assert_eq!(answer.response_code(), ResponseCode::NXDomain);
        assert_eq!(answer.queries(), q.queries());
        assert_eq!(answer.id(), q.id());
        tcp.write_u16(wire.len().try_into()?).await?;
        tcp.write_all(&wire).await?;
        assert_eq!(usize::from(tcp.read_u16().await?), n);
        tcp.read_exact(&mut buf[..n]).await?;
        assert_eq!(Message::from_vec(&buf[..n])?, answer);
    }

    let mut control = TcpStream::connect(("127.0.0.1", s)).await?;
    control
        .write_all(&[5, 1, 0, 5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await?;
    control.read_exact(&mut buf[..12]).await?;
    assert_eq!(&buf[..6], &[5, 0, 5, 0, 0, 1]);
    let port = u16::from_be_bytes([buf[10], buf[11]]);
    udp.connect(("127.0.0.1", port)).await?;
    udp.send(b"\0\0\0\x03\x0dfixture.onion\x01\xbbdata").await?;
    // An onion resolver destination must not trigger the port-53 shortcut.
    let mut packet = b"\0\0\0\x03\x0dfixture.onion\0\x35".to_vec();
    let mut q = Message::new();
    q.add_query(Query::query(
        Name::from_ascii("normal.test.")?,
        RecordType::A,
    ));
    packet.extend(q.to_vec()?);
    udp.send(&packet).await?;
    let mut private = b"\0\0\0\x03\x0ex.private.test\0\x35".to_vec();
    private.extend(q.to_vec()?);
    udp.send(&private).await?;
    tokio::select! {
        result = resolver.recv_from(&mut buf) => panic!("DNS leak: {result:?}"),
        _ = tor.accept() => panic!("unexpected SOCKS request"),
        _ = tokio::time::sleep(Duration::from_millis(150)) => (),
    }
    run.stop().await;
    Ok(())
}
