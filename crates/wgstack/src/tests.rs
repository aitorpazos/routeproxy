use super::*;
use boringtun::x25519::{PublicKey, StaticSecret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

async fn pair(configure: impl FnOnce(&mut Config)) -> Result<(Tunnel, Tunnel)> {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Tunnel>();
    let a = UdpSocket::bind("127.0.0.1:0").await?;
    let b = UdpSocket::bind("127.0.0.1:0").await?;
    let psk = Some(rand::random());
    let config = |endpoint, v4: &str, v6: &str| Config {
        endpoint,
        private_key: rand::random(),
        public_key: [0; 32],
        preshared_key: psk,
        persistent_keepalive: Some(25),
        addresses: vec![v4.parse().unwrap(), v6.parse().unwrap()],
        allowed_ips: vec!["10.1.0.0/16".parse().unwrap(), "fd00::/64".parse().unwrap()],
        mtu: 1380,
    };
    let mut left = config(b.local_addr()?, "10.1.0.2", "fd00::2");
    let mut right = config(a.local_addr()?, "10.1.0.1", "fd00::1");
    left.public_key = PublicKey::from(&StaticSecret::from(right.private_key)).to_bytes();
    right.public_key = PublicKey::from(&StaticSecret::from(left.private_key)).to_bytes();
    configure(&mut right);
    Ok((
        Tunnel::start_on(left, a).await?,
        Tunnel::start_on(right, b).await?,
    ))
}

async fn exchange(message: &[u8]) -> Result<()> {
    let (a, b) = pair(|_| {}).await?;
    for target in ["10.1.0.1:53", "[fd00::1]:53"] {
        let target = target.parse::<SocketAddr>()?;
        let net = b.net(target)?;
        let server = net.udp_bind(target).await?;
        let client = a.udp(target).await?;
        let mut buf = [0; 64];
        assert_eq!(client.send(message).await?, message.len());
        let (n, src) = server.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], message);
        let other = net.udp_bind(SocketAddr::new(target.ip(), 54)).await?;
        other.send_to(&[1; 100], src).await?;
        server.send_to(b"response", src).await?;
        let n = client.recv(&mut buf).await?;
        assert_eq!(&buf[..n], b"response");
        assert!(client.send(&[0; 1380]).await.is_err());

        let mut listener = net.tcp_bind(target).await?;
        let (stream, accepted) = tokio::join!(a.connect(target), listener.accept());
        let mut stream = stream?;
        let (mut peer, _) = accepted?;
        stream.write_all(message).await?;
        peer.read_exact(&mut buf[..message.len()]).await?;
        assert_eq!(&buf[..message.len()], message);
        stream.shutdown().await?;
        assert_eq!(peer.read(&mut buf).await?, 0);
        peer.write_all(&[7; 4096]).await?;
        let mut reply = [0; 4096];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply, [7; 4096]);
    }
    Ok(())
}

#[tokio::test]
async fn encrypted_overlapping_dual_stack_exits() -> Result<()> {
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(exchange(b"home"), exchange(b"office"))
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn deny_outside_allowed_ips() -> Result<()> {
    let (a, _b) = pair(|_| {}).await?;
    for addr in ["10.2.0.1:53", "[fd01::1]:53"] {
        let target = addr.parse()?;
        assert!(a.udp(target).await.is_err());
        assert!(
            timeout(Duration::from_millis(100), a.connect(target))
                .await?
                .is_err()
        );
    }
    Ok(())
}

async fn expect_no_delivery((a, b): (Tunnel, Tunnel)) -> Result<()> {
    let target = "10.1.0.1:53".parse()?;
    let server = b.net(target)?.udp_bind(target).await?;
    let client = a.udp(target).await?;
    client.send(b"request").await?;
    assert!(
        timeout(Duration::from_millis(300), server.recv_from(&mut [0; 32]))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn wrong_key_cannot_deliver() -> Result<()> {
    expect_no_delivery(pair(|b| b.private_key = rand::random()).await?).await?;
    expect_no_delivery(pair(|b| b.preshared_key = None).await?).await
}

#[tokio::test]
async fn deny_authenticated_source_outside_allowed_ips() -> Result<()> {
    let tunnels = pair(|b| b.allowed_ips = vec!["10.1.0.1/32".parse().unwrap()]).await?;
    expect_no_delivery(tunnels).await
}

#[tokio::test]
async fn idle_keepalive_initiates_handshake() -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let _exit = Tunnel::start(Config {
        endpoint: socket.local_addr()?,
        private_key: rand::random(),
        public_key: PublicKey::from(&StaticSecret::from(rand::random::<[u8; 32]>())).to_bytes(),
        preshared_key: None,
        persistent_keepalive: Some(1),
        addresses: vec!["10.1.0.2".parse()?],
        allowed_ips: vec!["10.1.0.0/16".parse()?],
        mtu: 1380,
    })
    .await?;
    let mut wire = [0; 2048];
    let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut wire)).await??;
    assert!(matches!(
        Tunn::parse_incoming_packet(&wire[..n]),
        Ok(boringtun::noise::Packet::HandshakeInit(_))
    ));
    Ok(())
}

#[tokio::test]
async fn dropping_exit_wakes_sockets() -> Result<()> {
    let (a, b) = pair(|_| {}).await?;
    let target = "10.1.0.1:53".parse()?;
    let mut listener = b.net(target)?.tcp_bind(target).await?;
    let (stream, accepted) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(a.connect(target), async { Ok(listener.accept().await?) })
    })
    .await??;
    let mut stream = stream;
    let udp = a.udp(target).await?;
    let read = async { stream.read_u8().await };
    let receive = async { udp.recv(&mut [0; 32]).await };
    let (read, receive, ()) = timeout(Duration::from_secs(1), async {
        tokio::join!(read, receive, async {
            tokio::task::yield_now().await;
            drop(a);
        })
    })
    .await?;
    assert!(read.is_err() && receive.is_err());
    drop(accepted);
    Ok(())
}
