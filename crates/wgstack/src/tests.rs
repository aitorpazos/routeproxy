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

// Independent fixture checksum, including an odd final octet.
fn echo(src: IpAddr, dst: IpAddr, reply: bool) -> Vec<u8> {
    let mut bytes = vec![if reply { 0 } else { 8 }, 0, 0, 0, 1, 2, 0, 3, 42];
    let mut data = Vec::new();
    if let (IpAddr::V6(a), IpAddr::V6(b)) = (src, dst) {
        bytes[0] = if reply { 129 } else { 128 };
        data.extend(a.octets());
        data.extend(b.octets());
        data.extend([0, 0, 0, 9, 0, 0, 0, 58]);
    }
    data.extend(&bytes);
    data.push(0);
    let sum = data.chunks_exact(2).fold(0u16, |sum, word| {
        let (sum, carry) = sum.overflowing_add(u16::from_be_bytes([word[0], word[1]]));
        sum + u16::from(carry)
    });
    bytes[2..4].copy_from_slice(&(!sum).to_be_bytes());
    bytes
}

#[tokio::test]
async fn encrypted_raw_dual_stack() -> Result<()> {
    let (a, b) = pair(|_| {}).await?;
    for (phone, alias, local, remote, icmp) in [
        ("192.0.2.3", "198.18.0.7", "10.1.0.2", "10.1.0.1", 1),
        ("fd12::3", "fd13::7", "fd00::2", "fd00::1", 58),
    ] {
        let (phone, alias, local, remote) = (
            phone.parse()?,
            alias.parse()?,
            local.parse()?,
            remote.parse()?,
        );
        let client = a.raw(phone, alias, remote, icmp).await?;
        let server = b.raw(remote, local, local, icmp).await?;
        let other = a.raw(phone, alias, remote, 253).await?;
        let peer = b.raw(remote, local, local, 253).await?;
        let mut buf = [0; 128];
        for i in 1..=2 {
            client.send(&echo(phone, alias, false)).await?;
            assert_eq!(other.send(&[i; 13]).await?, 13);
            let n = timeout(Duration::from_secs(3), server.recv(&mut buf)).await??;
            assert_eq!(&buf[..n], echo(local, remote, false));
            let n = timeout(Duration::from_secs(3), peer.recv(&mut buf)).await??;
            assert_eq!(&buf[..n], &[i; 13]);
            server.send(&echo(remote, local, true)).await?;
            peer.send(&[i; 17]).await?;
            let n = timeout(Duration::from_secs(3), other.recv(&mut buf)).await??;
            assert_eq!(&buf[..n], &[i; 17]);
            let n = timeout(Duration::from_secs(3), client.recv(&mut buf)).await??;
            assert_eq!(&buf[..n], echo(alias, phone, true));
        }
    }
    Ok(())
}

#[tokio::test]
async fn raw_policy_and_lifetime() -> Result<()> {
    let (a, _b) = pair(|_| {}).await?;
    let phone = "192.0.2.3".parse()?;
    let alias = "198.18.0.7".parse()?;
    let remote = "10.1.0.1".parse()?;
    for proto in [0, 6, 17, 43, 44, 51, 58, 59, 60, 135, 139, 140, 255] {
        assert!(a.raw(phone, alias, remote, proto).await.is_err());
    }
    for target in ["10.2.0.1", "fd00::1", "224.0.0.1"] {
        assert!(a.raw(phone, alias, target.parse()?, 253).await.is_err());
    }
    for proto in [1, 47, 50, 132, 253] {
        let flow = a.raw(phone, alias, remote, proto).await?;
        assert!(a.raw(phone, remote, remote, proto).await.is_err());
        assert!(flow.send(&[]).await.is_err());
        assert!(flow.send(&[0; 1380]).await.is_err());
    }
    let flow = a.raw(phone, remote, remote, 253).await?;
    drop(a);
    assert!(flow.send(b"closed").await.is_err());
    assert!(
        timeout(Duration::from_secs(1), flow.recv(&mut [0; 10]))
            .await?
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn encrypted_raw_rejects_malformed_and_uninvited() -> Result<()> {
    use tokio_smoltcp::smoltcp::wire::Ipv4Packet;

    let (a, b) = pair(|_| {}).await?;
    let local = "10.1.0.2".parse()?;
    let remote = "10.1.0.1".parse()?;
    let client = a.raw(local, remote, remote, 1).await?;
    let request = echo(local, remote, false);
    let mut buf = [0; 64];
    client.send(&request).await?;
    // An unsolicited request must not be answered automatically by smoltcp.
    let barrier = a.raw(local, remote, remote, 253).await?;
    let peer = b.raw(remote, local, local, 253).await?;
    barrier.send(b"ready").await?;
    timeout(Duration::from_secs(3), peer.recv(&mut buf)).await??;
    assert!(
        timeout(Duration::from_millis(100), client.recv(&mut buf))
            .await
            .is_err()
    );
    let server = b.raw(remote, local, local, 1).await?;
    // Inject at the private driver queue to exercise the authenticated RX path.
    for (offset, value) in [
        (0, 0x46), // options
        (6, 0x20), // more fragments
        (7, 1),    // non-initial fragment
        (8, 0),    // expired
        (9, 44),   // extension header
        (15, 3),   // unregistered source
        (19, 3),   // wrong local address
        (10, 1),   // bad IP checksum
        (22, 0),   // bad ICMP checksum
    ] {
        let mut bytes = vec![0x45, 0, 0, 29, 0, 0, 0, 0, 64, 1, 0, 0];
        bytes.extend([10, 1, 0, 2, 10, 1, 0, 1]);
        bytes.extend(&request);
        bytes[offset] = value;
        if offset != 10 {
            Ipv4Packet::new_unchecked(&mut bytes).fill_checksum();
        }
        a.outgoing.send(bytes).await?;
    }
    barrier.send(b"done").await?;
    timeout(Duration::from_secs(3), peer.recv(&mut buf)).await??;
    assert!(
        timeout(Duration::from_millis(100), server.recv(&mut buf))
            .await
            .is_err()
    );
    client.send(&request).await?;
    let n = timeout(Duration::from_secs(3), server.recv(&mut buf)).await??;
    assert_eq!(&buf[..n], request);
    Ok(())
}

#[tokio::test]
async fn encrypted_raw_opaque_protocols() -> Result<()> {
    let (a, b) = pair(|_| {}).await?;
    let local = "fd00::2".parse()?;
    let remote = "fd00::1".parse()?;
    for (proto, payload) in [
        (47, &[0, 0, 0x65, 0x58, 1, 2, 3, 4][..]),
        (50, &[0, 0, 1, 2, 0, 0, 0, 1, 5, 6, 7, 8]),
        (132, &[0, 1, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 6, 0, 0, 4]),
    ] {
        let client = a.raw(local, remote, remote, proto).await?;
        let server = b.raw(remote, local, local, proto).await?;
        assert!(client.send(&[0; 2]).await.is_err());
        client.send(payload).await?;
        let mut buf = [0; 64];
        let n = timeout(Duration::from_secs(3), server.recv(&mut buf)).await??;
        assert_eq!(&buf[..n], payload);
    }
    Ok(())
}
