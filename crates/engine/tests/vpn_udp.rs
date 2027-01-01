mod common;

use anyhow::Result;
use std::{io::ErrorKind, net::SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Duration, timeout},
};

const DEADLINE: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(100);

#[tokio::test]
async fn direct_udp_accepts_only_the_selected_endpoint() -> Result<()> {
    timeout(DEADLINE, direct_udp("127.0.0.1:0", "127.0.0.1")).await?
}

#[tokio::test]
async fn direct_ipv6_udp_accepts_only_the_selected_endpoint_when_available() -> Result<()> {
    match UdpSocket::bind("[::1]:0").await {
        Ok(_) => timeout(DEADLINE, direct_udp("[::1]:0", "[::1]")).await?,
        Err(e)
            if matches!(
                e.kind(),
                ErrorKind::AddrNotAvailable | ErrorKind::Unsupported
            ) =>
        {
            println!("IPv6 loopback unavailable: {e}; direct IPv6 not exercised");
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

async fn direct_udp(bind: &str, host: &str) -> Result<()> {
    let (cfg, _) = common::profile();
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let router = run.vpn_router();
    let origin = UdpSocket::bind(bind).await?;
    let rogue = UdpSocket::bind(bind).await?;
    let flow = router.udp(host, origin.local_addr()?.port()).await?;
    let mut buf = [0; 32];
    assert_eq!(flow.send(b"ping").await?, 4);
    let (n, src) = origin.recv_from(&mut buf).await?;
    assert_eq!(&buf[..n], b"ping");
    rogue.send_to(b"spoof", src).await?;
    origin.send_to(b"pong", src).await?;
    let n = flow.recv(&mut buf).await?;
    assert_eq!(&buf[..n], b"pong");
    origin.send_to(b"oversized", src).await?;
    assert!(flow.recv(&mut buf[..1]).await.is_err());
    origin.send_to(b"next", src).await?;
    let n = flow.recv(&mut buf).await?;
    assert_eq!(&buf[..n], b"next");
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn socks_routes_dns_remotely_and_checks_relay_frames() -> Result<()> {
    timeout(DEADLINE, socks_udp()).await?
}

async fn socks_udp() -> Result<()> {
    let parent = TcpListener::bind("127.0.0.1:0").await?;
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let rogue = UdpSocket::bind("127.0.0.1:0").await?;
    let resolver = UdpSocket::bind("127.0.0.1:0").await?;
    let (cfg, _) = common::profile();
    let cfg = cfg
        .replace("unknown_ip=\"local\"", "unknown_ip=\"parent\"")
        .replace("system", &format!("udp://{}", resolver.local_addr()?))
        + &format!(
            r#"
[exits.parent]
kind="socks5"
address="{}"
dns="tcp://192.0.2.53:53"
[[rules]]
exact="fixture.invalid"
exit="parent"
"#,
            parent.local_addr()?
        );
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let router = run.vpn_router();
    let mut buf = [0; 128];

    for (host, encoded, accepted) in [
        (
            "Fixture.INVALID.",
            &b"\x03\x0ffixture.invalid"[..],
            &b"\x01\xc0\x00\x02\x01"[..],
        ),
        (
            "192.0.2.1",
            &b"\x01\xc0\x00\x02\x01"[..],
            &b"\x01\xc0\x00\x02\x01"[..],
        ),
        (
            "[2001:db8::1]",
            &b"\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01"[..],
            &b"\x04\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01"[..],
        ),
    ] {
        let (flow, mut control) = tokio::try_join!(
            router.udp(host, 443),
            associate(&parent, relay.local_addr()?)
        )?;
        assert_eq!(flow.send(b"ping").await?, 4);
        let (n, src) = relay.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], frame(encoded, 443, b"ping"));

        rogue
            .send_to(&frame(accepted, 443, b"wrong relay"), src)
            .await?;
        relay.send_to(b"\0\0\0\x04\x01", src).await?;
        relay.send_to(b"\0\0\0\x03\0\x01\xbbbad", src).await?;
        relay
            .send_to(&frame(accepted, 444, b"wrong port"), src)
            .await?;
        relay
            .send_to(&frame(b"\x03\x0cwrong.domain", 443, b"wrong name"), src)
            .await?;
        if !host.ends_with('.') {
            relay
                .send_to(&frame(b"\x01\xc0\x00\x02\x02", 443, b"wrong IP"), src)
                .await?;
        }
        let mut bad = frame(accepted, 443, b"reserved/fragment");
        bad[0] = 1;
        relay.send_to(&bad, src).await?;
        bad[0] = 0;
        bad[2] = 1;
        relay.send_to(&bad, src).await?;
        relay.send_to(&frame(accepted, 443, b"pong"), src).await?;
        let n = flow.recv(&mut buf).await?;
        assert_eq!(&buf[..n], b"pong");

        if host.ends_with('.') {
            relay
                .send_to(&frame(b"\x01\xc0\x00\x02\x02", 443, b"not pinned"), src)
                .await?;
            relay
                .send_to(&frame(encoded, 443, b"named reply"), src)
                .await?;
            let n = flow.recv(&mut buf).await?;
            assert_eq!(&buf[..n], b"named reply");
        }
        relay.send_to(&frame(accepted, 443, b""), src).await?;
        assert_eq!(flow.recv(&mut buf).await?, 0);
        if host.ends_with('.') {
            // Unexpected control data is terminal even before a TCP FIN.
            control.write_u8(42).await?;
            assert!(flow.recv(&mut buf).await.is_err());
        } else {
            let (received, closed) = tokio::join!(flow.recv(&mut buf), control.shutdown());
            closed?;
            assert!(received.is_err());
        }
        relay.send_to(&frame(accepted, 443, b"stale"), src).await?;
        assert!(flow.recv(&mut buf).await.is_err());
        assert!(flow.send(b"closed").await.is_err());
        assert!(timeout(QUIET, relay.recv_from(&mut buf)).await.is_err());
    }
    assert!(timeout(QUIET, resolver.recv_from(&mut buf)).await.is_err());
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn policy_denials_and_reserved_ports_never_open_a_datagram_path() -> Result<()> {
    timeout(DEADLINE, denials()).await?
}

async fn denials() -> Result<()> {
    let parent = TcpListener::bind("127.0.0.1:0").await?;
    let (cfg, _) = common::profile();
    let cfg = cfg.replace("unknown_ip=\"local\"", "unknown_ip=\"parent\"")
        + &format!(
            r#"
[exits.parent]
kind="socks5"
address="{}"
dns="tcp://192.0.2.53:53"
[exits.web]
kind="http"
address="{}"
dns="https://192.0.2.53/dns-query"
[exits.hidden]
kind="tor"
address="{}"
dns="remote"
[[rules]]
exact="fixture.onion"
exit="hidden"
[[rules]]
exact="unsupported.test"
exit="web"
[[rules]]
exact="blocked.test"
exit="deny"
"#,
            parent.local_addr()?,
            parent.local_addr()?,
            parent.local_addr()?
        );
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let router = run.vpn_router();
    for (host, port, message) in [
        ("127.0.0.1", 53, "protected UDP port"),
        ("127.0.0.1", 853, "protected UDP port"),
        ("127.0.0.1", 0, "invalid UDP port"),
        ("fixture.onion", 443, "no datagram capability"),
        ("unsupported.test", 443, "no datagram capability"),
        ("blocked.test", 443, "route denied"),
    ] {
        let error = router.udp(host, port).await.err().expect("route opened");
        assert!(error.to_string().contains(message), "{error:#}");
    }
    assert!(timeout(QUIET, parent.accept()).await.is_err());
    run.stop().await;
    Ok(())
}

#[tokio::test]
async fn bad_socks_relay_never_uses_configured_direct_fallback() -> Result<()> {
    timeout(DEADLINE, bad_relay()).await?
}

async fn bad_relay() -> Result<()> {
    let parent = TcpListener::bind("127.0.0.1:0").await?;
    let resolver = UdpSocket::bind("127.0.0.1:0").await?;
    let (cfg, _) = common::profile();
    let dir = tempfile::tempdir()?;
    let pac = dir.path().join("fallback.pac");
    std::fs::write(
        &pac,
        "function FindProxyForURL(url, host) { return \"SOCKS5 parent.test:1080; DIRECT\"; }",
    )?;
    let cfg = cfg.replace("system", &format!("udp://{}", resolver.local_addr()?))
        + &format!(
            r#"
dns_trust="lab"
[exits.parent]
kind="socks5"
address="{}"
dns="tcp://192.0.2.53:53"
dns_trust="lab"
[[pac.sources]]
path={}
direct="continue"
fallback_direct="local"
map={{ "SOCKS5 parent.test:1080" = "parent" }}
"#,
            parent.local_addr()?,
            toml::Value::String(pac.display().to_string())
        );
    let route = policy::Policy::load(&cfg).await?.route("fallback.test")?;
    assert_eq!(
        route.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
        ["parent", "local"]
    );
    let run = engine::start(&cfg, dir.path()).await?;
    let router = run.vpn_router();
    for (reply, expected) in [
        ([5, 0, 0, 1, 127, 0, 0, 2, 4, 56], "unexpected parent relay"),
        ([5, 0, 0, 1, 127, 0, 0, 1, 0, 0], "unexpected parent relay"),
        ([5, 7, 0, 1, 0, 0, 0, 0, 0, 0], "SOCKS parent rejected"),
    ] {
        let bad_parent = async {
            let mut control = negotiate(&parent).await?;
            control.write_all(&reply).await?;
            Ok::<_, anyhow::Error>(())
        };
        let (flow, responded) = tokio::join!(router.udp("fallback.test", 443), bad_parent);
        responded?;
        let error = flow.err().expect("fallback opened");
        assert!(error.to_string().contains(expected), "{error:#}");
    }
    assert!(
        timeout(QUIET, resolver.recv_from(&mut [0; 512]))
            .await
            .is_err()
    );
    run.stop().await;
    Ok(())
}

async fn associate(parent: &TcpListener, relay: SocketAddr) -> Result<TcpStream> {
    let mut control = negotiate(parent).await?;
    let mut reply = vec![5, 0, 0, 1, 0, 0, 0, 0];
    reply.extend(relay.port().to_be_bytes());
    control.write_all(&reply).await?;
    Ok(control)
}

async fn negotiate(parent: &TcpListener) -> Result<TcpStream> {
    let (mut control, _) = parent.accept().await?;
    let mut request = [0; 10];
    control.read_exact(&mut request[..3]).await?;
    assert_eq!(&request[..3], &[5, 1, 0]);
    control.write_all(&[5, 0]).await?;
    control.read_exact(&mut request).await?;
    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    Ok(control)
}

fn frame(address: &[u8], port: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, 0, 0];
    packet.extend(address);
    packet.extend(port.to_be_bytes());
    packet.extend(data);
    packet
}
