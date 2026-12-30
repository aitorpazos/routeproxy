use anyhow::Result;
use iroh_relay::server::{RelayConfig, RelayUrls, Server, ServerConfig};
use peer::{Peer, peer_id};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, timeout},
};

#[tokio::test]
async fn relay_only_and_revocation() -> Result<()> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let url = format!("http://{}", listener.local_addr()?);
    let mut relay = RelayConfig::from_http_listener(listener)?;
    relay.relay_urls = Some(RelayUrls::new([url.parse()?])?);
    let mut cfg = ServerConfig::default();
    cfg.relay = Some(relay);
    let _relay = Server::spawn(cfg).await?;
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let dns = TcpListener::bind("127.0.0.1:0").await?;
    let resolver = dns.local_addr()?;
    let port = origin.local_addr()?.port();
    let server = tempdir()?;
    let client = tempdir()?;
    let revoked = tempdir()?;
    let id = peer_id(server.path())?;
    let profile = format!("[peer]\nrelay_only=true\nrelay='{url}'");
    let allow = |key: String| {
        format!(
            "{profile}\nenabled=true\n[[peer.clients]]\nid='{key}'\ncidrs=['127.0.0.1/32']\nports=[{port}]\nresolver='{resolver}'"
        )
    };
    let exit = Peer::start(&allow(peer_id(client.path())?), server.path()).await?;
    let phone = Peer::start(&profile, client.path()).await?;
    assert!(exit.local_addr().is_err() && phone.local_addr().is_err());
    let mut stream = phone.connect(&id, "127.0.0.1", port).await?;
    let (mut socket, _) = origin.accept().await?;
    socket.write_u8(42).await?;
    assert_eq!(stream.read_u8().await?, 42);
    exit.stop().await;
    assert!(
        timeout(Duration::from_secs(3), stream.read_u8())
            .await?
            .is_err()
    );
    let replacement = Peer::start(&allow(peer_id(revoked.path())?), server.path()).await?;
    assert!(phone.connect(&id, "127.0.0.1", port).await.is_err());
    let paired = Peer::start(&profile, revoked.path()).await?;
    let mut stream = paired.connect(&id, "127.0.0.1", port).await?;
    let (mut socket, _) = origin.accept().await?;
    stream.write_u8(43).await?;
    assert_eq!(socket.read_u8().await?, 43);
    replacement.stop().await;
    phone.stop().await;
    paired.stop().await;
    Ok(())
}
