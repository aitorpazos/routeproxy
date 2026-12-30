use anyhow::Result;
use peer::{Peer, peer_id};
use tempfile::tempdir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::{Duration, timeout},
};

#[cfg(unix)]
#[test]
fn reject_exposed_identity() -> Result<()> {
    use std::{fs, os::unix::fs::PermissionsExt};
    let dir = tempdir()?;
    peer_id(dir.path())?;
    let path = dir.path().join("peer.key");
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o077, 0);
    fs::set_permissions(path, fs::Permissions::from_mode(0o640))?;
    assert!(peer_id(dir.path()).is_err());
    Ok(())
}

#[tokio::test]
async fn deny_by_default() -> Result<()> {
    let dir = tempdir()?;
    for config in [
        "[peer]\nenabled=true",
        "[peer]\nenabled=true\n[[peer.clients]]\nid='bad'\ncidrs=[]\nports=[]",
    ] {
        assert!(Peer::start(config, dir.path()).await.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn private_tcp_and_dns() -> Result<()> {
    let server = tempdir()?;
    let client = tempdir()?;
    let stranger = tempdir()?;
    let id = peer_id(server.path())?;
    let allowed = peer_id(client.path())?;
    assert_eq!(id, peer_id(server.path())?);
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let port = origin.local_addr()?.port();
    let resolver = TcpListener::bind("127.0.0.1:0").await?;
    let config = format!(
        "[peer]\nenabled=true\n[[peer.clients]]\nid='{allowed}'\ncidrs=['127.0.0.1/32']\nports=[{port}]\nresolver='{}'",
        resolver.local_addr()?
    );
    let exit = Peer::start(&config, server.path()).await?;
    let (probe, _) = timeout(Duration::from_secs(2), resolver.accept()).await??;
    let route = format!(
        "[peer.direct]\n'{id}'='127.0.0.1:{}'",
        exit.local_addr()?.port()
    );
    let phone = Peer::start(&route, client.path()).await?;
    let other = Peer::start(&route, stranger.path()).await?;
    let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03git\x04home\x04test\x00\x00\x01\x00\x01";
    assert!(other.dns(&id, q).await.is_err());
    assert!(other.connect(&id, "127.0.0.1", port).await.is_err());
    assert!(phone.connect(&id, "127.0.0.2", port).await.is_err());
    assert!(
        phone
            .connect(&id, "127.0.0.1", resolver.local_addr()?.port())
            .await
            .is_err()
    );
    let mut answer = q.to_vec();
    answer[2] = 0x81;
    answer[3] = 0x80;
    answer[7] = 1;
    answer.extend_from_slice(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01");
    let reply = answer.clone();
    let dns = tokio::spawn(async move {
        let mut initial = Some(probe);
        for index in 0..4 {
            let mut s = match initial.take() {
                Some(s) => s,
                None => resolver.accept().await?.0,
            };
            let mut query = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut query).await?;
            assert_eq!(&query[12..27], &q[12..27]);
            let mut response = reply.clone();
            if index == 2 {
                *response.last_mut().unwrap() = 2;
            } else if index == 3 {
                assert_eq!(query[28], 28);
                response.truncate(query.len());
                response[7] = 0;
                response[28] = 28;
            }
            response[..2].copy_from_slice(&query[..2]);
            s.write_u16(response.len() as u16).await?;
            s.write_all(&response).await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    assert_eq!(phone.dns(&id, q).await?, answer);
    let mut tunnel = phone.connect(&id, "git.home.test", port).await?;
    let (mut tcp, _) = origin.accept().await?;
    tunnel.write_all(b"request").await?;
    tunnel.shutdown().await?;
    let mut buf = Vec::new();
    tcp.read_to_end(&mut buf).await?;
    assert_eq!(buf, b"request");
    tcp.write_all(b"ok").await?;
    tcp.shutdown().await?;
    buf.clear();
    tunnel.read_to_end(&mut buf).await?;
    assert_eq!(buf, b"ok");
    assert!(phone.connect(&id, "git.home.test", port).await.is_err());
    dns.await??;
    exit.stop().await;
    phone.stop().await;
    other.stop().await;
    Ok(())
}
