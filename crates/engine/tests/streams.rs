mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[tokio::test]
async fn socks_half_close_reload_and_stop() -> Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(8), exercise()).await?
}
async fn exercise() -> Result<()> {
    let (cfg, [s, _, _, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let mut run = engine::start(&cfg, dir.path()).await?;
    assert!(run.reload("invalid").await.is_err());
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let mut client = TcpStream::connect(("127.0.0.1", s)).await?;
    client
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1])
        .await?;
    client.write_u16(backend.local_addr()?.port()).await?;
    let mut reply = [0; 12];
    client.read_exact(&mut reply).await?;
    assert_eq!(&reply[..5], &[5, 0, 5, 0, 0]);
    let (mut origin, _) = backend.accept().await?;
    run.reload(&cfg.replace("unknown_ip=\"local\"", "unknown_ip=\"deny\""))
        .await?;
    assert!(run.stats().contains("generation=2"));
    let mut denied = TcpStream::connect(("127.0.0.1", s)).await?;
    denied
        .write_all(&[5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1])
        .await?;
    denied.write_u16(backend.local_addr()?.port()).await?;
    denied.read_exact(&mut reply).await?;
    assert_ne!(reply[3], 0);
    client.shutdown().await?;
    assert_eq!(origin.read(&mut reply).await?, 0);
    origin.write_u8(42).await?;
    assert_eq!(client.read_u8().await?, 42);
    run.stop().await;
    let _again = TcpListener::bind(("127.0.0.1", s)).await?;
    Ok(())
}

#[tokio::test]
async fn auth_no_downgrade_and_bind_rejected() -> Result<()> {
    let (cfg, [s, _, _, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let cfg = cfg + "\n[auth]\nusername='a'\npassword='b'\n";
    let run = engine::start(&cfg, dir.path()).await?;
    let mut client = TcpStream::connect(("127.0.0.1", s)).await?;
    client.write_all(&[5, 1, 0]).await?;
    assert_eq!(client.read_u16().await?, 0x05ff);
    for pass in [b'x', b'b'] {
        let mut client = TcpStream::connect(("127.0.0.1", s)).await?;
        client.write_all(&[5, 2, 0, 2, 1, 1, b'a', 1, pass]).await?;
        assert_eq!(client.read_u16().await?, 0x0502);
        assert_eq!(
            client.read_u16().await?,
            if pass == b'b' { 0x0100 } else { 0x0101 }
        );
        if pass == b'b' {
            client.write_all(&[5, 2, 0, 1, 127, 0, 0, 1, 0, 80]).await?;
            assert_eq!(client.read_u16().await?, 0x0507);
        }
    }
    run.stop().await;
    Ok(())
}
