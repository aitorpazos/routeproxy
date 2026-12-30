mod common;
use anyhow::Result;
use tokio::{
    net::UdpSocket,
    time::{Duration, sleep, timeout},
};
#[tokio::test]
async fn refreshes_feed_before_expiry() -> Result<()> {
    let (cfg, _) = common::profile();
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("rules.pac");
    std::fs::write(
        &path,
        "function FindProxyForURL(url, host) { return \"DIRECT\"; }",
    )?;
    let text = format!(
        "{cfg}\n[[pac.sources]]\npath={}\ndirect='through'\nmax_age_seconds=2\n",
        toml::Value::String(path.display().to_string())
    );
    let run = engine::start(&text, dir.path()).await?;
    sleep(Duration::from_millis(1700)).await;
    assert!(
        !run.stats().starts_with("generation=1 "),
        "feed not refreshed"
    );
    run.stop().await;
    Ok(())
}
#[tokio::test]
async fn service_labels_and_generation_cache() -> Result<()> {
    let (cfg, [_, _, d, _]) = common::profile();
    let dir = tempfile::tempdir()?;
    let resolver = UdpSocket::bind("127.0.0.1:0").await?;
    let cfg = cfg.replace("system", &format!("udp://{}", resolver.local_addr()?));
    let mut run = engine::start(&cfg, dir.path()).await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    client.connect(("127.0.0.1", d)).await?;
    let mut q =
        b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x04_sip\x04_tcp\x04home\x04test\0\0\x10\0\x01".to_vec();
    let mut buf = [0; 512];
    client.send(&q).await?;
    let (n, src) = timeout(Duration::from_secs(2), resolver.recv_from(&mut buf)).await??;
    let mut reply = buf[..n].to_vec();
    reply[2] = 0x81;
    reply[3] = 0x80;
    reply[7] = 1;
    reply.extend_from_slice(b"\xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x03\x02ok");
    resolver.send_to(&reply, src).await?;
    timeout(Duration::from_secs(1), client.recv(&mut buf)).await??;
    q[0] = 42;
    client.send(&q).await?;
    let m = timeout(Duration::from_secs(1), client.recv(&mut buf)).await??;
    assert_eq!(buf[0], 42);
    assert!(buf[..m].ends_with(b"ok"));
    assert!(
        timeout(Duration::from_millis(100), resolver.recv_from(&mut buf))
            .await
            .is_err()
    );
    run.reload(&cfg).await?;
    client.send(&q).await?;
    timeout(Duration::from_secs(1), resolver.recv_from(&mut buf)).await??;
    run.stop().await;
    Ok(())
}
