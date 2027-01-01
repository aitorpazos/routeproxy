mod common;
use anyhow::Result;
#[tokio::test]
async fn non_tcp_never_bypasses_the_selected_exit() -> Result<()> {
    let (profile, _) = common::profile();
    let dir = tempfile::tempdir()?;
    let profile = profile
        + "\n[exits.parent]\nkind='http'\naddress='127.0.0.1:8089'\ndns='https://resolver.example/query'\n[[rules]]\ncidr='192.0.2.0/24'\nexit='parent'\n";
    let run = engine::start(&profile, dir.path()).await?;
    let router = run.vpn_router();
    let src = "10.87.0.2".parse()?;
    for (dst, num) in [
        ("192.0.2.1", 1),
        ("192.0.2.1", 47),
        ("198.51.100.1", 50),
        ("198.51.100.1", 6),
        ("198.51.100.1", 17),
    ] {
        assert!(router.ip(src, dst.parse()?, dst, num).await.is_err());
    }
    run.stop().await;
    assert!(router.udp("127.0.0.1", 9999).await.is_err());
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn echo_round_trip_restores_identifier() -> Result<()> {
    let (profile, _) = common::profile();
    let dir = tempfile::tempdir()?;
    let run = engine::start(&profile, dir.path()).await?;
    let dst = "127.0.0.1".parse()?;
    let flow = match run
        .vpn_router()
        .ip("10.87.0.2".parse()?, dst, "127.0.0.1", 1)
        .await
    {
        Ok(flow) => flow,
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let mut echo = [8, 0, 0, 0, 0x12, 0x34, 0, 7];
    assert!(flow.send(&echo).await.is_err());
    echo[2..4].copy_from_slice(&(!(0x0800u16 + 0x1234 + 7)).to_be_bytes());
    flow.send(&echo).await?;
    let mut reply = [0; 64];
    let n =
        tokio::time::timeout(std::time::Duration::from_secs(3), flow.recv(&mut reply)).await??;
    assert_eq!(n, 8);
    assert_eq!(&reply[..2], &[0, 0]);
    assert_eq!(&reply[4..8], &echo[4..]);
    assert_eq!(&reply[2..4], &(!(0x1234u16 + 7)).to_be_bytes());
    run.stop().await;
    Ok(())
}
