mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Duration, timeout},
};

#[tokio::test]
async fn connect_buffers_early_data_and_preserves_name() -> Result<()> {
    timeout(Duration::from_secs(8), async {
        let parent = TcpListener::bind("127.0.0.1:0").await?;
        let (cfg, [_, h, _, _]) = common::profile();
        let cfg = cfg.replace("default=\"local\"", "default=\"parent\"")
            + &format!(
                r#"
[exits.parent]
kind="socks5"
address="{}"
dns="tcp://192.0.2.53:53"
"#,
                parent.local_addr()?
            );
        let dir = tempfile::tempdir()?;
        let run = engine::start(&cfg, dir.path()).await?;
        let mut t = TcpStream::connect(("127.0.0.1", h)).await?;
        t.write_all(b"CONNECT Hidden.test:443 HTTP/1.1\r\nHost: hidden.test:443\r\n\r\nhello")
            .await?;
        let (mut server, _) = parent.accept().await?;
        let mut buf = [0; 512];
        server.read_exact(&mut buf[..3]).await?;
        assert_eq!(&buf[..3], &[5, 1, 0]);
        server.write_all(&[5, 0]).await?;
        server.read_exact(&mut buf[..18]).await?;
        assert_eq!(&buf[..18], b"\x05\x01\0\x03\x0bhidden.test\x01\xbb");
        assert!(
            timeout(Duration::from_millis(50), t.read_u8())
                .await
                .is_err()
        );
        server.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(t.read_u8().await?)
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        server.read_exact(&mut buf[..5]).await?;
        assert_eq!(&buf[..5], b"hello");
        server.write_all(b"world").await?;
        t.read_exact(&mut buf[..5]).await?;
        assert_eq!(&buf[..5], b"world");
        run.stop().await;
        assert_eq!(t.read(&mut buf).await?, 0);
        Ok(())
    })
    .await?
}
