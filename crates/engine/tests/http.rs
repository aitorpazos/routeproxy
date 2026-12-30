mod common;
use anyhow::Result;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

async fn request(port: u16, request: &str) -> Result<String> {
    let mut t = TcpStream::connect(("127.0.0.1", port)).await?;
    t.write_all(request.as_bytes()).await?;
    let mut resp = String::new();
    t.read_to_string(&mut resp).await?;
    Ok(resp)
}
#[tokio::test]
async fn parent_absolute_and_auth_isolation() -> Result<()> {
    let parent = TcpListener::bind("127.0.0.1:0").await?;
    let (cfg, [_, h, _, p]) = common::profile();
    let cfg = cfg.replace("default=\"local\"", "default=\"parent\"")
        + &format!(
            r#"
[exits.parent]
kind="http"
address="{}"
dns="https://resolver.test/dns-query"
[auth]
username="a"
password="b"
"#,
            parent.local_addr()?
        );
    let dir = tempfile::tempdir()?;
    let run = engine::start(&cfg, dir.path()).await?;
    let pac = request(p, "GET /proxy.pac HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
    assert!(pac.contains("FindProxyForURL"));
    assert!(pac.contains("application/x-ns-proxy-autoconfig"));
    let req = "GET http://Hidden.test/a?q=1 HTTP/1.1\r\nHost: hidden.test\r\nConnection: x-remove\r\nX-Remove: test\r\n";
    assert!(
        request(h, &format!("{req}\r\n"))
            .await?
            .starts_with("HTTP/1.1 407")
    );
    let server = tokio::spawn(async move {
        let (mut t, _) = parent.accept().await.unwrap();
        let mut b = [0; 4096];
        let n = t.read(&mut b).await.unwrap();
        let received = String::from_utf8_lossy(&b[..n]).to_ascii_lowercase();
        assert!(received.starts_with("get http://hidden.test/a?q=1 http/1.1"));
        assert!(!received.contains("proxy-authorization") && !received.contains("x-remove"));
        t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            .await
            .unwrap();
    });
    let res = request(h, &format!("{req}Proxy-Authorization: Basic YTpi\r\n\r\n")).await?;
    server.await?;
    assert!(res.ends_with("OK"));
    run.stop().await;
    Ok(())
}
