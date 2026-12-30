use crate::{HANDSHAKE, Snapshot, egress};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{
    HeaderMap, Method, Request, Response,
    body::{Bytes, Incoming},
    header::*,
    http::uri::Authority,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    hash::{DefaultHasher, Hash, Hasher},
    sync::{Arc, Mutex},
};
use tokio::{
    io::{AsyncWriteExt, copy_bidirectional},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
type Reply = Response<UnsyncBoxBody<Bytes, hyper::Error>>;
#[derive(Default)]
struct Session {
    tunnel: Mutex<Option<egress::Pipe>>,
    drivers: Mutex<JoinSet<Result<(), hyper::Error>>>,
}
fn reply(status: u16, text: String) -> Reply {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from(text))
                .map_err(|e| match e {})
                .boxed_unsync(),
        )
        .unwrap()
}
fn clean(h: &mut HeaderMap) -> Result<()> {
    let mut remove = Vec::new();
    for value in h.get_all(CONNECTION) {
        for key in value.to_str()?.split(',') {
            remove.push(HeaderName::from_bytes(key.trim().as_bytes())?);
        }
    }
    for key in remove {
        h.remove(key);
    }
    for key in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        h.remove(key);
    }
    Ok(())
}
fn destination(a: &Authority, default: u16) -> Result<(String, u16)> {
    ensure!(!a.as_str().contains('@'), "userinfo");
    let host = egress::normalize(a.host())?;
    let suffix = &a.as_str()[a.host().len()..];
    let port = if suffix.is_empty() {
        default
    } else {
        suffix.strip_prefix(':').context("invalid port")?.parse()?
    };
    ensure!(port > 0, "missing port");
    Ok((host, port))
}
fn authorized(s: &Snapshot, h: &HeaderMap) -> bool {
    let Some(a) = &s.auth else { return true };
    let Some((scheme, token)) = h
        .get(PROXY_AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
    else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("basic") || h.get_all(PROXY_AUTHORIZATION).iter().count() != 1 {
        return false;
    }
    let Ok(bytes) = STANDARD.decode(token) else {
        return false;
    };
    let Some(i) = bytes.iter().position(|&b| b == b':') else {
        return false;
    };
    a.matches(&bytes[..i], &bytes[i + 1..])
}
async fn dispatch(
    mut req: Request<Incoming>,
    s: &Snapshot,
    pac: bool,
    session: &Session,
) -> Result<Reply> {
    if pac {
        if req.method() != Method::GET || req.uri().path() != "/proxy.pac" {
            return Ok(reply(404, String::new()));
        }
        let body = s.policy.pac();
        let mut hash = DefaultHasher::new();
        body.hash(&mut hash);
        let tag = format!("\"{:016x}\"", hash.finish());
        let mut r = if req.headers().get(IF_NONE_MATCH).is_some_and(|v| v == &tag) {
            reply(304, String::new())
        } else {
            reply(200, body)
        };
        r.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-ns-proxy-autoconfig"),
        );
        r.headers_mut().insert(ETAG, tag.parse()?);
        r.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60, must-revalidate"),
        );
        return Ok(r);
    }
    if !authorized(s, req.headers()) {
        let mut r = reply(407, String::new());
        r.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"RouteProxy\""),
        );
        return Ok(r);
    }
    let tunnel = req.method() == Method::CONNECT;
    ensure!(
        if tunnel {
            req.uri().scheme().is_none()
                && req.uri().path_and_query().is_none()
                && !req.headers().contains_key(TRANSFER_ENCODING)
                && !req.headers().contains_key(CONTENT_LENGTH)
        } else {
            req.uri().scheme_str() == Some("http")
        },
        "invalid target"
    );
    let (host, port) = destination(
        req.uri().authority().context("missing authority")?,
        if tunnel { 0 } else { 80 },
    )?;
    ensure!(
        req.headers().get_all(HOST).iter().count() == 1,
        "missing host"
    );
    let header = req.headers()[HOST].to_str()?.parse::<Authority>()?;
    ensure!(
        destination(&header, if tunnel { port } else { 80 })? == (host.clone(), port),
        "Host mismatch"
    );
    clean(req.headers_mut())?;
    let Ok(Ok((stream, absolute))) =
        timeout(HANDSHAKE, egress::connect(s, &host, port, !tunnel)).await
    else {
        return Ok(reply(502, String::new()));
    };
    if tunnel {
        *session.tunnel.lock().unwrap() = Some(stream);
        return Ok(reply(200, String::new()));
    }
    let authority = if port == 80 && !host.contains(':') {
        host
    } else {
        egress::authority(&host, port)
    };
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    *req.uri_mut() = if absolute {
        format!("http://{authority}{path}").parse()?
    } else {
        path.parse()?
    };
    req.headers_mut().insert(HOST, authority.parse()?);
    req.headers_mut()
        .insert(CONNECTION, HeaderValue::from_static("close"));
    let (mut tx, driver) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
    session.drivers.lock().unwrap().spawn(driver);
    let Ok(Ok(mut r)) = timeout(HANDSHAKE, tx.send_request(req)).await else {
        return Ok(reply(502, String::new()));
    };
    clean(r.headers_mut())?;
    Ok(r.map(BodyExt::boxed_unsync))
}
pub(crate) async fn serve(t: TcpStream, s: Arc<Snapshot>, pac: bool) -> Result<()> {
    let state = Session::default();
    let service = service_fn(|req| async {
        Ok::<_, Infallible>(
            dispatch(req, &s, pac, &state)
                .await
                .unwrap_or_else(|_| reply(400, String::new())),
        )
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .timer(TokioTimer::new())
        .header_read_timeout(HANDSHAKE)
        .max_buf_size(65536)
        .serve_connection(TokioIo::new(t), service);
    let parts = conn.without_shutdown().await?;
    let tunnel = state.tunnel.lock().unwrap().take();
    if let Some(mut out) = tunnel {
        let mut client = parts.io.into_inner();
        out.write_all(&parts.read_buf).await?;
        copy_bidirectional(&mut client, &mut out).await?;
    }
    Ok(())
}
