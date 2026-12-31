//! Preserve wire answers, including DNSSEC and unknown record types. Only synthetic
//! errors and truncation responses are re-encoded. No cross-route cache.
use crate::{HANDSHAKE, Snapshot, egress};
use anyhow::{Context, Result, bail, ensure};
use hickory_proto::{
    op::Query,
    op::{Message, MessageType, OpCode, ResponseCode},
    rr::{Name, RecordType},
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, Uri, body::Bytes};
use hyper_util::rt::TokioIo;
use policy::Exit;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, RootCertStore, pki_types::ServerName},
};

pub(crate) async fn tcp(mut t: TcpStream, s: Arc<Snapshot>) -> Result<()> {
    loop {
        let wire = timeout(HANDSHAKE, async {
            let mut b = vec![0; t.read_u16().await? as usize];
            t.read_exact(&mut b).await?;
            Ok::<_, std::io::Error>(b)
        })
        .await?;
        let b = match wire {
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            r => r?,
        };
        let result = answer(&s, &b, false).await?;
        timeout(HANDSHAKE, async {
            t.write_u16(result.len() as u16).await?;
            t.write_all(&result).await
        })
        .await??;
    }
}
pub(crate) async fn udp(
    socket: Arc<UdpSocket>,
    src: SocketAddr,
    s: Arc<Snapshot>,
    b: Vec<u8>,
) -> Result<()> {
    socket.send_to(&answer(&s, &b, true).await?, src).await?;
    Ok(())
}
fn question(b: &[u8]) -> Result<Message> {
    let m = Message::from_vec(b)?;
    ensure!(
        m.message_type() == MessageType::Query
            && m.op_code() == OpCode::Query
            && m.queries().len() == 1
            && m.answers().is_empty()
            && m.name_servers().is_empty(),
        "not a single DNS query"
    );
    Ok(m)
}
fn synthetic(q: &Message, code: ResponseCode, tc: bool) -> Result<Vec<u8>> {
    let mut r = Message::new();
    r.set_id(q.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(q.recursion_desired())
        .set_recursion_available(true)
        .set_response_code(code)
        .set_truncated(tc)
        .add_query(q.queries()[0].clone());
    if let Some(edns) = q.extensions() {
        let mut opt = hickory_proto::op::Edns::new();
        opt.set_max_payload(edns.max_payload().clamp(512, 4096));
        r.set_edns(opt);
    }
    Ok(r.to_vec()?)
}
pub(crate) async fn answer(s: &Snapshot, b: &[u8], udp: bool) -> Result<Vec<u8>> {
    let q = question(b)?;
    let host = q.queries()[0].name().to_ascii();
    // Special-use names never reach a cache or resolver, even without a route.
    if policy::is_onion(&host) {
        return synthetic(&q, ResponseCode::NXDomain, false);
    }
    let work = async {
        let routes = s.policy.dns_routes(&host)?;
        if routes.iter().any(|e| e.kind == "tor") {
            return synthetic(&q, ResponseCode::NXDomain, false);
        }
        // A snapshot pins a single exit and resolver for each deterministic
        // question. Never cache across fallback choices or mask peer loss.
        let cacheable = routes.len() == 1
            && !matches!(routes[0].kind.as_str(), "iroh" | "wireguard")
            && q.extensions().is_none()
            && q.additionals().is_empty()
            && b.len() <= 512;
        if cacheable && let Some(wire) = s.cache.get(b, q.id()) {
            return Ok::<_, anyhow::Error>(wire);
        }
        let budget = Duration::from_secs(6) / routes.len().max(1) as u32;
        for e in routes {
            if let Ok(Ok(wire)) = timeout(budget, exchange(s, &e, &q, b)).await {
                if cacheable {
                    s.cache.save(b, &wire)
                }
                return Ok(wire);
            }
        }
        bail!("no resolver reachable")
    };
    match timeout(Duration::from_secs(6), work).await {
        Ok(Ok(wire)) if udp && wire.len() > usize::from(q.max_payload().clamp(512, 4096)) => {
            synthetic(&q, Message::from_vec(&wire)?.response_code(), true)
        }
        Ok(Ok(wire)) => Ok(wire),
        _ => synthetic(&q, ResponseCode::ServFail, false),
    }
}
fn validate(q: &Message, b: &[u8]) -> Result<Message> {
    ensure!(b.len() <= 65535, "DNS response too large");
    let r = Message::from_vec(b)?;
    ensure!(
        r.id() == q.id()
            && r.message_type() == MessageType::Response
            && r.op_code() == q.op_code()
            && r.queries() == q.queries(),
        "wrong DNS response"
    );
    Ok(r)
}
async fn exchange(s: &Snapshot, e: &Exit, q: &Message, b: &[u8]) -> Result<Vec<u8>> {
    let result = if e.kind == "iroh" && e.dns == "peer" {
        s.peer()
            .await?
            .dns(e.peer_id.as_deref().context("missing peer")?, b)
            .await?
    } else if e.kind == "android_vpn" && e.dns == "none" {
        bail!("VPN exit requires a numeric destination")
    } else if e.dns.starts_with("https://") {
        doh(s, e, b).await?
    } else {
        let (udp, server) = if e.dns == "system" {
            // Never pick a public fallback when the platform doesn't expose its resolver.
            (true, s.resolver.context("set explicit DNS server")?)
        } else if let Some(addr) = e.dns.strip_prefix("udp://") {
            (true, addr.parse()?)
        } else if let Some(addr) = e.dns.strip_prefix("tcp://") {
            (false, addr.parse()?)
        } else {
            bail!("resolver unavailable")
        };
        ensure!(server != s.policy.listen.dns, "DNS recursion");
        if udp && e.kind == "wireguard" {
            let sock = s.wg_udp(e, server).await?;
            sock.send(b).await?;
            let mut wire = vec![0; 65535];
            let n = sock.recv(&mut wire).await?;
            wire.truncate(n);
            if !validate(q, &wire)?.truncated() {
                return Ok(wire);
            }
        } else if udp {
            ensure!(e.kind == "direct", "UDP requires direct exit");
            let sock = UdpSocket::bind(if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })
            .await?;
            sock.connect(server).await?;
            sock.send(b).await?;
            let mut wire = vec![0; 65535];
            let n = sock.recv(&mut wire).await?;
            wire.truncate(n);
            if !validate(q, &wire)?.truncated() {
                return Ok(wire);
            }
        }
        let mut t = egress::dial(s, e, &server.ip().to_string(), server.port(), false).await?;
        t.write_u16(b.len().try_into()?).await?;
        t.write_all(b).await?;
        let mut wire = vec![0; t.read_u16().await? as usize];
        t.read_exact(&mut wire).await?;
        wire
    };
    validate(q, &result)?;
    Ok(result)
}
async fn doh(s: &Snapshot, e: &Exit, b: &[u8]) -> Result<Vec<u8>> {
    let uri = e.dns.parse::<Uri>()?;
    let authority = uri.authority().context("missing DoH host")?;
    let host = egress::normalize(authority.host())?;
    let stream = egress::dial(s, e, &host, authority.port_u16().unwrap_or(443), false).await?;
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Keep a single explicit provider across the NDK and Iroh builds. Ring
    // lacks PQ key exchange; do not rely on rustls process-global inference.
    #[allow(deprecated)]
    let provider = tokio_rustls::rustls::crypto::ring::default_provider();
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(host)?, stream)
        .await?;
    let (mut tx, driver) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
    let mut drivers = JoinSet::new();
    drivers.spawn(driver);
    let req = Request::post(uri.path_and_query().map_or("/", |p| p.as_str()))
        .header("host", authority.as_str())
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .body(Full::new(Bytes::copy_from_slice(b)))?;
    let r = tx.send_request(req).await?;
    ensure!(
        r.status() == 200
            && r.headers().get("content-type").is_some_and(|v| v
                .as_bytes()
                .eq_ignore_ascii_case(b"application/dns-message")),
        "DoH rejected"
    );
    let data = Limited::new(r.into_body(), 65535)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("bad DoH response"))?;
    Ok(data.to_bytes().to_vec())
}

pub(crate) fn system_resolver() -> Option<SocketAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .ok()?
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != "nameserver" {
                return None;
            }
            Some(SocketAddr::new(fields.next()?.parse().ok()?, 53))
        })
}

// A named direct resolver also governs direct target lookups. Resolver hosts
// themselves are control-plane endpoints, never recursively routed here.
pub(crate) async fn resolve(s: &Snapshot, e: &Exit, h: &str, p: u16) -> Result<Vec<SocketAddr>> {
    ensure!(e.kind != "tor" && !policy::is_onion(h), "lookup forbidden");
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, p)]);
    }
    if e.kind == "android_vpn" && e.dns == "none" {
        bail!("use the device IP for mesh exits")
    }
    if e.dns == "system" {
        return Ok(tokio::net::lookup_host((h, p)).await?.take(32).collect());
    }
    let mut addresses = Vec::new();
    let name = Name::from_ascii(format!("{h}."))?;
    for ty in [RecordType::A, RecordType::AAAA] {
        if e.kind == "wireguard"
            && !s
                .wg_config(e)?
                .addresses
                .iter()
                .any(|ip| ip.is_ipv4() == (ty == RecordType::A))
        {
            continue;
        }
        let mut q = Message::new();
        q.set_recursion_desired(true)
            .add_query(Query::query(name.clone(), ty));
        let wire = exchange(s, e, &q, &q.to_vec()?).await?;
        let response = validate(&q, &wire)?;
        ensure!(
            response.response_code() == ResponseCode::NoError && !response.truncated(),
            "lookup failed"
        );
        let mut owner = name.clone();
        for _ in 0..16 {
            let Some(next) = response
                .answers()
                .iter()
                .filter(|r| r.name() == &owner)
                .find_map(|r| r.data().as_cname())
            else {
                break;
            };
            owner = next.0.clone();
        }
        addresses.extend(
            response
                .answers()
                .iter()
                .filter(|r| r.name() == &owner && r.record_type() == ty)
                .filter_map(|r| r.data().ip_addr())
                .take(16)
                .map(|ip| SocketAddr::new(ip, p)),
        );
    }
    ensure!(!addresses.is_empty(), "no addresses");
    Ok(addresses)
}
