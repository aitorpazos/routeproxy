use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        DNSClass, RData, Record, RecordType,
        rdata::{A, AAAA},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::RwLock,
    time::timeout,
};

use crate::mapping::{MAX_TTL, Mapping};

pub type SharedMap = Option<Arc<Mutex<Mapping>>>;
const UDP_LIMIT: u16 = 1232;

pub async fn resolve(
    resolver: SocketAddr,
    packet: &[u8],
    map: &SharedMap,
    udp: bool,
    ready: &RwLock<bool>,
) -> Result<Vec<u8>> {
    let request = Message::from_vec(packet)?;
    ensure!(
        request.message_type() == MessageType::Query
            && request.op_code() == OpCode::Query
            && request.queries().len() == 1,
        "Expected a single DNS question"
    );
    let fail = || base_response(&request, ResponseCode::ServFail).to_vec();
    // A Tor service has no public address. Never query any DNS server, including
    // the local forwarding listener. The mapping is only a short-lived TCP handle.
    let query = &request.queries()[0];
    let host = query.name().to_ascii();
    if policy::is_onion(&host) {
        let denied = || base_response(&request, ResponseCode::NXDomain).to_vec();
        let Some(map) = map else { return Ok(denied()?) };
        let allowed = crate::SESSION.try_lock().is_ok_and(|slot| {
            slot.as_ref()
                .and_then(|s| s.running.as_ref())
                .is_some_and(|run| run.is_tor_route(&host))
        });
        if !allowed
            || query.query_class() != DNSClass::IN
            || request
                .extensions()
                .as_ref()
                .is_some_and(|ext| ext.flags().dnssec_ok)
        {
            return Ok(denied()?);
        }
        let mut response = base_response(&request, ResponseCode::NoError);
        let ty = query.query_type();
        if matches!(ty, RecordType::A | RecordType::AAAA) {
            let map = map.clone();
            let name = policy::normalize_host(&host)?;
            let ip = tokio::task::spawn_blocking(move || {
                map.lock()
                    .map_err(|_| anyhow!("Mapping unavailable"))?
                    .issue(&name, ty == RecordType::AAAA, MAX_TTL, Instant::now())
            })
            .await??;
            let data = match ip {
                IpAddr::V4(ip) => RData::A(A(ip)),
                IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
            };
            response.add_answer(Record::from_rdata(query.name().clone(), MAX_TTL, data));
        }
        return Ok(response.to_vec()?);
    }
    let result = timeout(Duration::from_secs(12), async {
        // Use the same routed DNS/TCP listener for both TUN transports. No OS resolver,
        // no client-provided resolver IP, and no retry through an unrelated exit.
        let mut stream = crate::vpn::connect_listener(resolver, ready).await?;
        stream.write_u16(u16::try_from(packet.len())?).await?;
        stream.write_all(packet).await?;
        let mut reply = vec![0; usize::from(stream.read_u16().await?)];
        stream.read_exact(&mut reply).await?;
        let response = Message::from_vec(&reply)?;
        ensure!(
            response.message_type() == MessageType::Response
                && response.op_code() == OpCode::Query
                && request.id() == response.id()
                && request.queries() == response.queries(),
            "Mismatched DNS response"
        );
        Ok::<_, anyhow::Error>((response, reply))
    })
    .await;
    let (response, wire) = match result {
        Ok(Ok(pair)) => pair,
        _ => return Ok(fail()?),
    };
    let (response, wire) = if let Some(map) = map {
        let map = map.clone();
        let request = request.clone();
        tokio::task::spawn_blocking(move || match rewrite(&request, &response, &map) {
            Ok(Some(replacement)) => Ok((replacement.clone(), replacement.to_vec()?)),
            Ok(None) => Ok((response, wire)),
            Err(_) => {
                let failure = base_response(&request, ResponseCode::ServFail);
                Ok::<_, anyhow::Error>((failure.clone(), failure.to_vec()?))
            }
        })
        .await??
    } else {
        (response, wire)
    };
    if udp && wire.len() > usize::from(request.max_payload().clamp(512, UDP_LIMIT)) {
        let mut truncated = base_response(&request, response.response_code());
        truncated.set_truncated(true);
        return Ok(truncated.to_vec()?);
    }
    Ok(wire)
}

fn base_response(request: &Message, code: ResponseCode) -> Message {
    let mut out = Message::new();
    out.set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_op_code(request.op_code())
        .set_response_code(code)
        .add_query(request.queries()[0].clone())
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true);
    if let Some(request_edns) = request.extensions() {
        let mut edns = Edns::new();
        edns.set_max_payload(request_edns.max_payload().min(UDP_LIMIT));
        edns.set_rcode_high((u16::from(code) >> 4) as u8);
        out.set_edns(edns);
    }
    out
}

fn positive_ttl(question: &Query, response: &Message) -> Result<Option<u32>> {
    let mut name = question.name();
    let mut visited = HashSet::new();
    let mut remaining = MAX_TTL;
    loop {
        ensure!(
            visited.len() < 32 && visited.insert(name),
            "Invalid DNS alias chain"
        );
        let mut ttl = None::<u32>;
        let mut cname = None;
        for record in response
            .answers()
            .iter()
            .filter(|r| r.name() == name && r.dns_class() == DNSClass::IN)
        {
            if record.record_type() == question.query_type() {
                ttl = Some(ttl.map_or(record.ttl(), |old| old.min(record.ttl())));
            } else if let RData::CNAME(target) = record.data() {
                cname = Some(&target.0);
                remaining = remaining.min(record.ttl());
            }
        }
        if let Some(ttl) = ttl {
            return Ok(Some(ttl.min(remaining)));
        }
        if let Some(cname) = cname {
            name = cname;
        } else {
            return Ok(None);
        }
    }
}

fn rewrite(request: &Message, response: &Message, map: &Mutex<Mapping>) -> Result<Option<Message>> {
    if response.response_code() != ResponseCode::NoError || response.truncated() {
        return Ok(None);
    }
    let question = &request.queries()[0];
    if question.query_class() != DNSClass::IN {
        return Ok(None);
    }
    let typ = question.query_type();
    if typ == RecordType::ANY {
        return Ok(Some(base_response(request, ResponseCode::Refused)));
    }
    if !matches!(
        typ,
        RecordType::A | RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
    ) {
        return Ok(None);
    }
    let Some(ttl) = positive_ttl(question, response)? else {
        // A bare CNAME would prompt the app to resolve a different name under
        // a different exit. Do not lose the original question's policy.
        ensure!(
            response
                .answers()
                .iter()
                .all(|record| record.name() != question.name()
                    || record.record_type() != RecordType::CNAME),
            "Unresolved DNS alias"
        );
        return Ok(None);
    };
    ensure!(
        !request
            .extensions()
            .as_ref()
            .is_some_and(|ext| ext.flags().dnssec_ok),
        "DNSSEC clients require real answers"
    );
    let mut out = base_response(request, ResponseCode::NoError);
    if matches!(typ, RecordType::HTTPS | RecordType::SVCB) {
        // Omit service binding records in virtual-address mode: alternate targets and
        // address hints cannot transfer attribution to the original question safely.
        return Ok(Some(out));
    }
    let ascii = question.name().to_ascii();
    let host = ascii.trim_end_matches('.').to_ascii_lowercase();
    ensure!(
        !host.is_empty()
            && host.len() <= 253
            && host.parse::<IpAddr>().is_err()
            && host.split('.').all(|label| !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')),
        "Unsupported DNS hostname"
    );
    let ip = map
        .lock()
        .map_err(|_| anyhow!("Mapping unavailable"))?
        .issue(&host, typ == RecordType::AAAA, ttl, Instant::now())?;
    let data = match ip {
        IpAddr::V4(ip) => RData::A(A(ip)),
        IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
    };
    out.add_answer(Record::from_rdata(question.name().clone(), ttl, data));
    Ok(Some(out))
}
