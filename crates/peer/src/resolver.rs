use crate::acl::Client;
use anyhow::{Result, bail, ensure};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::net::{IpAddr, SocketAddr};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

impl Client {
    pub async fn forward(&self, packet: &[u8]) -> Result<Vec<u8>> {
        let query = Message::from_vec(packet)?;
        ensure!(
            query.message_type() == MessageType::Query
                && query.op_code() == OpCode::Query
                && query.queries().len() == 1,
            "expected a single DNS question"
        );
        // Consume the startup connection once, unless the resolver closed it
        // or sent unsolicited data. Never replay a question after writing it.
        let ready = self.ready.lock().await.take();
        let mut socket = match ready {
            Some(s) if matches!(s.try_read(&mut [0]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock) => {
                s
            }
            _ => TcpStream::connect(self.resolver).await?,
        };
        socket.write_u16(packet.len().try_into()?).await?;
        socket.write_all(packet).await?;
        let mut reply = vec![0; socket.read_u16().await? as usize];
        socket.read_exact(&mut reply).await?;
        let msg = Message::from_vec(&reply)?;
        ensure!(
            msg.id() == query.id()
                && msg.message_type() == MessageType::Response
                && msg.op_code() == OpCode::Query
                && msg.queries() == query.queries(),
            "mismatched DNS reply"
        );
        Ok(reply)
    }

    pub async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        ensure!(self.ports.contains(&port), "denied port");
        if let Ok(ip) = host.parse::<IpAddr>() {
            ensure!(self.permits(ip), "denied address");
            return Ok(TcpStream::connect(SocketAddr::new(ip.to_canonical(), port)).await?);
        }
        ensure!(
            host.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_')),
            "expected ASCII hostname"
        );
        let mut name = Name::from_ascii(host)?;
        name.set_fqdn(true);
        for ty in [RecordType::A, RecordType::AAAA] {
            let mut query = Message::new();
            query
                .set_recursion_desired(true)
                .add_query(Query::query(name.clone(), ty));
            let msg = Message::from_vec(&self.forward(&query.to_vec()?).await?)?;
            ensure!(
                !msg.truncated() && msg.response_code() == ResponseCode::NoError,
                "DNS lookup failed"
            );
            let mut target = &name;
            for _ in 0..8 {
                let Some(alias) = msg.answers().iter().find_map(|r| match r.data() {
                    RData::CNAME(n) if r.name() == target => Some(&n.0),
                    _ => None,
                }) else {
                    break;
                };
                target = alias;
            }
            for rr in msg
                .answers()
                .iter()
                .filter(|r| r.name() == target && r.record_type() == ty)
                .take(16)
            {
                let ip = match rr.data() {
                    RData::A(a) => IpAddr::V4(a.0),
                    RData::AAAA(a) => IpAddr::V6(a.0),
                    _ => continue,
                };
                if self.permits(ip)
                    && let Ok(socket) =
                        TcpStream::connect(SocketAddr::new(ip.to_canonical(), port)).await
                {
                    return Ok(socket);
                }
            }
        }
        bail!("no permitted reachable address")
    }
}
