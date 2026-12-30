use crate::{ALPN, CONNECT, DNS, Peer, SETUP, Stream};
use anyhow::{Result, ensure};
use iroh::{
    EndpointAddr, EndpointId,
    endpoint::{RecvStream, SendStream},
};
use tokio::{
    io::{self, AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

impl Peer {
    async fn request(
        &self,
        id: &str,
        op: u8,
        data: &[u8],
    ) -> Result<io::Join<RecvStream, SendStream>> {
        let id: EndpointId = id.parse()?;
        let mut addr = EndpointAddr::new(id);
        if let Some(ip) = self.direct.get(&id) {
            addr = addr.with_ip_addr(*ip);
        }
        if let Some(relay) = &self.relay {
            addr = addr.with_relay_url(relay.clone());
        }
        let conn = self.endpoint.connect(addr, ALPN).await?;
        let (send, recv) = conn.open_bi().await?;
        let mut io = io::join(recv, send);
        io.write_u8(op).await?;
        io.write_u16(data.len().try_into()?).await?;
        io.write_all(data).await?;
        ensure!(io.read_u8().await? == 0, "peer rejected request");
        Ok(io)
    }
    pub async fn connect(&self, id: &str, host: &str, port: u16) -> Result<Box<dyn Stream>> {
        ensure!(
            (1..=253).contains(&host.len()) && port != 0,
            "invalid target"
        );
        let mut data = port.to_be_bytes().to_vec();
        data.extend_from_slice(host.as_bytes());
        Ok(Box::new(
            timeout(SETUP, self.request(id, CONNECT, &data)).await??,
        ))
    }
    pub async fn dns(&self, id: &str, packet: &[u8]) -> Result<Vec<u8>> {
        ensure!((12..=65535).contains(&packet.len()), "invalid DNS length");
        timeout(SETUP, async {
            let mut io = self.request(id, DNS, packet).await?;
            let mut reply = vec![0; io.read_u16().await? as usize];
            io.read_exact(&mut reply).await?;
            ensure!(
                reply.len() >= 12 && reply[..2] == packet[..2],
                "invalid peer DNS answer"
            );
            Ok(reply)
        })
        .await?
    }
}
