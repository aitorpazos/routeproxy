//! Bounded, IP-only link between a smoltcp reactor and the tunnel task.
use futures::{Sink, Stream};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::mpsc::{self, Receiver, Sender};
use tokio_smoltcp::device::{AsyncDevice, DeviceCapabilities, Packet};
use tokio_smoltcp::smoltcp::phy::Medium;
use tokio_util::sync::PollSender;

pub const QUEUE: usize = 64;

pub struct Link {
    caps: DeviceCapabilities,
    incoming: Receiver<Packet>,
    outgoing: PollSender<Packet>,
}

impl Link {
    pub fn new(mtu: usize, outgoing: Sender<Packet>) -> (Self, Sender<Packet>) {
        let (tx, incoming) = mpsc::channel(QUEUE);
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = mtu;
        caps.max_burst_size = Some(32);
        let link = Self {
            caps,
            incoming,
            outgoing: PollSender::new(outgoing),
        };
        (link, tx)
    }
}

impl AsyncDevice for Link {
    fn capabilities(&self) -> &DeviceCapabilities {
        &self.caps
    }
}

impl Stream for Link {
    type Item = io::Result<Packet>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.incoming.poll_recv(cx).map(|p| p.map(Ok))
    }
}

impl Sink<Packet> for Link {
    type Error = io::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing
            .poll_reserve(cx)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn start_send(mut self: Pin<&mut Self>, packet: Packet) -> io::Result<()> {
        self.outgoing
            .send_item(packet)
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.outgoing.close();
        Poll::Ready(Ok(()))
    }
}
