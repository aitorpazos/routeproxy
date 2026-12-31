use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_smoltcp::TcpStream;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

// Net stops polling on drop, so a pending socket would otherwise sleep forever.
// A split stream can have independent read and write wakers.
type Closed = Pin<Box<WaitForCancellationFutureOwned>>;

pub struct Stream {
    socket: TcpStream,
    read_closed: Closed,
    write_closed: Closed,
}

impl Stream {
    pub fn new(socket: TcpStream, closed: &CancellationToken) -> Self {
        Self {
            socket,
            read_closed: Box::pin(closed.clone().cancelled_owned()),
            write_closed: Box::pin(closed.clone().cancelled_owned()),
        }
    }
}

fn check(closed: &mut Closed, cx: &mut Context<'_>) -> io::Result<()> {
    if closed.as_mut().poll(cx).is_ready() {
        return Err(io::ErrorKind::BrokenPipe.into());
    }
    Ok(())
}

impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        check(&mut self.read_closed, cx)?;
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        check(&mut self.write_closed, cx)?;
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        check(&mut self.write_closed, cx)?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        // tokio-smoltcp queues FIN on the first poll but waits for both halves
        // to close. Proxy clients must still be able to read a reply after EOF.
        let mut noop = Context::from_waker(std::task::Waker::noop());
        match Pin::new(&mut self.socket).poll_shutdown(&mut noop) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => Poll::Ready(Ok(())),
        }
    }
}
