use std::{
    fs::File,
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::fd::{AsRawFd, FromRawFd, RawFd},
    path::Path,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, ensure};
use ipstack::{IpStack, IpStackConfig, IpStackStream};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, unix::AsyncFd},
    net::TcpStream,
    sync::RwLock,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    dns,
    mapping::{Mapping, synthetic_address},
};

const MTU: usize = 1500;
const MAX_FLOWS: usize = 256;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const DNS4: Ipv4Addr = Ipv4Addr::new(10, 87, 0, 1);
const DNS6: Ipv6Addr = Ipv6Addr::new(0xfd96, 0x7270, 0x6f75, 0x7464, 0, 0, 0, 1);

mod packets;
struct PacketFd(
    AsyncFd<File>,
    Option<tokio::sync::mpsc::Sender<packets::Packet>>,
);

impl PacketFd {
    fn duplicate(fd: RawFd) -> io::Result<Self> {
        // SAFETY: fcntl does not take ownership of the borrowed Android descriptor.
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if copy < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful fcntl returned a new descriptor owned by this scope.
        let file = unsafe { File::from_raw_fd(copy) };
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        // Android creates a nonblocking fd; set it explicitly before registering with epoll.
        if flags < 0
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: File owns the duplicate until AsyncFd drops it. Its descriptor is never replaced or closed independently.
        Ok(Self(unsafe { AsyncFd::register(file) }?, None))
    }
}

impl AsyncRead for PacketFd {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut ready = ready!(self.0.poll_read_ready(cx))?;
            if let Ok(result) = ready.try_io(|fd| fd.get_ref().read(buf.initialize_unfilled())) {
                let n = result?;
                if n > 0
                    && let Some(sender) = &self.1
                    && packets::intercept(&buf.initialize_unfilled()[..n], sender)
                {
                    // Yield to timers and other sockets even if TUN is continuously readable.
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                buf.advance(n);
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for PacketFd {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        packet: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = ready!(self.0.poll_write_ready(cx))?;
            if let Ok(result) = ready.try_io(|fd| fd.get_ref().write(packet)) {
                let size = result?;
                if size != packet.len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short TUN packet write",
                    )));
                }
                return Poll::Ready(Ok(size));
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Counters {
    tcp: AtomicU64,
    udp: AtomicU64,
    ip: AtomicU64,
    dns: AtomicU64,
    blocked: AtomicU64,
}

#[derive(PartialEq, Eq)]
pub struct SocksAuth {
    pub username: Box<[u8]>,
    pub password: Box<[u8]>,
}

pub struct Tunnel {
    task: JoinHandle<()>,
    counters: Arc<Counters>,
    synthetic: bool,
    auth: Arc<Option<SocksAuth>>,
    ready: Arc<RwLock<bool>>,
}

impl Tunnel {
    pub fn start(
        fd: RawFd,
        socks: SocketAddr,
        dns: SocketAddr,
        dir: &Path,
        synthetic: bool,
        auth: Option<SocksAuth>,
    ) -> Result<Self> {
        let mut device = PacketFd::duplicate(fd)?;
        let writer = PacketFd::duplicate(fd)?;
        let (raw, packets) = tokio::sync::mpsc::channel(64);
        device.1 = Some(raw);
        let mut config = IpStackConfig::default();
        config
            .mtu(MTU as u16)?
            .packet_information(false)
            .udp_timeout(IO_TIMEOUT);
        let map = synthetic
            .then(|| Mapping::open(dir))
            .transpose()?
            .map(|m| Arc::new(Mutex::new(m)));
        let counters = Arc::new(Counters::default());
        let auth = Arc::new(auth);
        let ready = Arc::new(RwLock::new(true));
        let task = tokio::spawn(run(
            IpStack::new(config, device),
            (writer, packets),
            socks,
            dns,
            map,
            counters.clone(),
            auth.clone(),
            ready.clone(),
        ));
        Ok(Self {
            task,
            counters,
            synthetic,
            auth,
            ready,
        })
    }

    pub fn finished(&self) -> bool {
        self.task.is_finished()
    }

    pub fn auth_matches(&self, auth: &Option<SocksAuth>) -> bool {
        self.auth.as_ref() == auth
    }

    pub async fn set_engine_ready(&self, ready: bool) {
        *self.ready.write().await = ready;
    }

    pub fn summary(&self) -> String {
        format!(
            "\n\nVPN DNS: {}\nTCP connections: {} · DNS queries: {}\nUDP flows: {} · Other IP flows: {}\nBlocked flows: {}",
            if self.synthetic {
                "Virtual addresses"
            } else {
                "Real answers"
            },
            self.counters.tcp.load(Relaxed),
            self.counters.dns.load(Relaxed),
            self.counters.udp.load(Relaxed),
            self.counters.ip.load(Relaxed),
            self.counters.blocked.load(Relaxed)
        )
    }

    pub async fn stop(mut self) {
        self.task.abort();
        let _ = (&mut self.task).await;
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn is_virtual_resolver(ip: IpAddr) -> bool {
    ip == IpAddr::V4(DNS4) || ip == IpAddr::V6(DNS6)
}

fn virtual_dns(addr: SocketAddr) -> bool {
    addr.port() == 53 && is_virtual_resolver(addr.ip())
}

async fn run(
    mut stack: IpStack,
    (writer, mut packets): (PacketFd, tokio::sync::mpsc::Receiver<packets::Packet>),
    socks: SocketAddr,
    resolver: SocketAddr,
    map: dns::SharedMap,
    counters: Arc<Counters>,
    auth: Arc<Option<SocksAuth>>,
    ready: Arc<RwLock<bool>>,
) {
    let mut flows = JoinSet::new();
    let mut raw = packets::Dispatch::new(writer);
    loop {
        let stream = tokio::select! {
            result = stack.accept() => match result { Ok(stream) => stream, Err(_) => break },
            _ = flows.join_next(), if !flows.is_empty() => continue,
            Some(packet)=packets.recv()=>{
                if !raw.push(packet,&mut flows,&map,&counters){counters.blocked.fetch_add(1,Relaxed);}
                continue;
            }
        };
        if flows.len() >= MAX_FLOWS {
            counters.blocked.fetch_add(1, Relaxed);
            continue;
        }
        let map = map.clone();
        let count = counters.clone();
        let ready = ready.clone();
        // ipstack presents flows from the app’s perspective: peer_addr is the destination.
        match stream {
            IpStackStream::Tcp(stream) if virtual_dns(stream.peer_addr()) => {
                flows.spawn(async move {
                    if tcp_dns(stream, resolver, map, &count, &ready)
                        .await
                        .is_err()
                    {
                        count.blocked.fetch_add(1, Relaxed);
                    }
                });
            }
            IpStackStream::Udp(stream) if virtual_dns(stream.peer_addr()) => {
                flows.spawn(async move {
                    if udp_dns(stream, resolver, map, &count, &ready)
                        .await
                        .is_err()
                    {
                        count.blocked.fetch_add(1, Relaxed);
                    }
                });
            }
            IpStackStream::Udp(stream) => {
                flows.spawn(async move {
                    if packets::udp(stream, map, &count).await.is_err() {
                        count.blocked.fetch_add(1, Relaxed);
                    }
                });
            }
            IpStackStream::Tcp(mut stream) => {
                let dest = stream.peer_addr();
                let auth = auth.clone();
                flows.spawn(async move {
                    match timeout(
                        CONNECT_TIMEOUT,
                        connect(socks, dest, &map, auth.as_ref().as_ref(), &ready),
                    )
                    .await
                    {
                        Ok(Ok(remote)) => {
                            count.tcp.fetch_add(1, Relaxed);
                            let _ = relay(stream, remote).await;
                        }
                        _ => {
                            count.blocked.fetch_add(1, Relaxed);
                            let _ = stream.shutdown().await;
                        }
                    }
                });
            }
            _ => {
                // Malformed network packets and unsupported encapsulation are never bypassed.
                counters.blocked.fetch_add(1, Relaxed);
            }
        }
    }
}

pub async fn connect_listener(addr: SocketAddr, ready: &RwLock<bool>) -> Result<TcpStream> {
    let active = ready.read().await;
    ensure!(*active, "Proxy is reconnecting");
    // Holding this read guard prevents a connect racing listener teardown and rebinding.
    Ok(timeout(Duration::from_secs(2), TcpStream::connect(addr)).await??)
}

async fn connect(
    socks: SocketAddr,
    dest: SocketAddr,
    map: &dns::SharedMap,
    auth: Option<&SocksAuth>,
    ready: &RwLock<bool>,
) -> Result<TcpStream> {
    ensure!(
        !matches!(dest.port(), 0 | 53 | 853) && !is_virtual_resolver(dest.ip()),
        "DNS must use the virtual resolver"
    );
    let mut request = vec![5, 1, 0];
    if synthetic_address(dest.ip()) {
        let host = map
            .as_ref()
            .and_then(|map| map.lock().ok()?.hostname(dest.ip(), Instant::now()))
            .ok_or_else(|| anyhow!("Unknown synthetic destination"))?;
        request.extend([3, u8::try_from(host.len())?]);
        request.extend(host.as_bytes());
    } else {
        match dest.ip() {
            IpAddr::V4(ip) => {
                request.push(1);
                request.extend(ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(4);
                request.extend(ip.octets());
            }
        }
    }
    request.extend(dest.port().to_be_bytes());
    let mut upstream = connect_listener(socks, ready).await?;
    let expected = if auth.is_some() { 2 } else { 0 };
    upstream.write_all(&[5, 1, expected]).await?;
    let mut method = [0; 2];
    upstream.read_exact(&mut method).await?;
    ensure!(method == [5, expected], "SOCKS negotiation rejected");
    if let Some(auth) = auth {
        upstream
            .write_all(&[1, u8::try_from(auth.username.len())?])
            .await?;
        upstream.write_all(&auth.username).await?;
        upstream
            .write_u8(u8::try_from(auth.password.len())?)
            .await?;
        upstream.write_all(&auth.password).await?;
        upstream.read_exact(&mut method).await?;
        ensure!(method == [1, 0], "SOCKS credentials rejected");
    }
    upstream.write_all(&request).await?;
    let mut reply = [0; 4];
    upstream.read_exact(&mut reply).await?;
    ensure!(reply[..3] == [5, 0, 0], "SOCKS CONNECT denied");
    let addr_len = match reply[3] {
        1 => 4,
        4 => 16,
        3 => usize::from(upstream.read_u8().await?),
        _ => return Err(anyhow!("Invalid SOCKS address")),
    };
    upstream.read_exact(&mut [0; 257][..addr_len + 2]).await?;
    Ok(upstream)
}

async fn relay(client: impl AsyncRead + AsyncWrite + Unpin, remote: TcpStream) -> io::Result<()> {
    let (cr, cw) = tokio::io::split(client);
    let (rr, rw) = remote.into_split();
    async fn pump(
        mut reader: impl AsyncRead + Unpin,
        mut writer: impl AsyncWrite + Unpin,
    ) -> io::Result<()> {
        let mut buf = [0; 16 * 1024];
        loop {
            let n = timeout(TCP_IDLE_TIMEOUT, reader.read(&mut buf)).await??;
            if n == 0 {
                return writer.shutdown().await;
            }
            timeout(TCP_IDLE_TIMEOUT, writer.write_all(&buf[..n])).await??;
        }
    }
    tokio::try_join!(pump(cr, rw), pump(rr, cw))?;
    Ok(())
}

async fn tcp_dns(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    resolver: SocketAddr,
    map: dns::SharedMap,
    count: &Counters,
    ready: &RwLock<bool>,
) -> Result<()> {
    loop {
        let len = match timeout(IO_TIMEOUT, stream.read_u16()).await? {
            Ok(size) => size,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let mut packet = vec![0; usize::from(len)];
        timeout(IO_TIMEOUT, stream.read_exact(&mut packet)).await??;
        count.dns.fetch_add(1, Relaxed);
        let reply = dns::resolve(resolver, &packet, &map, false, ready).await?;
        timeout(IO_TIMEOUT, async {
            stream
                .write_u16(u16::try_from(reply.len()).map_err(io::Error::other)?)
                .await?;
            stream.write_all(&reply).await
        })
        .await??;
    }
}

async fn udp_dns(
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    resolver: SocketAddr,
    map: dns::SharedMap,
    count: &Counters,
    ready: &RwLock<bool>,
) -> Result<()> {
    let mut packet = [0; MTU];
    loop {
        let n = match timeout(IO_TIMEOUT, stream.read(&mut packet)).await {
            Ok(Ok(0)) | Err(_) => return Ok(()),
            Ok(result) => result?,
        };
        count.dns.fetch_add(1, Relaxed);
        if let Ok(reply) = dns::resolve(resolver, &packet[..n], &map, true, ready).await {
            let n = timeout(IO_TIMEOUT, stream.write(&reply)).await??;
            ensure!(n == reply.len(), "Short DNS datagram");
        }
    }
}
