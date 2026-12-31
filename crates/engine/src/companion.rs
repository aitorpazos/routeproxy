//! Only the Android foreground service can supply this transient VPN handle.
//! Never derive a network handle from an imported profile or use network zero.
use anyhow::{Result, ensure};
use std::{
    net::IpAddr,
    os::fd::AsRawFd,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::net::{TcpSocket, TcpStream};
static NETWORK: AtomicU64 = AtomicU64::new(0);
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: i32) -> i32;
}
pub fn set_network(handle: u64) {
    NETWORK.store(handle, Ordering::SeqCst)
}
pub fn available() -> bool {
    NETWORK.load(Ordering::SeqCst) != 0
}
pub(super) async fn connect(host: &str, port: u16) -> Result<TcpStream> {
    let handle = NETWORK.load(Ordering::SeqCst);
    ensure!(handle != 0, "no confirmed VPN");
    let ip = host.parse::<IpAddr>()?;
    ensure!(
        !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast(),
        "invalid VPN IP"
    );
    let socket = if ip.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    // SAFETY: socket owns an open descriptor across this synchronous NDK call.
    let rc = unsafe { android_setsocknetwork(handle, socket.as_raw_fd()) };
    ensure!(
        rc == 0 && NETWORK.load(Ordering::SeqCst) == handle,
        "VPN network unavailable"
    );
    Ok(socket.connect((ip, port).into()).await?)
}
