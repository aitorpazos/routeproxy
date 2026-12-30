use std::net::TcpListener;

pub fn profile() -> (String, [u16; 4]) {
    let sockets: [_; 4] = std::array::from_fn(|_| TcpListener::bind("127.0.0.1:0").unwrap());
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let [s, h, d, p] = ports;
    (
        format!(
            r#"version=1
default="local"
unknown_ip="local"
[listen]
socks5="127.0.0.1:{s}"
http="127.0.0.1:{h}"
dns="127.0.0.1:{d}"
pac="127.0.0.1:{p}"
[exits.local]
kind="direct"
pac="through"
dns="system"
"#
        ),
        ports,
    )
}
