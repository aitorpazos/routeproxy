use anyhow::{Result, ensure};
use ipnet::IpNet;
use iroh::EndpointId;
use serde::Deserialize;
use std::net::{IpAddr, SocketAddr};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Client {
    pub id: EndpointId,
    pub cidrs: Vec<IpNet>,
    pub ports: Vec<u16>,
    pub resolver: SocketAddr,
    #[serde(skip)]
    pub ready: std::sync::Arc<tokio::sync::Mutex<Option<tokio::net::TcpStream>>>,
}

impl Client {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.ports.is_empty() && !self.ports.contains(&0),
            "invalid peer ports"
        );
        ensure!(
            !self.cidrs.is_empty() && self.cidrs.iter().all(|n| n.addr() == n.network()),
            "expected explicit network CIDRs"
        );
        ensure!(
            self.resolver.port() != 0
                && !self.resolver.ip().is_unspecified()
                && !self.resolver.ip().is_multicast(),
            "invalid peer resolver"
        );
        Ok(())
    }

    pub fn permits(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        // A broad internet grant does not implicitly include more sensitive networks.
        const PROTECTED: &[&str] = &[
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "240.0.0.0/4",
            "168.63.129.16/32",
            "100.100.100.200/32",
            "::/96",
            "::1/128",
            "64:ff9b::/96",
            "64:ff9b:1::/48",
            "2002::/16",
            "fc00::/7",
            "fd00:ec2::254/128",
            "fe80::/10",
            "169.254.169.254/32",
        ];
        let minimum = PROTECTED
            .iter()
            .map(|s| s.parse::<IpNet>().expect("static CIDR"))
            .filter(|n| n.contains(&ip))
            .map(|n| n.prefix_len())
            .max()
            .unwrap_or(0);
        self.cidrs
            .iter()
            .any(|net| net.contains(&ip) && net.prefix_len() >= minimum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sensitive_ranges_require_specific_grants() {
        let mut client = Client {
            id: iroh::SecretKey::generate().public(),
            ports: vec![443],
            resolver: "127.0.0.1:53".parse().unwrap(),
            ready: Default::default(),
            cidrs: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        };
        for ip in [
            "127.0.0.1",
            "::ffff:127.0.0.1",
            "::1",
            "10.1.1.1",
            "169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "192.168.1.1",
        ] {
            assert!(!client.permits(ip.parse().unwrap()), "{ip}");
        }
        client.cidrs.push("10.1.0.0/16".parse().unwrap());
        assert!(client.permits("10.1.1.1".parse().unwrap()));
        assert!(!client.permits("10.2.1.1".parse().unwrap()));
    }
}
