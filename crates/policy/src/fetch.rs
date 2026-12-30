use crate::config::{check_loop, https_url, url_address};
use anyhow::{Context, Result, bail, ensure};
use std::{
    io::Read,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    time::{Duration, Instant, SystemTime},
};
use tokio::io::AsyncReadExt;
use url::Url;

pub(crate) const MAX_BYTES: usize = 64 * 1024;
const DEADLINE: Duration = Duration::from_secs(8);

type Expiry = Option<(Instant, SystemTime)>;

pub(crate) enum Location {
    Https(Url),
    File(PathBuf),
}

impl Location {
    pub(crate) fn parse(url: Option<&str>, path: Option<&str>) -> Result<Self> {
        match (url, path) {
            (None, Some(path)) if !path.is_empty() => Ok(Self::File(path.into())),
            (Some(url), None) if url.starts_with("file://") => {
                let url = Url::parse(url).map_err(|_| anyhow::anyhow!("bad fixture URL"))?;
                ensure!(
                    url.host().is_none() && url.query().is_none() && url.fragment().is_none(),
                    "fixture URL must be a local path without query or fragment"
                );
                Ok(Self::File(
                    url.to_file_path()
                        .map_err(|_| anyhow::anyhow!("bad fixture path"))?,
                ))
            }
            (Some(url), None) => {
                let url = https_url(url)?;
                let (host, _) = url_address(&url)?;
                if let Ok(ip) = host.parse() {
                    ensure!(
                        public_ip(ip),
                        "PAC HTTPS destination must be public unicast"
                    );
                } else {
                    ensure!(
                        host.contains('.')
                            && !host.ends_with(".localhost")
                            && !host.ends_with(".local"),
                        "PAC HTTPS destination must be a public fully qualified name"
                    );
                }
                Ok(Self::Https(url))
            }
            _ => bail!("specify exactly one PAC source url or fixture path"),
        }
    }
}

pub(crate) fn read_local(location: &Location) -> Result<String> {
    let Location::File(path) = location else {
        bail!("offline validation cannot fetch an HTTPS PAC source; use Policy::load");
    };
    ensure!(
        std::fs::metadata(path)
            .context("stat PAC fixture")?
            .is_file(),
        "PAC fixture is not a regular file"
    );
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .context("open PAC fixture")?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .context("read PAC fixture")?;
    decode(bytes)
}

fn decode(bytes: Vec<u8>) -> Result<String> {
    ensure!(bytes.len() <= MAX_BYTES, "PAC source exceeds 64 KiB");
    String::from_utf8(bytes).context("PAC source is not UTF-8")
}

pub(crate) fn expiry(max_age: Option<Duration>) -> Expiry {
    max_age.map(|age| (Instant::now() + age, SystemTime::now() + age))
}

pub(crate) async fn load(location: &Location, listeners: &[SocketAddr]) -> Result<String> {
    tokio::time::timeout(DEADLINE, async {
        match location {
            Location::Https(url) => download(url, listeners).await,
            Location::File(path) => {
                ensure!(
                    tokio::fs::metadata(path)
                        .await
                        .context("stat PAC fixture")?
                        .is_file(),
                    "PAC fixture is not a regular file"
                );
                let mut bytes = Vec::new();
                tokio::fs::File::open(path)
                    .await
                    .context("open PAC fixture")?
                    .take(MAX_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .await
                    .context("read PAC fixture")?;
                decode(bytes)
            }
        }
    })
    .await
    .context("PAC source exceeded fetch deadline")?
}

async fn download(url: &Url, listeners: &[SocketAddr]) -> Result<String> {
    let (host, port) = url_address(url)?;
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(DEADLINE);
    if let Some(domain) = url.domain() {
        // Ask the underlying bootstrap resolver once, without local search suffixes.
        // Pin *only* checked addresses while retaining the original TLS SNI and Host.
        let absolute = format!("{host}.");
        let mut addresses = Vec::new();
        for address in tokio::net::lookup_host((absolute, port))
            .await
            .context("resolve PAC source")?
        {
            let ip = address.ip().to_canonical();
            ensure!(public_ip(ip), "PAC source resolved to a nonpublic address");
            check_loop(&ip.to_string(), port, listeners)?;
            let address = SocketAddr::new(ip, port);
            if !addresses.contains(&address) {
                ensure!(addresses.len() < 32, "too many PAC source addresses");
                addresses.push(address);
            }
        }
        ensure!(!addresses.is_empty(), "PAC source has no addresses");
        builder = builder.resolve_to_addrs(domain, &addresses);
    }
    let client = builder
        .build()
        .map_err(|e| e.without_url())
        .context("create PAC HTTPS client")?;
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| e.without_url())
        .context("fetch PAC via HTTPS")?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "PAC source returned HTTP {}; redirects are disabled",
        response.status()
    );
    ensure!(
        response
            .content_length()
            .is_none_or(|n| n <= MAX_BYTES as u64),
        "PAC source exceeds 64 KiB"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| e.without_url())
        .context("read PAC response")?
    {
        ensure!(
            bytes.len() + chunk.len() <= MAX_BYTES,
            "PAC source exceeds 64 KiB"
        );
        bytes.extend(chunk);
    }
    decode(bytes)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            // Only allocated global-unicast space; exclude common special-purpose,
            // transition and documentation ranges, including the newer 3fff::/20 block.
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && (second <= 0x01ff || second == 0x0db8))
                && first != 0x2002
                && !(first == 0x3fff && second <= 0x0fff)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_destination_gate() {
        for ip in [
            "127.5.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "192.0.2.1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "::",
            "2001:db8::1",
            "3fff:123::1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "2606:4700:4700::1111"] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}
