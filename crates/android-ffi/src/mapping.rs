use std::{
    collections::HashMap,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use anyhow::{Result, ensure};

// 198.18.0.0/15 and fd96:7270:6f75:7465::/96, reserved inside this VPN.
const V4: u32 = 0xc612_0000;
const V6: u128 = 0xfd96_7270_6f75_7465_0000_0000_0000_0000;
const END: u32 = 131_071;
const BLOCK: u32 = 64;
pub const MAX_TTL: u32 = 60;
static RESERVATION: Mutex<()> = Mutex::new(());

pub fn synthetic_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => u32::from(ip) & !0x1ffff == V4,
        IpAddr::V6(ip) => u128::from(ip) & !0xffffffff == V6,
    }
}

#[derive(Default)]
struct Slot {
    v4: Option<Instant>,
    v6: Option<Instant>,
}

pub struct Mapping {
    path: PathBuf,
    next: u32,
    end: u32,
    names: HashMap<String, u32>,
    slots: HashMap<u32, (String, Slot)>,
}

impl Mapping {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("vpn-address-watermark-v1");
        let next = Self::watermark(&path)?;
        Ok(Self {
            path,
            next,
            end: next,
            names: HashMap::new(),
            slots: HashMap::new(),
        })
    }

    fn watermark(path: &Path) -> Result<u32> {
        let next = match fs::read_to_string(path) {
            Ok(text) => text.trim().parse::<u32>()?,
            Err(e) if e.kind() == ErrorKind::NotFound => 1,
            Err(e) => return Err(e.into()),
        };
        ensure!(
            (1..=END).contains(&next),
            "Invalid virtual address watermark"
        );
        Ok(next)
    }

    fn allocate(&mut self) -> Result<u32> {
        ensure!(self.next < END, "Virtual address pool exhausted");
        if self.next == self.end {
            // Commit the reservation before giving any IP to Android. A crash can burn
            // slots, but cached addresses cannot be reassigned to another hostname.
            // A prior session's blocking allocator can finish during shutdown. Use
            // the refreshed disk watermark under the process-wide reservation lock.
            let _reservation = RESERVATION
                .lock()
                .map_err(|_| anyhow::anyhow!("Address reservation unavailable"))?;
            let next = Self::watermark(&self.path)?;
            ensure!(
                (self.next..END).contains(&next),
                "Virtual address pool exhausted or rolled back"
            );
            let end = (next + BLOCK).min(END);
            let staged = self.path.with_extension("staged");
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&staged)?;
            writeln!(file, "{end}")?;
            file.sync_all()?;
            fs::rename(staged, &self.path)?;
            File::open(self.path.parent().expect("state directory"))?.sync_all()?;
            self.next = next;
            self.end = end;
        }
        let slot = self.next;
        self.next += 1;
        Ok(slot)
    }

    pub fn issue(&mut self, host: &str, ipv6: bool, ttl: u32, now: Instant) -> Result<IpAddr> {
        let slot = if let Some(&slot) = self.names.get(host) {
            slot
        } else {
            let slot = self.allocate()?;
            self.names.insert(host.to_owned(), slot);
            self.slots.insert(slot, (host.to_owned(), Slot::default()));
            slot
        };
        let validity = &mut self.slots.get_mut(&slot).expect("indexed slot").1;
        let family = if ipv6 {
            &mut validity.v6
        } else {
            &mut validity.v4
        };
        // Never shorten the validity of an already-issued answer. Allow a small
        // delivery grace for TTL=0 while never reassigning the address.
        let until = now + Duration::from_secs(u64::from(ttl.min(MAX_TTL)) + 2);
        *family = Some(family.map_or(until, |prior| prior.max(until)));
        Ok(if ipv6 {
            Ipv6Addr::from(V6 | u128::from(slot)).into()
        } else {
            Ipv4Addr::from(V4 | slot).into()
        })
    }

    pub fn hostname(&self, ip: IpAddr, now: Instant) -> Option<String> {
        if !synthetic_address(ip) {
            return None;
        }
        let slot = match ip {
            IpAddr::V4(ip) => u32::from(ip) & 0x1ffff,
            IpAddr::V6(ip) => u128::from(ip) as u32,
        };
        let (host, validity) = self.slots.get(&slot)?;
        let until = if ip.is_ipv6() {
            validity.v6
        } else {
            validity.v4
        }?;
        (now < until).then(|| host.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_per_host_family_and_session() -> Result<()> {
        let store = tempfile::tempdir()?;
        let now = Instant::now();
        let mut map = Mapping::open(store.path())?;
        let old = map.issue("a.test", false, 1, now)?;
        assert_eq!(map.hostname(old, now).as_deref(), Some("a.test"));
        assert_ne!(old, map.issue("b.test", false, 30, now)?);
        let v6 = map.issue("a.test", true, 30, now)?;
        assert_eq!(map.hostname(v6, now).as_deref(), Some("a.test"));
        assert_eq!(map.hostname(old, now + Duration::from_secs(4)), None);
        let mut next = Mapping::open(store.path())?;
        assert_ne!(old, next.issue("b.test", false, 60, now)?);
        // An older session can still hold an already-issued block, but cannot
        // collide with a newer session even when it needs another reservation.
        let current = next.issue("current.test", false, 60, now)?;
        for i in 0..BLOCK {
            assert_ne!(
                current,
                map.issue(&format!("slot-{i}.test"), false, 60, now)?
            );
        }
        assert_eq!(next.hostname(old, now), None);
        assert_eq!(next.hostname(v6, now), None);
        Ok(())
    }
}
