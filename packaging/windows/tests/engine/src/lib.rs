//! Build-only double for the frozen engine API, not a proxy implementation.
use std::path::Path;

pub struct Running;

pub async fn start(_text: &str, _data_dir: &Path) -> anyhow::Result<Running> {
    anyhow::bail!("fixture engine cannot serve traffic")
}

impl Running {
    pub async fn reload(&mut self, _text: &str) -> anyhow::Result<()> {
        anyhow::bail!("fixture engine cannot serve traffic")
    }

    pub async fn stop(self) {}
}
