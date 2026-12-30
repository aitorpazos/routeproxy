use anyhow::{Context, Result, ensure};
use std::{ffi::OsString, path::PathBuf};
use tokio::sync::{mpsc, watch};

pub struct Paths {
    pub config: PathBuf,
    pub data_dir: PathBuf,
}

impl Paths {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self> {
        let mut args = args.into_iter();
        let (mut config, mut data_dir) = (None, None);
        while let Some(flag) = args.next() {
            let slot = match flag.to_str() {
                Some("--config") => &mut config,
                Some("--data-dir") => &mut data_dir,
                _ => anyhow::bail!("unknown service argument"),
            };
            ensure!(slot.is_none(), "duplicate service argument");
            let path = PathBuf::from(args.next().context("missing service argument value")?);
            ensure!(path.is_absolute(), "service paths must be absolute");
            *slot = Some(path);
        }
        Ok(Self {
            config: config.context("missing --config")?,
            data_dir: data_dir.context("missing --data-dir")?,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Control {
    Reload,
    Stop,
}

pub struct Sender {
    stop: watch::Sender<bool>,
    reload: mpsc::Sender<()>,
}

pub struct Receiver {
    stop: watch::Receiver<bool>,
    reload: mpsc::Receiver<()>,
}

pub fn controls() -> (Sender, Receiver) {
    let (stop_tx, stop_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = mpsc::channel(1);
    (
        Sender {
            stop: stop_tx,
            reload: reload_tx,
        },
        Receiver {
            stop: stop_rx,
            reload: reload_rx,
        },
    )
}

impl Sender {
    pub fn stop(&self) {
        self.stop.send_replace(true);
    }

    pub fn reload(&self) {
        let _ = self.reload.try_send(());
    }
}

async fn stopped(stop: &mut watch::Receiver<bool>) {
    // Dropping the handler also requests shutdown.
    let _ = stop.wait_for(|requested| *requested).await;
}

impl Receiver {
    pub async fn stopped(&mut self) {
        stopped(&mut self.stop).await;
    }

    pub async fn next(&mut self) -> Control {
        tokio::select! {
            biased;
            _ = stopped(&mut self.stop) => Control::Stop,
            reload = self.reload.recv() => match reload {
                Some(()) => Control::Reload,
                None => Control::Stop,
            },
        }
    }
}
