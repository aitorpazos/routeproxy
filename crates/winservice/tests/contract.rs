use std::{ffi::OsString, path::PathBuf, time::Duration};
use tokio::time::timeout;
use winservice::{Control, Paths, controls};

fn parse(values: &[&str]) -> anyhow::Result<Paths> {
    Paths::parse(values.iter().map(OsString::from))
}

#[cfg(windows)]
const PROFILE: &str = "C:\\Program Files\\RouteProxy\\profile.toml";
#[cfg(windows)]
const DATA: &str = "C:\\Program Files\\RouteProxy\\data";
#[cfg(not(windows))]
const PROFILE: &str = "/Program Files/RouteProxy/profile.toml";
#[cfg(not(windows))]
const DATA: &str = "/Program Files/RouteProxy/data";

#[test]
fn requires_explicit_absolute_paths_and_preserves_spaces() {
    let paths = parse(&["--data-dir", DATA, "--config", PROFILE]).unwrap();
    assert_eq!(paths.config, PathBuf::from(PROFILE));
    assert_eq!(paths.data_dir, PathBuf::from(DATA));
    assert!(parse(&[]).is_err());
    assert!(parse(&["--config", PROFILE]).is_err());
    assert!(parse(&["--config", "relative.toml", "--data-dir", DATA]).is_err());
    assert!(parse(&["--config", PROFILE, "--data-dir", "relative"]).is_err());
    assert!(parse(&["--config", PROFILE, "--data-dir", DATA, "--config", PROFILE]).is_err());
    assert!(parse(&["--config", PROFILE, "--unknown", DATA]).is_err());
}

#[tokio::test]
async fn reloads_coalesce_without_masking_stop() {
    let (tx, mut rx) = controls();
    tx.reload();
    tx.reload();
    assert_eq!(
        timeout(Duration::from_secs(2), rx.recv()).await.unwrap(),
        Control::Reload
    );
    assert!(timeout(Duration::from_millis(10), rx.recv()).await.is_err());
    tx.reload();
    tx.stop();
    assert_eq!(
        timeout(Duration::from_secs(2), rx.recv()).await.unwrap(),
        Control::Stop
    );
}

#[tokio::test]
async fn stop_wakes_an_idle_service_and_is_idempotent() {
    let (tx, mut rx) = controls();
    let worker = tokio::spawn(async move { rx.recv().await });
    tx.stop();
    tx.stop();
    assert_eq!(
        timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap(),
        Control::Stop
    );
}
