//! Small executable used by the browser and HTTPS fixture harnesses.
use anyhow::{Context, Result};
use policy::Policy;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let path = args.next().context("provide a test profile")?;
    let profile = std::fs::read_to_string(path)?;
    let policy = Policy::load(&profile).await?;
    let mut args = args.peekable();
    if args.peek().is_some_and(|arg| arg == "--expire-fixture") {
        args.next();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    }
    for host in args {
        let action = if policy.explain(&host).is_ok_and(|d| d.browser_direct) {
            "origin"
        } else {
            "proxy"
        };
        eprintln!("{host}\t{action}");
    }
    print!("{}", policy.pac());
    Ok(())
}
