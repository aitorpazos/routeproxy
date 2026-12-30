use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::{path::PathBuf, time::Duration};
use tokio::{fs, signal, time};

#[derive(Parser)]
#[command(
    version,
    about = "Route connections and DNS using the same domain rules"
)]
struct Opt {
    #[arg(long, short, global = true, default_value = "routeproxy.toml")]
    config: PathBuf,
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Validate local configuration and fetch all configured PAC sources
    Check,
    /// Show routing decisions without connecting to the target
    Explain { host: String },
    /// Export the generated browser configuration to stdout
    Pac,
    /// Print this installation's public endpoint ID
    PeerId,
    /// Serve configured listeners; automatically reload changes
    Run,
    /// Serve with an explicitly enabled peer exit
    Exit,
}
#[tokio::main]
async fn main() -> Result<()> {
    let opt = Opt::parse();
    let dir = opt
        .data_dir
        .or_else(|| dirs::data_local_dir().map(|p| p.join("routeproxy")))
        .context("provide --data-dir")?;
    if matches!(opt.action, Action::PeerId) {
        fs::create_dir_all(&dir).await?;
        println!("{}", engine::peer_id(&dir)?);
        return Ok(());
    }
    let mut text = fs::read_to_string(&opt.config)
        .await
        .context("read profile")?;
    if !matches!(opt.action, Action::Run | Action::Exit) {
        let policy = policy::Policy::load(&text)
            .await
            .context("policy validation")?;
        match opt.action {
            Action::Check => println!("policy OK"),
            Action::Pac => print!("{}", policy.pac()),
            Action::Explain { host } => {
                for e in policy.route(&host)? {
                    println!("{} ({})", e.name, e.kind)
                }
            }
            _ => unreachable!(),
        }
        return Ok(());
    }
    if matches!(opt.action, Action::Exit) {
        let cfg: toml::Value = toml::from_str(&text).map_err(|_| anyhow::anyhow!("bad profile"))?;
        ensure!(
            cfg.get("peer")
                .and_then(|p| p.get("enabled"))
                .and_then(|v| v.as_bool())
                == Some(true),
            "exit requires [peer] enabled=true"
        );
    }
    fs::create_dir_all(&dir).await?;
    let mut running = engine::start(&text, &dir).await?;
    eprintln!("RouteProxy ready");
    let mut tick = time::interval(Duration::from_secs(5));
    tick.tick().await;
    let mut refreshed = time::Instant::now();
    #[cfg(unix)]
    let mut term = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut hup = signal::unix::signal(signal::unix::SignalKind::hangup())?;
    loop {
        let force = tokio::select! {
        _=signal::ctrl_c()=>break,
        _=async{#[cfg(unix)] term.recv().await;#[cfg(not(unix))] std::future::pending::<()>().await;}=>break,
        _=async{#[cfg(unix)] hup.recv().await;#[cfg(not(unix))] std::future::pending::<()>().await;}=>true,
        _=tick.tick()=>false};
        let Ok(candidate) = fs::read_to_string(&opt.config).await else {
            eprintln!("profile unavailable; retaining previous policy");
            continue;
        };
        if !force && candidate == text && refreshed.elapsed() < Duration::from_secs(900) {
            continue;
        }
        match running.reload(&candidate).await {
            Ok(()) => {
                text = candidate;
                refreshed = time::Instant::now();
                eprintln!("profile refreshed")
            }
            Err(_) => eprintln!("reload rejected; retaining previous policy"),
        }
    }
    running.stop().await;
    Ok(())
}
