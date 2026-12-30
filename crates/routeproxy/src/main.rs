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
    Pac {
        #[arg(value_parser=["export"],default_value="export")]
        operation: String,
    },
    /// Query the running local daemon over DNS/TCP
    Resolve {
        host: String,
        #[arg(default_value = "A")]
        record: String,
    },
    /// Check configured proxy TCP reachability (not exit authorization)
    Upstreams {
        #[arg(value_parser=["status"])]
        operation: String,
    },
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
        let policy = if matches!(opt.action, Action::Explain { .. }) {
            policy::Policy::parse(&text)
                .context("offline diagnostics require local PAC snapshots")?
        } else {
            policy::Policy::load(&text)
                .await
                .context("policy validation")?
        };
        match opt.action {
            Action::Check => println!("policy OK"),
            Action::Pac { .. } => print!("{}", policy.pac()),
            Action::Explain { host } => {
                let d = policy.explain(&host)?;
                println!(
                    "host={} rule={} browser={}",
                    d.host,
                    d.rule,
                    if d.browser_direct { "DIRECT" } else { "PROXY" }
                );
                for e in d.exits {
                    println!("{} ({}) dns={}", e.name, e.kind, e.dns);
                }
            }
            Action::Resolve { host, record } => {
                time::timeout(
                    Duration::from_secs(12),
                    resolve(policy.listen.dns, &host, &record),
                )
                .await??
            }
            Action::Upstreams { .. } => {
                let c: toml::Value =
                    toml::from_str(&text).map_err(|_| anyhow::anyhow!("bad profile"))?;
                for (name, e) in c.get("exits").and_then(|v| v.as_table()).context("exits")? {
                    let kind = e.get("kind").and_then(|v| v.as_str()).context("kind")?;
                    let status = if let Some(address) = e.get("address").and_then(|v| v.as_str()) {
                        if matches!(
                            time::timeout(
                                Duration::from_secs(3),
                                tokio::net::TcpStream::connect(address)
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            "tcp reachable"
                        } else {
                            "tcp unavailable"
                        }
                    } else {
                        "configured, not probed"
                    };
                    println!("{name} ({kind}) {status}");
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
async fn resolve(addr: std::net::SocketAddr, host: &str, record: &str) -> Result<()> {
    use hickory_proto::{
        op::{Message, MessageType, Query, ResponseCode},
        rr::{Name, RecordType},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    ensure!(addr.ip().is_loopback(), "DNS server must be local");
    let mut req = Message::new();
    let mut name = Name::from_utf8(host)?;
    name.set_fqdn(true);
    req.set_id(1)
        .set_recursion_desired(true)
        .add_query(Query::query(
            name,
            record.to_uppercase().parse::<RecordType>()?,
        ));
    let data = req.to_vec()?;
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    stream.write_u16(data.len().try_into()?).await?;
    stream.write_all(&data).await?;
    let mut reply = vec![0; stream.read_u16().await? as usize];
    stream.read_exact(&mut reply).await?;
    let msg = Message::from_vec(&reply)?;
    ensure!(
        msg.id() == req.id()
            && msg.message_type() == MessageType::Response
            && msg.queries() == req.queries(),
        "mismatched reply"
    );
    ensure!(
        msg.response_code() == ResponseCode::NoError,
        "DNS: {}",
        msg.response_code()
    );
    for answer in msg.answers() {
        println!("{answer}")
    }
    Ok(())
}
