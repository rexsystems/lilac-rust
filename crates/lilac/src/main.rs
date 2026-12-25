//! Lilac: a Minecraft proxy in Rust with built-in antibot, AntiVPN and firewall.

mod auth;
mod backend;
mod commands;
mod config;
mod forwarding;
mod initial;
mod old;
mod plugins;
mod proxy;
mod session;
mod shield;

use anyhow::{Context, Result};
use lilac_protocol::{minimessage, version};
use proxy::{Proxy, SessionCmd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "Usage: lilac [--config lilac.yml] [--data data] [--bind 0.0.0.0:25577]

  --config <file>   configuration file (created on first start)
  --data <dir>      folder for the firewall, AntiVPN lists and cache
  --bind <addr>     listen here instead of the bind in lilac.yml (hosting panels)
  --version         print the version";

fn main() -> Result<()> {
    let mut config_path = PathBuf::from("lilac.yml");
    // "data" by default; older setups that already have a "lilac" folder keep it.
    // (A folder called "lilac" can't sit next to a binary called "lilac".)
    let mut data_dir = if std::path::Path::new("lilac").is_dir() {
        PathBuf::from("lilac")
    } else {
        PathBuf::from("data")
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--config" | "-c" => config_path = args.next().context("--config needs a file")?.into(),
            "--data" | "-d" => data_dir = args.next().context("--data needs a folder")?.into(),
            "--bind" | "-b" => {
                config::Config::set_bind_override(args.next().context("--bind needs an address")?)?
            }
            "--version" | "-V" => {
                println!(
                    "Lilac {} (Minecraft {})",
                    env!("CARGO_PKG_VERSION"),
                    version::range_label()
                );
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            other => anyhow::bail!("unknown argument {other}\n\n{USAGE}"),
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(config_path, data_dir))
}

async fn run(config_path: PathBuf, data_dir: PathBuf) -> Result<()> {
    let cfg = config::Config::load_or_create(&config_path)?;
    let bind = cfg.bind.clone();
    if !cfg.online_mode {
        tracing::warn!("online-mode is off: anyone can join with any name");
    }
    if cfg.forwarding.mode == config::ForwardingMode::Legacy {
        tracing::warn!(
            "Legacy forwarding is on: make sure only Lilac can reach your backend servers"
        );
    }
    let proxy = Proxy::new(cfg, config_path, data_dir)?;
    if proxy.config().antivpn.enabled && !proxy.antivpn.is_active() {
        tracing::warn!(
            "AntiVPN is enabled but no service or GeoIP database is set up, so it does nothing"
        );
    }

    proxy.plugins().load_all().await;

    let listener = TcpListener::bind(&bind)
        .await
        .with_context(|| format!("could not listen on {bind}"))?;
    tracing::info!(
        "Lilac {} listening on {bind} (Minecraft {})",
        env!("CARGO_PKG_VERSION"),
        version::range_label()
    );

    // Once a second: attack mode and cleanup.
    let ticker = proxy.clone();
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(1));
        loop {
            t.tick().await;
            ticker.shield.tick();
        }
    });

    let (stop_tx, mut stop_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(console(proxy.clone(), stop_tx.clone()));
    let ctrl_c = stop_tx.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = ctrl_c.send(()).await;
    });

    loop {
        tokio::select! {
            _ = stop_rx.recv() => break,
            accepted = listener.accept() => {
                let (stream, addr) = match accepted {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::warn!("accept failed: {e}");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Some(guard) = proxy.shield.on_accept(addr.ip()) else { continue };
                tokio::spawn(initial::handle(proxy.clone(), stream, addr, guard));
            }
        }
    }

    tracing::info!("Stopping Lilac");
    let msg = minimessage::parse("<red>The proxy is restarting.");
    for p in proxy.players.iter() {
        p.send(SessionCmd::Kick(msg.clone()));
    }
    for _ in 0..30 {
        if proxy.players.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    proxy.plugins().stop().await;
    Ok(())
}

async fn console(proxy: Arc<Proxy>, stop: tokio::sync::mpsc::Sender<()>) {
    let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let line = line.trim().trim_start_matches('/');
        if line.is_empty() {
            continue;
        }
        let mut words: Vec<&str> = line.split_whitespace().collect();
        match words[0].to_ascii_lowercase().as_str() {
            "stop" | "end" | "shutdown" => {
                let _ = stop.send(()).await;
                return;
            }
            "lilac" | "rxc" => {
                words.remove(0);
            }
            "glist" => words[0] = "list",
            label => {
                let args: Vec<String> = words[1..].iter().map(|w| w.to_string()).collect();
                if proxy
                    .plugins()
                    .run_command(&proxy, label, None, &args)
                    .is_some()
                {
                    continue;
                }
            }
        }
        for c in commands::admin(&proxy, &commands::Sender::Console, &words).await {
            println!("{}", c.plain());
        }
    }
}
