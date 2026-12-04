use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "rtunnel-relay", version, about = "Public relay for rtunnel")]
struct Args {
    #[arg(short, long, default_value = "relay.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let cfg: rtunnel::config::RelayConfig = rtunnel::config::load(&args.config)?;
    let handle = rtunnel::relay::spawn(cfg).await?;

    tracing::info!(control = %handle.control_addr, data = %handle.data_addr, "relay listening");
    for (name, addr) in &handle.routes {
        tracing::info!("route '{name}' listening on {addr}");
    }

    tokio::signal::ctrl_c().await?;
    handle.abort();
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
