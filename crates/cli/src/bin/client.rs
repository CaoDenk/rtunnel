use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "rtunnel-client",
    version,
    about = "rtunnel client (reference implementation)"
)]
struct Args {
    #[arg(short, long, default_value = "client.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();
    let args = Args::parse();
    let cfg: rtunnel::config::ClientConfig = rtunnel::config::load(&args.config)?;
    let handle = rtunnel::client::spawn(cfg)?;

    tokio::signal::ctrl_c().await?;
    handle.abort();
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}
