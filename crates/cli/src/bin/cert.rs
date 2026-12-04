use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;

#[derive(Parser)]
#[command(
    name = "rtunnel-cert",
    version,
    about = "Generate a private CA, relay cert and client cert"
)]
struct Args {
    #[arg(short, long, default_value = "certs")]
    dir: PathBuf,
    /// DNS name or IP to put in the relay certificate SANs (repeatable).
    #[arg(long = "san")]
    sans: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let certs = rtunnel::cert::generate(&args.dir, &args.sans)?;
    println!("CA:          {}", certs.ca.display());
    println!("relay cert:  {}", certs.relay_cert.display());
    println!("relay key:   {}", certs.relay_key.display());
    println!("client cert: {}", certs.client_cert.display());
    println!("client key:  {}", certs.client_key.display());
    println!("\nCopy ca.crt + relay.crt/key to the relay host,");
    println!("and ca.crt + client.crt/key to the client host.");
    Ok(())
}
