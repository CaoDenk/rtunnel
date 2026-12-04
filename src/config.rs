use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::Deserialize;

fn default_data_timeout_ms() -> u64 {
    5_000
}

fn default_reconnect_ms() -> u64 {
    1_000
}

fn default_heartbeat_ms() -> u64 {
    20_000
}

#[derive(Debug, Clone, Deserialize)]
pub struct RelayConfig {
    /// Where tunnel clients connect (mTLS control channel).
    pub control_listen: String,
    /// Where tunnel clients open per-connection data channels (mTLS).
    pub data_listen: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// CA used to verify client certificates.
    pub ca: PathBuf,
    /// Which source IPs may open a control connection. `None` means any.
    #[serde(default)]
    pub allow: Option<Vec<IpNet>>,
    /// Source IPs that are always rejected. Checked before `allow`, so a broad
    /// allow entry cannot silently swallow an explicit deny.
    #[serde(default)]
    pub deny: Option<Vec<IpNet>>,
    #[serde(default = "default_data_timeout_ms")]
    pub data_timeout_ms: u64,
    #[serde(default)]
    pub route: Vec<RouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RouteConfig {
    /// Logical name the client registers with.
    pub name: String,
    /// Public listen address for this service.
    pub listen: String,
    /// Which source IPs may use this service. `None` means any.
    #[serde(default)]
    pub allow: Option<Vec<IpNet>>,
    /// Source IPs that are always rejected. Checked before `allow`.
    #[serde(default)]
    pub deny: Option<Vec<IpNet>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClientConfig {
    /// host:port of the control listener.
    pub relay: String,
    /// host:port of the data listener (usually the same host, another port).
    pub data_relay: String,
    /// TLS server name to validate; must be present in the relay cert SANs.
    pub server_name: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
    #[serde(default = "default_reconnect_ms")]
    pub reconnect_ms: u64,
    #[serde(default = "default_heartbeat_ms")]
    pub heartbeat_ms: u64,
    #[serde(default)]
    pub service: Vec<ServiceConfig>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServiceConfig {
    /// Must match a `[[route]]` name on the relay.
    pub name: String,
    /// Local address the relay traffic is forwarded to.
    pub local: String,
}

pub fn load<T>(path: &Path) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
{
    let raw =
        fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
    toml::from_str(&raw).with_context(|| format!("parse config {}", path.display()))
}
