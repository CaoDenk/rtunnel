use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use tokio::io::copy_bidirectional;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{interval, sleep, timeout};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::config::ClientConfig;
use crate::proto::{self, ClientMsg, RelayMsg};
use crate::tls;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ClientHandle {
    tasks: Vec<JoinHandle<()>>,
}

impl ClientHandle {
    pub fn abort(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

pub fn spawn(cfg: ClientConfig) -> Result<ClientHandle> {
    let connector = TlsConnector::from(tls::client_config(&cfg.cert, &cfg.key, &cfg.ca)?);
    let task = tokio::spawn(run_forever(cfg, connector));
    Ok(ClientHandle { tasks: vec![task] })
}

async fn run_forever(cfg: ClientConfig, connector: TlsConnector) {
    loop {
        match run_once(&cfg, &connector).await {
            Ok(()) => info!("control connection closed"),
            Err(e) => warn!("control error: {e:#}"),
        }
        sleep(Duration::from_millis(cfg.reconnect_ms.max(200))).await;
    }
}

async fn run_once(cfg: &ClientConfig, connector: &TlsConnector) -> Result<()> {
    let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(&cfg.relay))
        .await
        .context("control connect timeout")??;
    tcp.set_nodelay(true).ok();

    let server_name = ServerName::try_from(cfg.server_name.clone())?;
    let tls = timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .context("control TLS timeout")??;

    let (mut rd, mut wr) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::channel::<ClientMsg>(256);
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if proto::write_json(&mut wr, &msg).await.is_err() {
                break;
            }
        }
    });

    let services: HashMap<String, String> = cfg
        .service
        .iter()
        .map(|s| (s.name.clone(), s.local.clone()))
        .collect();

    for svc in &cfg.service {
        tx.send(ClientMsg::Register {
            name: svc.name.clone(),
        })
        .await?;
    }

    let mut acked = 0usize;
    while acked < cfg.service.len() {
        let msg: RelayMsg = proto::read_json(&mut rd).await?;
        match msg {
            RelayMsg::RegisterAck { name, ok, error } => {
                if !ok {
                    anyhow::bail!(
                        "relay rejected route '{name}': {}",
                        error.unwrap_or_default()
                    );
                }
                info!("registered route '{name}'");
                acked += 1;
            }
            // A user may connect while we are still registering; serve it now.
            RelayMsg::Open { name, conn_id } => {
                spawn_data(connector.clone(), cfg, &services, name, conn_id);
            }
            RelayMsg::Error { message } => warn!("relay: {message}"),
            RelayMsg::Pong { .. } => {}
        }
    }
    info!("control established to {}", cfg.relay);

    let hb_tx = tx.clone();
    let heartbeat_ms = cfg.heartbeat_ms.max(1_000);
    let heartbeat = tokio::spawn(async move {
        let mut tick = interval(Duration::from_millis(heartbeat_ms));
        tick.tick().await; // consume the immediate first tick
        loop {
            tick.tick().await;
            let ts = now_ms();
            if hb_tx.send(ClientMsg::Ping { ts }).await.is_err() {
                break;
            }
        }
    });

    let result = async {
        loop {
            let msg: RelayMsg = proto::read_json(&mut rd).await?;
            match msg {
                RelayMsg::Open { name, conn_id } => {
                    spawn_data(connector.clone(), cfg, &services, name, conn_id);
                }
                RelayMsg::Error { message } => warn!("relay: {message}"),
                RelayMsg::Pong { .. } => {}
                RelayMsg::RegisterAck { name, ok, error } => {
                    if !ok {
                        warn!(
                            "late register failure for '{name}': {}",
                            error.unwrap_or_default()
                        );
                    }
                }
            }
        }
    }
    .await;

    heartbeat.abort();
    writer.abort();
    result
}

fn spawn_data(
    connector: TlsConnector,
    cfg: &ClientConfig,
    services: &HashMap<String, String>,
    name: String,
    conn_id: u64,
) {
    let Some(local) = services.get(&name).cloned() else {
        warn!("relay asked for unknown service '{name}'");
        return;
    };
    let data_relay = cfg.data_relay.clone();
    let server_name = cfg.server_name.clone();

    tokio::spawn(async move {
        let result = async {
            let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(&data_relay))
                .await
                .context("data connect timeout")??;
            tcp.set_nodelay(true).ok();

            let sni = ServerName::try_from(server_name)?;
            let mut tls = timeout(CONNECT_TIMEOUT, connector.connect(sni, tcp))
                .await
                .context("data TLS timeout")??;

            proto::write_json(&mut tls, &ClientMsg::Hello { conn_id }).await?;

            let mut local = timeout(CONNECT_TIMEOUT, TcpStream::connect(&local))
                .await
                .context("local connect timeout")??;
            local.set_nodelay(true).ok();

            copy_bidirectional(&mut tls, &mut local).await?;
            anyhow::Ok(())
        }
        .await;

        if let Err(e) = result {
            warn!("data '{name}' #{conn_id}: {e:#}");
        } else {
            debug!("data '{name}' #{conn_id} closed");
        }
    });
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
