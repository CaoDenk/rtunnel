use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{interval, sleep, timeout};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::config::ClientConfig;
use crate::flow::SendWindow;
use crate::proto::{self, ClientMsg, Packet, RelayMsg};
use crate::tls;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Outbound control/data packets waiting for the TLS writer.
const CONTROL_QUEUE: usize = 64;
/// Per-stream inbound frames. A stream that cannot keep up is reset instead of
/// stalling every other stream on the connection.
const STREAM_QUEUE: usize = 32;
/// Read size for local service sockets.
const DATA_CHUNK: usize = 16 * 1024;

pub struct ClientHandle {
    tasks: Vec<JoinHandle<()>>,
}

struct StreamEntry {
    tx: mpsc::Sender<StreamEvent>,
    /// Credit for data this side sends to the peer.
    window: Arc<SendWindow>,
    /// Filled in right after the stream task is spawned.
    task: Option<JoinHandle<()>>,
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
    let (tx, mut rx) = mpsc::channel::<Packet>(CONTROL_QUEUE);

    // Long-lived helpers. A JoinSet only holds two tasks, so completed-task
    // accumulation is not a concern; dropping it aborts both on cancellation.
    let mut aux = JoinSet::new();
    aux.spawn(async move {
        while let Some(packet) = rx.recv().await {
            if proto::write_packet(&mut wr, &packet).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let services: HashMap<String, String> = cfg
        .service
        .iter()
        .map(|s| (s.name.clone(), s.local.clone()))
        .collect();

    let streams: Arc<Mutex<HashMap<u64, StreamEntry>>> = Arc::new(Mutex::new(HashMap::new()));

    let result = run_session(cfg, &mut rd, &tx, &mut aux, &streams, &services).await;

    aux.abort_all();

    let pending: Vec<_> = {
        let mut guard = streams.lock().unwrap();
        guard.drain().map(|(_, entry)| entry).collect()
    };
    for entry in pending {
        if let Some(task) = entry.task {
            task.abort();
        }
    }

    result
}

async fn run_session<R>(
    cfg: &ClientConfig,
    rd: &mut R,
    tx: &mpsc::Sender<Packet>,
    aux: &mut JoinSet<()>,
    streams: &Arc<Mutex<HashMap<u64, StreamEntry>>>,
    services: &HashMap<String, String>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    for svc in &cfg.service {
        let register = proto::control_packet(&ClientMsg::Register {
            name: svc.name.clone(),
        })?;
        tx.send(register).await?;
    }

    let mut acked = 0usize;
    while acked < cfg.service.len() {
        let packet = proto::read_packet(&mut *rd).await?;
        match packet.kind {
            proto::KIND_CONTROL => {
                let msg: RelayMsg = serde_json::from_slice(&packet.body)?;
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
                    RelayMsg::Open { name, stream_id } => {
                        handle_open(streams.clone(), tx.clone(), services, name, stream_id).await;
                    }
                    RelayMsg::Error { message } => warn!("relay: {message}"),
                    RelayMsg::Pong { .. } => {}
                }
            }
            proto::KIND_DATA => {
                if !dispatch_stream(streams, tx, &packet.body).await {
                    anyhow::bail!("bad data frame from relay");
                }
            }
            other => anyhow::bail!("unknown packet kind {other}"),
        }
    }
    info!("control established to {}", cfg.relay);

    let hb_tx = tx.clone();
    let heartbeat_ms = cfg.heartbeat_ms.max(1_000);
    aux.spawn(async move {
        let mut tick = interval(Duration::from_millis(heartbeat_ms));
        tick.tick().await; // consume the immediate first tick
        loop {
            tick.tick().await;
            let ts = now_ms();
            let Ok(ping) = proto::control_packet(&ClientMsg::Ping { ts }) else {
                break;
            };
            if hb_tx.send(ping).await.is_err() {
                break;
            }
        }
    });

    loop {
        let packet = proto::read_packet(&mut *rd).await?;
        match packet.kind {
            proto::KIND_CONTROL => {
                let msg: RelayMsg = serde_json::from_slice(&packet.body)?;
                match msg {
                    RelayMsg::Open { name, stream_id } => {
                        handle_open(streams.clone(), tx.clone(), services, name, stream_id).await;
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
            proto::KIND_DATA => {
                if !dispatch_stream(streams, tx, &packet.body).await {
                    anyhow::bail!("bad data frame from relay");
                }
            }
            other => anyhow::bail!("unknown packet kind {other}"),
        }
    }
}

async fn handle_open(
    streams: Arc<Mutex<HashMap<u64, StreamEntry>>>,
    control_tx: mpsc::Sender<Packet>,
    services: &HashMap<String, String>,
    name: String,
    stream_id: u64,
) {
    let Some(local) = services.get(&name).cloned() else {
        warn!("relay asked for unknown service '{name}'");
        let _ = control_tx
            .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
            .await;
        return;
    };

    let (event_tx, event_rx) = mpsc::channel::<StreamEvent>(STREAM_QUEUE);
    let window = Arc::new(SendWindow::new());
    streams.lock().unwrap().insert(
        stream_id,
        StreamEntry {
            tx: event_tx,
            window: window.clone(),
            task: None,
        },
    );

    // A reset or control loss may have removed the stream already.
    if !streams.lock().unwrap().contains_key(&stream_id) {
        return;
    }

    let streams_for_task = streams.clone();
    let task = tokio::spawn(async move {
        let result = run_stream(control_tx, local, window, stream_id, event_rx).await;
        streams_for_task.lock().unwrap().remove(&stream_id);
        if let Err(e) = result {
            warn!("stream '{name}' #{stream_id}: {e:#}");
        } else {
            debug!("stream '{name}' #{stream_id} closed");
        }
    });

    // The stream can finish before we store the handle. In that case the entry
    // is already gone and there is nothing to abort.
    {
        let mut guard = streams.lock().unwrap();
        if let Some(entry) = guard.get_mut(&stream_id) {
            entry.task = Some(task);
        } else {
            task.abort();
        }
    }
}

async fn run_stream(
    control_tx: mpsc::Sender<Packet>,
    local: String,
    window: Arc<SendWindow>,
    stream_id: u64,
    mut rx: mpsc::Receiver<StreamEvent>,
) -> Result<()> {
    let mut local = match timeout(CONNECT_TIMEOUT, TcpStream::connect(&local)).await {
        Ok(Ok(sock)) => sock,
        Ok(Err(e)) => {
            let _ = control_tx
                .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                .await;
            return Err(e).context("local connect");
        }
        Err(_) => {
            let _ = control_tx
                .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                .await;
            anyhow::bail!("local connect timeout");
        }
    };
    local.set_nodelay(true).ok();

    let mut buf = vec![0u8; DATA_CHUNK];
    let mut local_eof = false;
    let mut peer_fin = false;

    loop {
        tokio::select! {
            res = local.read(&mut buf), if !local_eof => {
                match res {
                    Ok(0) => {
                        local_eof = true;
                        if control_tx
                            .send(proto::data_packet(stream_id, proto::FLAG_FIN, &[]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Ok(n) => {
                        window.acquire(n).await;
                        if control_tx
                            .send(proto::data_packet(stream_id, proto::FLAG_DATA, &buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = control_tx
                            .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                            .await;
                        return Err(e).context("local read");
                    }
                }
            }
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Data(data)) => {
                        let n = data.len();
                        if local.write_all(&data).await.is_err() {
                            let _ = control_tx
                                .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                                .await;
                            return Err(anyhow::anyhow!("local write failed"));
                        }
                        if n > 0
                            && control_tx
                                .send(proto::window_packet(stream_id, n as u32))
                                .await
                                .is_err()
                        {
                            break;
                        }
                    }
                    Some(StreamEvent::Fin) => {
                        peer_fin = true;
                        let _ = local.shutdown().await;
                    }
                    None => break,
                }
            }
        }

        if local_eof && peer_fin {
            break;
        }
    }

    Ok(())
}

async fn dispatch_stream(
    streams: &Arc<Mutex<HashMap<u64, StreamEntry>>>,
    control_tx: &mpsc::Sender<Packet>,
    body: &[u8],
) -> bool {
    let Some((stream_id, flags, data)) = proto::decode_data(body) else {
        warn!("bad data frame from relay");
        return false;
    };

    // RST aborts the stream immediately, including a pending window wait.
    if flags == proto::FLAG_RST {
        if !data.is_empty() {
            warn!("RST with payload on stream {stream_id}");
            return false;
        }
        remove_stream(streams, stream_id);
        return true;
    }

    // WINDOW only updates credit; it never reaches the stream task's queue.
    if flags == proto::FLAG_WINDOW {
        let Some(bytes) = proto::decode_window(data) else {
            warn!("bad WINDOW frame on stream {stream_id}");
            return false;
        };
        let window = {
            let guard = streams.lock().unwrap();
            guard.get(&stream_id).map(|entry| entry.window.clone())
        };
        if let Some(window) = window {
            window.add(bytes as usize);
        } else {
            debug!("window for unknown stream {stream_id}");
        }
        return true;
    }

    let event = match flags {
        proto::FLAG_DATA => StreamEvent::Data(data.to_vec()),
        proto::FLAG_FIN => {
            if !data.is_empty() {
                warn!("FIN with payload on stream {stream_id}");
                return false;
            }
            StreamEvent::Fin
        }
        other => {
            warn!("unknown data flags {other} on stream {stream_id}");
            return false;
        }
    };

    let sender = {
        let guard = streams.lock().unwrap();
        guard.get(&stream_id).map(|entry| entry.tx.clone())
    };
    let Some(sender) = sender else {
        debug!("data for unknown stream {stream_id}");
        return true;
    };

    match sender.try_send(event) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            warn!("stream {stream_id} backlog, resetting");
            remove_stream(streams, stream_id);
            let _ = control_tx
                .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                .await;
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            remove_stream(streams, stream_id);
        }
    }
    true
}

fn remove_stream(streams: &Arc<Mutex<HashMap<u64, StreamEntry>>>, stream_id: u64) {
    if let Some(entry) = streams.lock().unwrap().remove(&stream_id) {
        if let Some(task) = entry.task {
            task.abort();
        }
    }
}

enum StreamEvent {
    Data(Vec<u8>),
    Fin,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
