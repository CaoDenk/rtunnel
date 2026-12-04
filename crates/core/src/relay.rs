use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ipnet::IpNet;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{RelayConfig, RouteConfig};
use crate::flow::SendWindow;
use crate::proto::{self, ClientMsg, Packet, RelayMsg};
use crate::tls;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Global cap on concurrent *unauthenticated* TLS handshakes. The permit is
/// released as soon as the TLS handshake finishes, so established tunnels are
/// never throttled.
const PREAUTH_MAX: usize = 512;
const PREAUTH_WAIT: Duration = Duration::from_secs(5);

/// Outbound control/data packets waiting for the TLS writer.
const CONTROL_QUEUE: usize = 64;
/// Per-stream inbound frames. A stream that cannot keep up is reset instead of
/// stalling every other stream on the connection.
const STREAM_QUEUE: usize = 32;
/// Read size for user sockets. Frames are capped at 64 KiB by the protocol.
const DATA_CHUNK: usize = 16 * 1024;

/// Status endpoint request cap and timeout. The endpoint is intentionally tiny.
const STATUS_REQUEST_MAX: usize = 8 * 1024;
const STATUS_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// JSON snapshot returned by the relay's `/status` endpoint.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RelayStatus {
    pub control_listen: String,
    pub status_listen: Option<String>,
    pub uptime_secs: u64,
    pub routes: BTreeMap<String, RouteStatus>,
}

/// Per-route counters and state in a [`RelayStatus`] snapshot.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RouteStatus {
    pub listen: String,
    pub client_online: bool,
    pub active_connections: u64,
    pub total_connections: u64,
    pub bytes_from_users: u64,
    pub bytes_to_users: u64,
}

pub struct RelayHandle {
    pub control_addr: SocketAddr,
    pub routes: HashMap<String, SocketAddr>,
    /// Bound address of the optional `/status` listener.
    pub status_addr: Option<SocketAddr>,
    shared: Arc<StatusShared>,
    tasks: Vec<JoinHandle<()>>,
}

impl RelayHandle {
    /// Wait until a client has claimed `name`. Useful for readiness probes.
    pub async fn wait_client(&self, name: &str, dur: Duration) -> bool {
        match self.shared.routes.get(name) {
            Some(route) => route.wait_online(dur).await,
            None => false,
        }
    }

    /// Current counters and connection state, also served at `/status`.
    pub fn status(&self) -> RelayStatus {
        self.shared.snapshot()
    }

    pub fn abort(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct StatusShared {
    control_addr: SocketAddr,
    status_addr: Option<SocketAddr>,
    started_at: Instant,
    routes: HashMap<String, Arc<Route>>,
    routes_addr: HashMap<String, SocketAddr>,
}

impl StatusShared {
    fn snapshot(&self) -> RelayStatus {
        let routes = self
            .routes
            .iter()
            .map(|(name, route)| {
                let listen = self
                    .routes_addr
                    .get(name)
                    .map(ToString::to_string)
                    .unwrap_or_default();
                let stats = &route.stats;
                (
                    name.clone(),
                    RouteStatus {
                        listen,
                        client_online: route.online.load(Ordering::Relaxed),
                        active_connections: stats.active.load(Ordering::Relaxed),
                        total_connections: stats.total.load(Ordering::Relaxed),
                        bytes_from_users: stats.bytes_from_users.load(Ordering::Relaxed),
                        bytes_to_users: stats.bytes_to_users.load(Ordering::Relaxed),
                    },
                )
            })
            .collect();
        RelayStatus {
            control_listen: self.control_addr.to_string(),
            status_listen: self.status_addr.map(|addr| addr.to_string()),
            uptime_secs: self.started_at.elapsed().as_secs(),
            routes,
        }
    }
}

struct State {
    routes: HashMap<String, Arc<Route>>,
    next_stream: AtomicU64,
    allow_clients: Option<Vec<IpNet>>,
    deny_clients: Option<Vec<IpNet>>,
    preauth: Arc<Semaphore>,
}

struct Route {
    name: String,
    allow: Option<Vec<IpNet>>,
    deny: Option<Vec<IpNet>>,
    control: Mutex<Option<ControlHandle>>,
    next_control: AtomicU64,
    online: AtomicBool,
    notify: Notify,
    stats: Arc<RouteStats>,
}

#[derive(Default)]
struct RouteStats {
    active: AtomicU64,
    total: AtomicU64,
    bytes_from_users: AtomicU64,
    bytes_to_users: AtomicU64,
}

/// Decrements the active stream count even when the pump task is aborted.
struct ActiveGuard(Arc<RouteStats>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Route {
    async fn wait_online(&self, dur: Duration) -> bool {
        // Register the waiter before checking so we cannot miss a notification.
        let notified = self.notify.notified();
        if self.online.load(Ordering::SeqCst) {
            return true;
        }
        timeout(dur, notified).await.is_ok() && self.online.load(Ordering::SeqCst)
    }
}

#[derive(Clone)]
struct ControlHandle {
    id: u64,
    tx: mpsc::Sender<Packet>,
    streams: Arc<Mutex<HashMap<u64, StreamEntry>>>,
}

struct StreamEntry {
    tx: mpsc::Sender<StreamEvent>,
    /// Credit for data this side sends to the peer.
    window: Arc<SendWindow>,
    /// Filled in right after the user pump is spawned. `None` means the entry
    /// was inserted but the task handle is not stored yet.
    task: Option<JoinHandle<()>>,
}

enum StreamEvent {
    Data(Vec<u8>),
    Fin,
}

pub async fn spawn(cfg: RelayConfig) -> Result<RelayHandle> {
    let started_at = Instant::now();
    let acceptor = TlsAcceptor::from(tls::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);

    let control_listener = TcpListener::bind(&cfg.control_listen)
        .await
        .with_context(|| format!("bind control {}", cfg.control_listen))?;
    let control_addr = control_listener.local_addr()?;

    let (status_listener, status_addr) = match cfg.status_listen.as_deref() {
        Some(addr) => {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind status {addr}"))?;
            let local = listener.local_addr()?;
            (Some(listener), Some(local))
        }
        None => (None, None),
    };

    let mut route_state = HashMap::new();
    let mut routes = HashMap::new();
    let mut route_listeners = Vec::new();
    for RouteConfig {
        name,
        listen,
        allow,
        deny,
    } in cfg.route
    {
        let listener = TcpListener::bind(&listen)
            .await
            .with_context(|| format!("bind route '{name}' at {listen}"))?;
        let addr = listener.local_addr()?;
        let route = Arc::new(Route {
            name: name.clone(),
            allow,
            deny,
            control: Mutex::new(None),
            next_control: AtomicU64::new(1),
            online: AtomicBool::new(false),
            notify: Notify::new(),
            stats: Arc::new(RouteStats::default()),
        });
        route_state.insert(name.clone(), route.clone());
        routes.insert(name.clone(), addr);
        route_listeners.push((route, listener));
    }

    let shared = Arc::new(StatusShared {
        control_addr,
        status_addr,
        started_at,
        routes: route_state.clone(),
        routes_addr: routes.clone(),
    });

    let state = Arc::new(State {
        routes: route_state.clone(),
        next_stream: AtomicU64::new(1),
        allow_clients: cfg.allow,
        deny_clients: cfg.deny,
        preauth: Arc::new(Semaphore::new(PREAUTH_MAX)),
    });

    let mut tasks = Vec::new();

    // Control listener: authenticated clients register routes here, and all
    // proxied data streams are multiplexed over this same connection.
    {
        let state = state.clone();
        let acceptor = acceptor.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match control_listener.accept().await {
                    Ok((tcp, peer)) => {
                        let Some(permit) = preauth_slot(&state).await else {
                            debug!("preauth gate full, dropping control from {peer}");
                            continue;
                        };
                        let state = state.clone();
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_control(state, acceptor, tcp, peer, permit).await
                            {
                                debug!("control {peer}: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("control accept: {e}");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }));
    }

    // One public listener per configured route.
    for (route, listener) in route_listeners {
        let state = state.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((tcp, peer)) => {
                        let state = state.clone();
                        let route = route.clone();
                        tokio::spawn(handle_inbound(state, route, tcp, peer));
                    }
                    Err(e) => {
                        warn!("route '{}' accept: {e}", route.name);
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }));
    }

    if let Some(listener) = status_listener {
        let shared = shared.clone();
        tasks.push(tokio::spawn(async move {
            serve_status(listener, shared).await;
        }));
    }

    Ok(RelayHandle {
        control_addr,
        routes,
        status_addr,
        shared,
        tasks,
    })
}

async fn serve_status(listener: TcpListener, shared: Arc<StatusShared>) {
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_status(sock, shared).await {
                        debug!("status {peer}: {e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("status accept: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn handle_status(mut sock: TcpStream, shared: Arc<StatusShared>) -> Result<()> {
    sock.set_nodelay(true).ok();

    let deadline = tokio::time::Instant::now() + STATUS_REQUEST_TIMEOUT;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if buf.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buf.len() >= STATUS_REQUEST_MAX {
            return Ok(());
        }
        let n = timeout_at(deadline, sock.read(&mut chunk))
            .await
            .context("status request timeout")??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let request = String::from_utf8_lossy(&buf);
    let mut parts = request.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let (status, content_type, body) = if method == "GET" && path == "/status" {
        match serde_json::to_vec(&shared.snapshot()) {
            Ok(body) => ("200 OK", "application/json", body),
            Err(e) => {
                warn!("serialize status: {e}");
                (
                    "500 Internal Server Error",
                    "text/plain; charset=utf-8",
                    b"internal error\n".to_vec(),
                )
            }
        }
    } else {
        (
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found\n".to_vec(),
        )
    };

    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(&body).await?;
    let _ = sock.shutdown().await;
    Ok(())
}

async fn handle_control(
    state: Arc<State>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    if !ip_allowed(
        &state.allow_clients,
        &state.deny_clients,
        peer.ip().to_canonical(),
    ) {
        warn!("reject control from {peer}: not in allow list");
        return Ok(());
    }
    tcp.set_nodelay(true).ok();

    let tls = {
        // The permit only covers the unauthenticated handshake.
        let _permit = permit;
        timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
            .await
            .context("control TLS handshake timeout")??
    };

    let (mut rd, mut wr) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::channel::<Packet>(CONTROL_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(packet) = rx.recv().await {
            if proto::write_packet(&mut wr, &packet).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    let streams: Arc<Mutex<HashMap<u64, StreamEntry>>> = Arc::new(Mutex::new(HashMap::new()));

    info!("control connected from {peer}");
    let mut claimed: Vec<(String, u64)> = Vec::new();

    loop {
        let packet = match proto::read_packet(&mut rd).await {
            Ok(packet) => packet,
            Err(e) => {
                debug!("control {peer} read ended: {e:#}");
                break;
            }
        };

        match packet.kind {
            proto::KIND_CONTROL => {
                let msg: ClientMsg = match serde_json::from_slice(&packet.body) {
                    Ok(msg) => msg,
                    Err(e) => {
                        warn!("bad control frame from {peer}: {e}");
                        break;
                    }
                };

                match msg {
                    ClientMsg::Register { name } => {
                        if let Some(route) = state.routes.get(&name) {
                            let id = route.next_control.fetch_add(1, Ordering::SeqCst);
                            *route.control.lock().unwrap() = Some(ControlHandle {
                                id,
                                tx: tx.clone(),
                                streams: streams.clone(),
                            });
                            route.online.store(true, Ordering::SeqCst);
                            route.notify.notify_waiters();
                            claimed.push((name.clone(), id));
                            info!("route '{name}' claimed by {peer}");
                            let ack = proto::control_packet(&RelayMsg::RegisterAck {
                                name,
                                ok: true,
                                error: None,
                            })?;
                            if tx.send(ack).await.is_err() {
                                break;
                            }
                        } else {
                            warn!("unknown route '{name}' from {peer}");
                            let ack = proto::control_packet(&RelayMsg::RegisterAck {
                                name,
                                ok: false,
                                error: Some("unknown route".into()),
                            })?;
                            if tx.send(ack).await.is_err() {
                                break;
                            }
                        }
                    }
                    ClientMsg::Ping { ts } => {
                        let pong = proto::control_packet(&RelayMsg::Pong { ts })?;
                        if tx.send(pong).await.is_err() {
                            break;
                        }
                    }
                }
            }
            proto::KIND_DATA => {
                let Some((stream_id, flags, data)) = proto::decode_data(&packet.body) else {
                    warn!("bad data frame from {peer}");
                    break;
                };
                if !dispatch_stream(&streams, &tx, stream_id, flags, data).await {
                    warn!("bad data flags from {peer}");
                    break;
                }
            }
            other => {
                warn!("unknown packet kind {other} from {peer}");
                break;
            }
        }
    }

    for (name, id) in claimed {
        if let Some(route) = state.routes.get(&name) {
            let mut guard = route.control.lock().unwrap();
            if guard.as_ref().map(|c| c.id) == Some(id) {
                *guard = None;
                route.online.store(false, Ordering::SeqCst);
                info!("route '{name}' released");
            }
        }
    }

    // Abort every user pump so a blocked user write cannot outlive the control
    // connection. Dropping the entry also closes its inbound channel.
    let pending: Vec<_> = {
        let mut guard = streams.lock().unwrap();
        guard.drain().map(|(_, entry)| entry).collect()
    };
    for entry in pending {
        if let Some(task) = entry.task {
            task.abort();
        }
    }

    writer.abort();
    Ok(())
}

async fn dispatch_stream(
    streams: &Arc<Mutex<HashMap<u64, StreamEntry>>>,
    control_tx: &mpsc::Sender<Packet>,
    stream_id: u64,
    flags: u8,
    data: &[u8],
) -> bool {
    // RST aborts the stream immediately. Aborting the task also cancels any
    // pending window wait, so a reset stream cannot linger.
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

async fn handle_inbound(
    state: Arc<State>,
    route: Arc<Route>,
    inbound: TcpStream,
    peer: SocketAddr,
) {
    let ip = peer.ip().to_canonical();
    if !ip_allowed(&route.allow, &route.deny, ip) {
        info!("deny user {peer} -> '{}'", route.name);
        return;
    }
    inbound.set_nodelay(true).ok();

    let control = { route.control.lock().unwrap().clone() };
    let Some(control) = control else {
        warn!("'{}' has no client, dropping {peer}", route.name);
        return;
    };

    let stream_id = state.next_stream.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = mpsc::channel::<StreamEvent>(STREAM_QUEUE);
    let window = Arc::new(SendWindow::new());
    control.streams.lock().unwrap().insert(
        stream_id,
        StreamEntry {
            tx,
            window: window.clone(),
            task: None,
        },
    );

    let open = match proto::control_packet(&RelayMsg::Open {
        name: route.name.clone(),
        stream_id,
    }) {
        Ok(packet) => packet,
        Err(e) => {
            remove_stream(&control.streams, stream_id);
            warn!("'{}' encode open: {e:#}", route.name);
            return;
        }
    };

    // Send `open` before the user pump starts reading, otherwise the client
    // could receive DATA for a stream it has not created yet.
    if control.tx.send(open).await.is_err() {
        remove_stream(&control.streams, stream_id);
        warn!("'{}' control channel closed", route.name);
        return;
    }

    // The client may have reset the stream (or the control connection may have
    // died) while `open` was in flight.
    if !control.streams.lock().unwrap().contains_key(&stream_id) {
        return;
    }

    let task = tokio::spawn(pump_user(
        control.streams.clone(),
        control.tx.clone(),
        window,
        route,
        stream_id,
        inbound,
        rx,
    ));

    // The pump can finish (and remove its own entry) before we store the
    // handle. In that case there is nothing to abort.
    {
        let mut guard = control.streams.lock().unwrap();
        if let Some(entry) = guard.get_mut(&stream_id) {
            entry.task = Some(task);
        } else {
            task.abort();
        }
    }
}

async fn pump_user(
    streams: Arc<Mutex<HashMap<u64, StreamEntry>>>,
    control_tx: mpsc::Sender<Packet>,
    window: Arc<SendWindow>,
    route: Arc<Route>,
    stream_id: u64,
    mut user: TcpStream,
    mut rx: mpsc::Receiver<StreamEvent>,
) {
    route.stats.total.fetch_add(1, Ordering::Relaxed);
    route.stats.active.fetch_add(1, Ordering::Relaxed);
    let _active = ActiveGuard(route.stats.clone());

    let mut buf = vec![0u8; DATA_CHUNK];
    let mut user_eof = false;
    let mut peer_fin = false;

    loop {
        tokio::select! {
            res = user.read(&mut buf), if !user_eof => {
                match res {
                    Ok(0) => {
                        user_eof = true;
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
                        route
                            .stats
                            .bytes_from_users
                            .fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        debug!("'{}' #{} user read: {e}", route.name, stream_id);
                        let _ = control_tx
                            .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                            .await;
                        break;
                    }
                }
            }
            event = rx.recv() => {
                match event {
                    Some(StreamEvent::Data(data)) => {
                        let n = data.len();
                        if user.write_all(&data).await.is_err() {
                            let _ = control_tx
                                .send(proto::data_packet(stream_id, proto::FLAG_RST, &[]))
                                .await;
                            break;
                        }
                        route
                            .stats
                            .bytes_to_users
                            .fetch_add(n as u64, Ordering::Relaxed);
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
                        let _ = user.shutdown().await;
                    }
                    None => break,
                }
            }
        }

        if user_eof && peer_fin {
            break;
        }
    }

    streams.lock().unwrap().remove(&stream_id);
}

fn ip_allowed(allow: &Option<Vec<IpNet>>, deny: &Option<Vec<IpNet>>, ip: IpAddr) -> bool {
    // Deny first: a broad `allow` (e.g. 0.0.0.0/0) must never swallow an
    // explicit deny entry.
    if let Some(list) = deny {
        if list.iter().any(|net| net.contains(&ip)) {
            return false;
        }
    }
    match allow {
        None => true,
        Some(list) => list.iter().any(|net| net.contains(&ip)),
    }
}

/// Bound the number of TLS handshakes in flight. Callers hold the permit until
/// the peer is authenticated, then drop it.
async fn preauth_slot(state: &State) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match timeout(PREAUTH_WAIT, state.preauth.clone().acquire_owned()).await {
        Ok(Ok(permit)) => Some(permit),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching() {
        let allow: Option<Vec<IpNet>> = Some(vec!["10.0.0.0/8".parse().unwrap()]);
        assert!(ip_allowed(&allow, &None, "10.1.2.3".parse().unwrap()));
        assert!(!ip_allowed(&allow, &None, "192.168.1.1".parse().unwrap()));
        assert!(ip_allowed(&None, &None, "1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn deny_wins_over_allow() {
        let allow: Option<Vec<IpNet>> = Some(vec!["0.0.0.0/0".parse().unwrap()]);
        let deny: Option<Vec<IpNet>> = Some(vec!["10.9.0.0/16".parse().unwrap()]);
        assert!(ip_allowed(&allow, &deny, "10.1.2.3".parse().unwrap()));
        assert!(!ip_allowed(&allow, &deny, "10.9.1.1".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_is_canonicalized() {
        let ip: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(ip.to_canonical().to_string(), "127.0.0.1");
    }
}
