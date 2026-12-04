use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::IpNet;
use tokio::io::{copy_bidirectional, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::config::{RelayConfig, RouteConfig};
use crate::proto::{self, ClientMsg, RelayMsg};
use crate::tls;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Global cap on concurrent *unauthenticated* TLS handshakes. Without it, a
/// flood of half-open connections makes every accept spawn a task + buffers
/// before the peer has proven anything. The permit is held for the whole
/// handshake and released as soon as the connection is authenticated (or
/// dropped), so established tunnels are never throttled.
const PREAUTH_MAX: usize = 512;
const PREAUTH_WAIT: Duration = Duration::from_secs(5);

type DataStream = TlsStream<TcpStream>;

pub struct RelayHandle {
    pub control_addr: SocketAddr,
    pub data_addr: SocketAddr,
    pub routes: HashMap<String, SocketAddr>,
    route_state: HashMap<String, Arc<Route>>,
    tasks: Vec<JoinHandle<()>>,
}

impl RelayHandle {
    /// Wait until a client has claimed `name`. Useful for readiness probes.
    pub async fn wait_client(&self, name: &str, dur: Duration) -> bool {
        match self.route_state.get(name) {
            Some(route) => route.wait_online(dur).await,
            None => false,
        }
    }

    pub fn abort(&self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct State {
    routes: HashMap<String, Arc<Route>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<DataStream>>>,
    next_conn: AtomicU64,
    data_timeout: Duration,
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
    tx: mpsc::Sender<RelayMsg>,
}

pub async fn spawn(cfg: RelayConfig) -> Result<RelayHandle> {
    let acceptor = TlsAcceptor::from(tls::server_config(&cfg.cert, &cfg.key, &cfg.ca)?);

    let control_listener = TcpListener::bind(&cfg.control_listen)
        .await
        .with_context(|| format!("bind control {}", cfg.control_listen))?;
    let data_listener = TcpListener::bind(&cfg.data_listen)
        .await
        .with_context(|| format!("bind data {}", cfg.data_listen))?;
    let control_addr = control_listener.local_addr()?;
    let data_addr = data_listener.local_addr()?;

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
        });
        route_state.insert(name.clone(), route.clone());
        routes.insert(name.clone(), addr);
        route_listeners.push((route, listener));
    }

    let state = Arc::new(State {
        routes: route_state.clone(),
        pending: Mutex::new(HashMap::new()),
        next_conn: AtomicU64::new(1),
        data_timeout: Duration::from_millis(cfg.data_timeout_ms.max(100)),
        allow_clients: cfg.allow,
        deny_clients: cfg.deny,
        preauth: Arc::new(Semaphore::new(PREAUTH_MAX)),
    });

    let mut tasks = Vec::new();

    // Control listener: authenticated clients register routes here.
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
                            let _permit = permit;
                            if let Err(e) = handle_control(state, acceptor, tcp, peer).await {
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

    // Data listener: one TLS connection per proxied user connection.
    {
        let state = state.clone();
        let acceptor = acceptor.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                match data_listener.accept().await {
                    Ok((tcp, peer)) => {
                        let Some(permit) = preauth_slot(&state).await else {
                            debug!("preauth gate full, dropping data from {peer}");
                            continue;
                        };
                        let state = state.clone();
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = handle_data(state, acceptor, tcp, peer).await {
                                debug!("data {peer}: {e:#}");
                            }
                        });
                    }
                    Err(e) => {
                        warn!("data accept: {e}");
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

    Ok(RelayHandle {
        control_addr,
        data_addr,
        routes,
        route_state,
        tasks,
    })
}

async fn handle_control(
    state: Arc<State>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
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

    let tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .context("control TLS handshake timeout")??;

    let (mut rd, mut wr) = tokio::io::split(tls);
    let (tx, mut rx) = mpsc::channel::<RelayMsg>(256);
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if proto::write_json(&mut wr, &msg).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    info!("control connected from {peer}");
    let mut claimed: Vec<(String, u64)> = Vec::new();

    loop {
        let msg: ClientMsg = match proto::read_json(&mut rd).await {
            Ok(msg) => msg,
            Err(e) => {
                debug!("control {peer} read ended: {e:#}");
                break;
            }
        };

        match msg {
            ClientMsg::Register { name } => {
                if let Some(route) = state.routes.get(&name) {
                    let id = route.next_control.fetch_add(1, Ordering::SeqCst);
                    *route.control.lock().unwrap() = Some(ControlHandle { id, tx: tx.clone() });
                    route.online.store(true, Ordering::SeqCst);
                    route.notify.notify_waiters();
                    claimed.push((name.clone(), id));
                    info!("route '{name}' claimed by {peer}");
                    let _ = tx
                        .send(RelayMsg::RegisterAck {
                            name,
                            ok: true,
                            error: None,
                        })
                        .await;
                } else {
                    warn!("unknown route '{name}' from {peer}");
                    let _ = tx
                        .send(RelayMsg::RegisterAck {
                            name,
                            ok: false,
                            error: Some("unknown route".into()),
                        })
                        .await;
                }
            }
            ClientMsg::Ping { ts } => {
                let _ = tx.send(RelayMsg::Pong { ts }).await;
            }
            ClientMsg::Hello { .. } => {
                debug!("ignoring hello on control channel from {peer}");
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
    writer.abort();
    Ok(())
}

async fn handle_data(
    state: Arc<State>,
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    tcp.set_nodelay(true).ok();
    let mut tls = timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .context("data TLS handshake timeout")??;

    let msg: ClientMsg = timeout(HANDSHAKE_TIMEOUT, proto::read_json(&mut tls))
        .await
        .context("data hello timeout")??;

    let ClientMsg::Hello { conn_id } = msg else {
        anyhow::bail!("expected hello from {peer}");
    };

    let waiter = state.pending.lock().unwrap().remove(&conn_id);
    match waiter {
        Some(tx) => {
            if tx.send(tls).is_err() {
                debug!("conn {conn_id}: inbound side already gone");
            }
        }
        None => debug!("conn {conn_id}: no pending inbound (from {peer})"),
    }
    Ok(())
}

async fn handle_inbound(
    state: Arc<State>,
    route: Arc<Route>,
    mut inbound: TcpStream,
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

    let conn_id = state.next_conn.fetch_add(1, Ordering::SeqCst);
    let (tx, rx) = oneshot::channel();
    state.pending.lock().unwrap().insert(conn_id, tx);

    if control
        .tx
        .send(RelayMsg::Open {
            name: route.name.clone(),
            conn_id,
        })
        .await
        .is_err()
    {
        state.pending.lock().unwrap().remove(&conn_id);
        warn!("'{}' control channel closed", route.name);
        return;
    }

    match timeout(state.data_timeout, rx).await {
        Ok(Ok(mut data)) => match copy_bidirectional(&mut inbound, &mut data).await {
            Ok((up, down)) => debug!(
                "'{}' {peer} closed ({up} bytes up, {down} bytes down)",
                route.name
            ),
            Err(e) => debug!("'{}' {peer} copy error: {e}", route.name),
        },
        Ok(Err(_)) => debug!("'{}' {peer}: data waiter cancelled", route.name),
        Err(_) => {
            state.pending.lock().unwrap().remove(&conn_id);
            debug!("'{}' {peer}: data connection timeout", route.name);
        }
    }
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
