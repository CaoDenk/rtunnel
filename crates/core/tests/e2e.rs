use std::net::SocketAddr;
use std::time::Duration;

use ipnet::IpNet;
use rtunnel::cert::Certs;
use rtunnel::config::{ClientConfig, RelayConfig, RouteConfig, ServiceConfig};
use rtunnel::relay::RelayHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

fn make_certs(dir: &std::path::Path) -> Certs {
    rtunnel::cert::generate(dir, &["localhost".to_string(), "127.0.0.1".to_string()]).unwrap()
}

fn route_cfg(name: &str, allow: Option<Vec<IpNet>>, deny: Option<Vec<IpNet>>) -> RouteConfig {
    RouteConfig {
        name: name.into(),
        listen: "127.0.0.1:0".into(),
        allow,
        deny,
    }
}

fn relay_cfg_with_routes(certs: &Certs, routes: Vec<RouteConfig>) -> RelayConfig {
    RelayConfig {
        control_listen: "127.0.0.1:0".into(),
        cert: certs.relay_cert.clone(),
        key: certs.relay_key.clone(),
        ca: certs.ca.clone(),
        allow: None,
        deny: None,
        route: routes,
    }
}

fn relay_cfg(certs: &Certs, allow: Option<Vec<IpNet>>, deny: Option<Vec<IpNet>>) -> RelayConfig {
    relay_cfg_with_routes(certs, vec![route_cfg("api", allow, deny)])
}

fn client_cfg_with_services(
    certs: &Certs,
    relay: &RelayHandle,
    services: Vec<ServiceConfig>,
) -> ClientConfig {
    ClientConfig {
        relay: relay.control_addr.to_string(),
        server_name: "localhost".into(),
        cert: certs.client_cert.clone(),
        key: certs.client_key.clone(),
        ca: certs.ca.clone(),
        reconnect_ms: 200,
        heartbeat_ms: 1_000,
        service: services,
    }
}

fn client_cfg(certs: &Certs, relay: &RelayHandle, local: SocketAddr) -> ClientConfig {
    client_cfg_with_services(
        certs,
        relay,
        vec![ServiceConfig {
            name: "api".into(),
            local: local.to_string(),
        }],
    )
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

async fn prefix_server(prefix: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let mut out = prefix.to_vec();
                out.extend_from_slice(&buf[..n]);
                let _ = sock.write_all(&out).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn read_until_eof_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut data = Vec::new();
                if sock.read_to_end(&mut data).await.is_err() {
                    return;
                }
                let response = format!("got:{}", String::from_utf8_lossy(&data));
                let _ = sock.write_all(response.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proxies_tcp_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    let relay = rtunnel::relay::spawn(relay_cfg(&certs, None, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();

    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    sock.write_all(b"hello tunnel").await.unwrap();
    let mut buf = [0u8; 12];
    timeout(Duration::from_secs(5), sock.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read error");
    assert_eq!(&buf, b"hello tunnel");

    // A second connection must work too (no one-shot state left behind).
    let mut sock = TcpStream::connect(route).await.unwrap();
    sock.write_all(b"again").await.unwrap();
    let mut buf = [0u8; 5];
    timeout(Duration::from_secs(5), sock.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read error");
    assert_eq!(&buf, b"again");

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connections_and_large_payload() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    let relay = rtunnel::relay::spawn(relay_cfg(&certs, None, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();
    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut handles = Vec::new();
    for i in 0..20u32 {
        handles.push(tokio::spawn(async move {
            let payload: Vec<u8> = (0..100_000u32)
                .map(|j| ((i * 31 + j) % 251) as u8)
                .collect();

            let sock = TcpStream::connect(route).await.unwrap();
            let (mut rd, mut wr) = sock.into_split();

            let sent = payload.clone();
            let writer = tokio::spawn(async move {
                wr.write_all(&sent).await.unwrap();
                // Keep the write half open until the echo comes back.
                wr
            });

            let mut got = vec![0u8; payload.len()];
            timeout(Duration::from_secs(10), rd.read_exact(&mut got))
                .await
                .expect("read timeout")
                .expect("read error");
            assert_eq!(got, payload, "payload mismatch on connection {i}");
            drop(writer.await.unwrap());
        }));
    }

    for handle in handles {
        handle.await.unwrap();
    }

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multiple_services_are_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let api = prefix_server(b"api:").await;
    let web = prefix_server(b"web:").await;

    let relay = rtunnel::relay::spawn(relay_cfg_with_routes(
        &certs,
        vec![route_cfg("api", None, None), route_cfg("web", None, None)],
    ))
    .await
    .unwrap();
    let api_route = *relay.routes.get("api").unwrap();
    let web_route = *relay.routes.get("web").unwrap();

    let client = rtunnel::client::spawn(client_cfg_with_services(
        &certs,
        &relay,
        vec![
            ServiceConfig {
                name: "api".into(),
                local: api.to_string(),
            },
            ServiceConfig {
                name: "web".into(),
                local: web.to_string(),
            },
        ],
    ))
    .unwrap();

    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "api never registered"
    );
    assert!(
        relay.wait_client("web", Duration::from_secs(5)).await,
        "web never registered"
    );

    let api_task = tokio::spawn(async move {
        let mut sock = TcpStream::connect(api_route).await.unwrap();
        sock.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 8];
        sock.read_exact(&mut buf).await.unwrap();
        buf
    });
    let web_task = tokio::spawn(async move {
        let mut sock = TcpStream::connect(web_route).await.unwrap();
        sock.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 8];
        sock.read_exact(&mut buf).await.unwrap();
        buf
    });

    assert_eq!(&api_task.await.unwrap(), b"api:ping");
    assert_eq!(&web_task.await.unwrap(), b"web:pong");

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_close_is_propagated() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let upstream = read_until_eof_server().await;

    let relay = rtunnel::relay::spawn(relay_cfg(&certs, None, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, upstream)).unwrap();
    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    sock.write_all(b"request").await.unwrap();
    sock.shutdown().await.unwrap();

    let mut response = Vec::new();
    timeout(Duration::from_secs(5), sock.read_to_end(&mut response))
        .await
        .expect("read timeout")
        .expect("read error");
    assert_eq!(response, b"got:request");

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_connect_failure_resets_stream() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());

    // Bind a port, then drop the listener so the client's local connect fails.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);

    let relay = rtunnel::relay::spawn(relay_cfg(&certs, None, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, dead_addr)).unwrap();
    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    let _ = sock.write_all(b"nobody home").await;
    let mut buf = [0u8; 1];
    let result = timeout(Duration::from_secs(3), sock.read(&mut buf)).await;
    match result {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the stream to be reset, got {other:?}"),
    }

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_loss_closes_user_streams() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    let relay = rtunnel::relay::spawn(relay_cfg(&certs, None, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();
    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    sock.write_all(b"hello").await.unwrap();
    let mut buf = [0u8; 5];
    sock.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hello");

    // Killing the control connection must tear down every multiplexed stream.
    client.abort();

    let mut buf = [0u8; 1];
    let result = timeout(Duration::from_secs(3), sock.read(&mut buf)).await;
    match result {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected control loss to close the user socket, got {other:?}"),
    }

    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_allowlist_drops_other_ips() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    let allow: Option<Vec<IpNet>> = Some(vec!["10.0.0.0/8".parse().unwrap()]);
    let relay = rtunnel::relay::spawn(relay_cfg(&certs, allow, None))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();

    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    let _ = sock.write_all(b"blocked").await;
    let mut buf = [0u8; 1];
    let result = timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
    match result {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected the relay to close the connection, got {other:?}"),
    }

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn route_deny_overrides_broad_allow() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    // Allow everything, then deny loopback. Deny must win.
    let allow: Option<Vec<IpNet>> = Some(vec!["0.0.0.0/0".parse().unwrap()]);
    let deny: Option<Vec<IpNet>> = Some(vec!["127.0.0.0/8".parse().unwrap()]);
    let relay = rtunnel::relay::spawn(relay_cfg(&certs, allow, deny))
        .await
        .unwrap();
    let route = *relay.routes.get("api").unwrap();
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();

    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    let _ = sock.write_all(b"blocked").await;
    let mut buf = [0u8; 1];
    let result = timeout(Duration::from_secs(2), sock.read(&mut buf)).await;
    match result {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected deny to win, got {other:?}"),
    }

    client.abort();
    relay.abort();
}
