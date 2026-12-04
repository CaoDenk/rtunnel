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
        status_listen: None,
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

async fn blackhole_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Hold the connection without reading; the client-side socket
                // buffers eventually fill and exercise flow control.
                tokio::time::sleep(Duration::from_secs(60)).await;
                drop(sock);
            });
        }
    });
    addr
}

async fn http_get(addr: SocketAddr, path: &str) -> Vec<u8> {
    let mut sock = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("status connect timeout")
        .expect("status connect");
    let request = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    sock.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), sock.read_to_end(&mut response))
        .await
        .expect("status read timeout")
        .expect("status read");
    response
}

async fn get_status(addr: SocketAddr) -> serde_json::Value {
    let response = http_get(addr, "/status").await;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("status headers")
        + 4;
    serde_json::from_slice(&response[split..]).expect("status json")
}

async fn wait_status<F>(addr: SocketAddr, mut pred: F) -> serde_json::Value
where
    F: FnMut(&serde_json::Value) -> bool,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let doc = get_status(addr).await;
        if pred(&doc) {
            return doc;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "status condition not met: {doc}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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
async fn flow_control_large_transfer() {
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

    let sock = TcpStream::connect(route).await.unwrap();
    let (mut rd, mut wr) = sock.into_split();

    // 1 MiB is four times the 256 KiB initial window, so the sender must wait
    // for WINDOW updates instead of relying on the old reset-on-backlog path.
    let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
    let sent = payload.clone();
    let writer = tokio::spawn(async move {
        wr.write_all(&sent).await.unwrap();
        wr
    });

    let mut got = vec![0u8; payload.len()];
    let mut off = 0;
    while off < got.len() {
        let n = (got.len() - off).min(16 * 1024);
        timeout(
            Duration::from_secs(10),
            rd.read_exact(&mut got[off..off + n]),
        )
        .await
        .expect("read timeout")
        .expect("read error");
        off += n;
        // Read slowly enough that the relay's user socket fills and the
        // windows have to be replenished.
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(got, payload);
    drop(writer.await.unwrap());

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_endpoint_reports_counters() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let echo = echo_server().await;

    let mut cfg = relay_cfg(&certs, None, None);
    cfg.status_listen = Some("127.0.0.1:0".into());
    let relay = rtunnel::relay::spawn(cfg).await.unwrap();
    let route = *relay.routes.get("api").unwrap();
    let status_addr = relay.status_addr.expect("status listener");
    let client = rtunnel::client::spawn(client_cfg(&certs, &relay, echo)).unwrap();
    assert!(
        relay.wait_client("api", Duration::from_secs(5)).await,
        "client never registered"
    );

    let mut sock = TcpStream::connect(route).await.unwrap();
    let payload = b"status-payload";
    sock.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), sock.read_exact(&mut buf))
        .await
        .expect("read timeout")
        .expect("read error");
    assert_eq!(&buf, payload);

    let payload_len = payload.len() as u64;
    let doc = wait_status(status_addr, |doc| {
        let route = &doc["routes"]["api"];
        route["active_connections"].as_u64() == Some(1)
            && route["bytes_from_users"].as_u64().unwrap_or(0) >= payload_len
            && route["bytes_to_users"].as_u64().unwrap_or(0) >= payload_len
    })
    .await;

    assert_eq!(
        doc["control_listen"].as_str().unwrap(),
        relay.control_addr.to_string()
    );
    assert_eq!(
        doc["status_listen"].as_str().unwrap(),
        status_addr.to_string()
    );
    assert_eq!(
        doc["routes"]["api"]["listen"].as_str().unwrap(),
        route.to_string()
    );
    assert_eq!(doc["routes"]["api"]["client_online"].as_bool(), Some(true));
    assert!(
        doc["routes"]["api"]["total_connections"]
            .as_u64()
            .unwrap_or(0)
            >= 1
    );

    // The active counter must drop once the user socket is closed.
    drop(sock);
    wait_status(status_addr, |doc| {
        doc["routes"]["api"]["active_connections"].as_u64() == Some(0)
    })
    .await;

    let response = http_get(status_addr, "/nope").await;
    assert!(
        response.starts_with(b"HTTP/1.1 404"),
        "unexpected response: {}",
        String::from_utf8_lossy(&response)
    );

    client.abort();
    relay.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_stream_does_not_block_fast_stream() {
    let dir = tempfile::tempdir().unwrap();
    let certs = make_certs(dir.path());
    let slow = blackhole_server().await;
    let fast = echo_server().await;

    let relay = rtunnel::relay::spawn(relay_cfg_with_routes(
        &certs,
        vec![route_cfg("slow", None, None), route_cfg("fast", None, None)],
    ))
    .await
    .unwrap();
    let slow_route = *relay.routes.get("slow").unwrap();
    let fast_route = *relay.routes.get("fast").unwrap();

    let client = rtunnel::client::spawn(client_cfg_with_services(
        &certs,
        &relay,
        vec![
            ServiceConfig {
                name: "slow".into(),
                local: slow.to_string(),
            },
            ServiceConfig {
                name: "fast".into(),
                local: fast.to_string(),
            },
        ],
    ))
    .unwrap();

    assert!(
        relay.wait_client("slow", Duration::from_secs(5)).await,
        "slow service never registered"
    );
    assert!(
        relay.wait_client("fast", Duration::from_secs(5)).await,
        "fast service never registered"
    );

    let slow_sock = TcpStream::connect(slow_route).await.unwrap();
    let (mut slow_rd, mut slow_wr) = slow_sock.into_split();
    let slow_writer = tokio::spawn(async move {
        // Larger than all kernel and tunnel buffers combined, so the writer
        // must eventually block instead of completing.
        let payload = vec![0u8; 32 * 1024 * 1024];
        let _ = slow_wr.write_all(&payload).await;
        slow_wr
    });

    // Let the slow stream fill its local socket and exhaust its send window.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !slow_writer.is_finished(),
        "slow writer completed; its buffers never filled"
    );

    // A second stream must still make progress while the first is stalled.
    let mut fast_sock = TcpStream::connect(fast_route).await.unwrap();
    fast_sock.write_all(b"fast").await.unwrap();
    let mut buf = [0u8; 4];
    timeout(Duration::from_secs(5), fast_sock.read_exact(&mut buf))
        .await
        .expect("fast stream blocked behind slow stream")
        .expect("fast read error");
    assert_eq!(&buf, b"fast");

    // A reset would close the slow user socket, making this read return
    // immediately instead of timing out.
    let mut one = [0u8; 1];
    let res = timeout(Duration::from_millis(300), slow_rd.read(&mut one)).await;
    assert!(
        res.is_err(),
        "slow stream was reset instead of backpressured: {res:?}"
    );

    slow_writer.abort();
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
