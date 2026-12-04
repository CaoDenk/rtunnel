//! End-to-end test of the C ABI: `frps_*` relay + `frpc_*` client.
//!
//! This is a plain `#[test]` (not `#[tokio::test]`) because the ABI entry
//! points create and block on their own Tokio runtimes.

use std::ffi::{c_char, CStr, CString};
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;

fn c_string(s: &str) -> CString {
    CString::new(s).expect("no NUL")
}

fn last_error(ptr: *const c_char) -> String {
    if ptr.is_null() {
        "unknown error".to_string()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

fn start_echo(rt: &Runtime) -> SocketAddr {
    rt.block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
        let addr = listener.local_addr().expect("echo addr");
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
    })
}

#[test]
fn c_abi_end_to_end() {
    // The C ABI takes raw pointers and owns handles; driving it from Rust is
    // inherently unsafe. The test upholds the preconditions.
    unsafe {
        assert_eq!(frpc::frpc_abi_version(), 2);
        assert_eq!(frps::frps_abi_version(), 2);

        let rt = Runtime::new().expect("test runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let certs = rtunnel::cert::generate(
            dir.path(),
            &["localhost".to_string(), "127.0.0.1".to_string()],
        )
        .expect("certs");
        let echo = start_echo(&rt);

        let relay_json = serde_json::json!({
            "control_listen": "127.0.0.1:0",
            "status_listen": "127.0.0.1:0",
            "cert": certs.relay_cert.clone(),
            "key": certs.relay_key.clone(),
            "ca": certs.ca.clone(),
            "route": [{ "name": "api", "listen": "127.0.0.1:0" }]
        })
        .to_string();
        let relay_cfg = c_string(&relay_json);
        let frps = frps::frps_new(relay_cfg.as_ptr());
        assert!(
            !frps.is_null(),
            "frps_new: {}",
            last_error(frps::frps_last_error())
        );
        assert_eq!(
            frps::frps_start(frps),
            0,
            "frps_start: {}",
            last_error(frps::frps_last_error())
        );

        let status_ptr = frps::frps_status_json(frps);
        assert!(
            !status_ptr.is_null(),
            "frps_status_json: {}",
            last_error(frps::frps_last_error())
        );
        let status: serde_json::Value =
            serde_json::from_str(CStr::from_ptr(status_ptr).to_str().unwrap())
                .expect("status json");
        frps::frps_string_free(status_ptr);

        assert!(status["status"].as_str().is_some(), "missing status addr");
        assert_eq!(
            status["route_stats"]["api"]["client_online"].as_bool(),
            Some(false)
        );

        let control = status["control"]
            .as_str()
            .expect("control addr")
            .to_string();
        let route: SocketAddr = status["routes"]["api"]
            .as_str()
            .expect("route addr")
            .parse()
            .expect("route socket addr");

        let client_json = serde_json::json!({
            "relay": control,
            "server_name": "localhost",
            "cert": certs.client_cert.clone(),
            "key": certs.client_key.clone(),
            "ca": certs.ca.clone(),
            "reconnect_ms": 200,
            "heartbeat_ms": 1000,
            "service": [{ "name": "api", "local": echo.to_string() }]
        })
        .to_string();
        let client_cfg = c_string(&client_json);
        let frpc = frpc::frpc_new(client_cfg.as_ptr());
        assert!(
            !frpc.is_null(),
            "frpc_new: {}",
            last_error(frpc::frpc_last_error())
        );
        assert_eq!(
            frpc::frpc_start(frpc),
            0,
            "frpc_start: {}",
            last_error(frpc::frpc_last_error())
        );

        let mut ok = false;
        for _ in 0..50 {
            let attempt = rt.block_on(async {
                let mut sock = TcpStream::connect(route).await.ok()?;
                sock.write_all(b"abi").await.ok()?;
                let mut buf = [0u8; 3];
                tokio::time::timeout(Duration::from_millis(300), sock.read_exact(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
                (buf == *b"abi").then_some(())
            });
            if attempt.is_some() {
                ok = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(ok, "tunnel did not come up");

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let stats = loop {
            let status_ptr = frps::frps_status_json(frps);
            assert!(
                !status_ptr.is_null(),
                "frps_status_json: {}",
                last_error(frps::frps_last_error())
            );
            let status: serde_json::Value =
                serde_json::from_str(CStr::from_ptr(status_ptr).to_str().unwrap())
                    .expect("status json");
            frps::frps_string_free(status_ptr);
            let stats = status["route_stats"]["api"].clone();
            let from = stats["bytes_from_users"].as_u64().unwrap_or(0);
            let to = stats["bytes_to_users"].as_u64().unwrap_or(0);
            if from >= 3 && to >= 3 {
                break stats;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "route counters did not update: {stats}"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(stats["client_online"].as_bool(), Some(true));
        assert!(stats["total_connections"].as_u64().unwrap_or(0) >= 1);

        assert_eq!(frpc::frpc_stop(frpc, 1000), 0);
        assert_eq!(frps::frps_stop(frps, 1000), 0);
        frpc::frpc_free(frpc);
        frps::frps_free(frps);
    }
}
