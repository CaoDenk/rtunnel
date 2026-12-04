# rtunnel

A minimal self-hosted reverse tunnel. Rust relay + a tiny JSON-over-TLS
protocol that is small enough to reimplement in C++ behind a C ABI.

This is **not** an frp replacement. It is the 3k-line subset you actually need
when both ends are yours: forward TCP ports from a public relay to a machine
behind NAT, with per-route source-IP allowlists.

```
                      public host (relay)                 private host (client)
 user ──TCP──▶ :18080 ── allow[] ──▶ open(conn_id) ══▶ client ──▶ 127.0.0.1:8080
                                      data (mTLS)  ══▶
```

## Status

- relay + client: working, e2e tested (9 tests, real TLS and sockets)
- ACL: per-route and per-client `allow` / `deny`, deny evaluated first
- protocol: v1, frozen enough to implement against (`docs/protocol.md`)
- next: C ABI (`libfrpc` / `libfrps`), then UDP, multiplexing, PROXY protocol

The tunnel logic is written **once**, in Rust. The C ABI is a boundary, not a
second implementation: the CLI binaries and the shared libraries all use the
same `src/relay.rs` / `src/client.rs` core.

## Quickstart

```bash
cargo build --release

# 1. one-time: private CA + relay cert + client cert
./target/release/rtunnel-cert --dir certs \
    --san relay.example.com --san 203.0.113.10

# 2. relay host: copy certs/{ca.crt,relay.crt,relay.key} + examples/relay.toml
./target/release/rtunnel-relay -c relay.toml

# 3. client host: copy certs/{ca.crt,client.crt,client.key} + examples/client.toml
./target/release/rtunnel-client -c client.toml

# 4. verify
curl http://relay.example.com:18080/
```

`rtunnel-cert` prints every generated path. The CA private key (`ca.key`) is
only needed to issue more certs; keep it offline.

## How it works

- The relay binds every `[[route]]` port at startup.
- The client opens one long-lived mTLS **control** connection and registers
  each `[[service]]` by name.
- When a user connects to a route port, the relay checks that route's `allow`
  list, sends `open {name, conn_id}` on the control connection, and waits for
  the client to open a matching mTLS **data** connection.
- The two sockets are then piped with half-close propagation.

One data connection per user connection: no mux, no shared state, no head-of-line
blocking. At single-user scale this is the simplest thing that is correct.

## Configuration

### relay.toml

| key | meaning |
|---|---|
| `control_listen` | address clients connect to for control |
| `data_listen` | address clients connect to for data |
| `cert` / `key` | relay certificate and key |
| `ca` | CA used to verify client certificates |
| `allow` | optional CIDR list of client source IPs |
| `deny` | CIDR list always rejected; checked **before** `allow` |
| `data_timeout_ms` | how long a user waits for the data connection |
| `[[route]] name` | logical name the client registers |
| `[[route]] listen` | public listen address |
| `[[route]] allow` | optional CIDR list of **user** source IPs |
| `[[route]] deny` | CIDR list always rejected; checked **before** `allow` |

### client.toml

| key | meaning |
|---|---|
| `relay` | control `host:port` |
| `data_relay` | data `host:port` |
| `server_name` | TLS name to validate against relay SANs |
| `cert` / `key` / `ca` | client identity and trust root |
| `reconnect_ms` | reconnect delay |
| `heartbeat_ms` | ping interval |
| `[[service]] name` | must match a relay route |
| `[[service]] local` | local `host:port` to forward to |

The source-IP allowlist is enforced on the relay's accept path using the real
TCP peer address. If you put a cloud load balancer in front, the relay sees the
LB's address; use TCP passthrough or add PROXY protocol support before relying
on `[[route]] allow`.

## Security model

- mTLS on both channels; no plaintext mode, no shared token to leak.
- Certificates are issued by a private CA; the client pins that CA, so a
  compromised public CA cannot impersonate the relay.
- `[[route]] allow` is checked before any bytes reach the client.
- `[[route]] deny` is evaluated first, so `allow = ["0.0.0.0/0"]` cannot
  accidentally override an explicit deny.
- Frame length is validated against a 64 KiB cap before allocation.
- Handshakes have a 10 s timeout; inbound users have `data_timeout_ms`.
- The relay never forwards to arbitrary destinations: the client only dials
  the `local` addresses from its own config.

## Development

```bash
cargo test          # unit + e2e (real TLS, real sockets)
./scripts/smoke.sh  # real binaries, echo service, full path
```

Layout:

```
src/proto.rs     framing + message types (the contract)
src/tls.rs       mTLS setup
src/relay.rs     public relay
src/client.rs    reference client
src/cert.rs      cert bootstrap
docs/protocol.md the document a C++ implementation needs
```

## Deploy

Static build for a Linux VPS:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
```

`target/x86_64-unknown-linux-musl/release/rtunnel-relay` is a single file with
no runtime dependencies. A minimal systemd unit:

```ini
[Unit]
Description=rtunnel relay
After=network-online.target

[Service]
ExecStart=/usr/local/bin/rtunnel-relay -c /etc/rtunnel/relay.toml
Restart=always
RestartSec=2
LimitNOFILE=65536
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyPaths=/etc/rtunnel /usr/local/bin

[Install]
WantedBy=multi-user.target
```

## Embedding (planned C ABI)

The intended shape is one core crate plus two thin `cdylib`/`staticlib`
facades. Both roles take a JSON config string so the ABI does not change when
fields are added:

```c
typedef struct rtunnel_ctx rtunnel_ctx;

rtunnel_ctx* rtunnel_frpc_new(const char* config_json);   /* client */
rtunnel_ctx* rtunnel_frps_new(const char* config_json);   /* relay  */
int          rtunnel_start(rtunnel_ctx*);                 /* non-blocking */
int          rtunnel_stop(rtunnel_ctx*, int timeout_ms);
void         rtunnel_free(rtunnel_ctx*);

/* status / errors, owned by the library until the next call */
const char*  rtunnel_status_json(rtunnel_ctx*);
const char*  rtunnel_last_error(void);

/* optional: receive log lines from the library's threads */
typedef void (*rtunnel_log_fn)(int level, const char* line, void* user);
void         rtunnel_set_log_fn(rtunnel_log_fn fn, void* user);
```

Rules the implementation will follow:

- opaque handles, no Rust types in the header
- `catch_unwind` at every entry point; panics never cross the ABI
- `start` spawns a runtime thread and returns immediately
- strings returned by the library are freed with `rtunnel_string_free`
- callbacks may fire from any thread; the caller marshals to its own loop

A C++ caller only needs a ~150-line RAII wrapper over these functions. Python
can use `ctypes`, Go can use `cgo`, and so on.

## Roadmap

1. C ABI: `libfrpc` / `libfrps` (`cdylib` + `staticlib`) and headers
2. optional multiplexing over the control connection (drop the extra port)
3. per-route byte counters and a `/status` endpoint
4. UDP
