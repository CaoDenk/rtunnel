# rtunnel

A minimal self-hosted reverse tunnel. Rust relay + a tiny JSON-over-TLS
protocol that is small enough to reimplement in C++ behind a C ABI.

This is **not** an frp replacement. It is the ~1.5k-line subset you actually need
when both ends are yours: forward TCP ports from a public relay to a machine
behind NAT, with per-route source-IP allowlists.

```
                      public host (relay)                 private host (client)
 user ──TCP──▶ :18080 ── allow[] ──▶ stream 1 ─┐
                                                ├─ mTLS control (mux) ─▶ client ─▶ 127.0.0.1:8080
 user ──TCP──▶ :2222  ── allow[] ──▶ stream 2 ─┘                    └───▶ 127.0.0.1:22
```

## Status

- relay + client: working, e2e tested (18 tests, real TLS and sockets)
- ACL: per-route and per-client `allow` / `deny`, deny evaluated first
- protocol: v2, multiplexed streams over one mTLS control connection
- C ABI: `libfrpc` / `libfrps` (`cdylib` + `staticlib`), headers + C++/Python demos
- next: UDP, PROXY protocol

> v2 is not wire-compatible with v1: upgrade relay and client together. The
> old `data_listen` / `data_relay` config keys are no longer used; only
> `control_listen` needs to be reachable by clients.

The tunnel logic is written **once**, in Rust. The C ABI is a boundary, not a
second implementation: the CLI binaries and the shared libraries all use the
same `crates/core/src/relay.rs` / `crates/core/src/client.rs` core.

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
  list, allocates a `stream_id`, and sends `open {name, stream_id}`.
- The client dials the local service. Both sides then exchange `DATA` frames
  for that stream on the same control connection; `FIN` is a half-close and
  `RST` aborts one stream.
- Streams are independent: one slow stream is reset rather than blocking the
  others, and the shared writer applies TCP backpressure to the sender.

One mTLS connection, many streams. There is no extra data port to expose, and
all route traffic is authenticated by the same client certificate.

## Configuration

### relay.toml

| key | meaning |
|---|---|
| `control_listen` | address clients connect to; carries control + stream data |
| `cert` / `key` | relay certificate and key |
| `ca` | CA used to verify client certificates |
| `allow` | optional CIDR list of client source IPs |
| `deny` | CIDR list always rejected; checked **before** `allow` |
| `[[route]] name` | logical name the client registers |
| `[[route]] listen` | public listen address |
| `[[route]] allow` | optional CIDR list of **user** source IPs |
| `[[route]] deny` | CIDR list always rejected; checked **before** `allow` |

### client.toml

| key | meaning |
|---|---|
| `relay` | control `host:port`; carries control + stream data |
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

- mTLS on the control connection, which carries every stream; no plaintext
  mode, no shared token to leak.
- Certificates are issued by a private CA; the client pins that CA, so a
  compromised public CA cannot impersonate the relay.
- `[[route]] allow` is checked before any bytes reach the client.
- `[[route]] deny` is evaluated first, so `allow = ["0.0.0.0/0"]` cannot
  accidentally override an explicit deny.
- Packet length is validated against a 64 KiB cap before allocation, including
  data frames.
- TLS handshakes and local service connects have 10 s timeouts.
- The relay never forwards to arbitrary destinations: the client only dials
  the `local` addresses from its own config.

## Development

```bash
cargo test --workspace  # unit + e2e + C ABI (real TLS, real sockets)
cargo clippy --workspace --all-targets -- -D warnings
./scripts/smoke.sh      # real binaries, echo service, full path
./scripts/capi_smoke.sh # C++ demo against libfrpc, full path
```

Layout:

```
crates/core/        tunnel core: proto, TLS, relay, client, cert
crates/cli/         rtunnel-relay / rtunnel-client / rtunnel-cert
crates/frpc/        libfrpc C ABI
crates/frps/        libfrps C ABI
crates/capi-common/ shared C ABI helpers
include/            public C headers
examples/           TOML + JSON configs, C++ and Python demos
docs/protocol.md    the wire contract a C++ implementation needs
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

## Embedding (C ABI)

The core is compiled once into two shared/static libraries:

| artifact | role | header |
|---|---|---|
| `libfrpc.so` / `libfrpc.a` | client | `include/frpc.h` |
| `libfrps.so` / `libfrps.a` | relay  | `include/frps.h` |

Both take a JSON config string with the same fields as `examples/client.json`
and `examples/relay.json`, so the ABI does not change when fields are added.

```c
#include "frpc.h"

FrpcHandle *h = frpc_new(config_json);
if (!h) {
    fprintf(stderr, "%s\n", frpc_last_error());
    return 1;
}
if (frpc_start(h) != 0) {
    fprintf(stderr, "%s\n", frpc_last_error());
    frpc_free(h);
    return 1;
}

char *status = frpc_status_json(h);
if (status) {
    puts(status);
    frpc_string_free(status);
}

frpc_stop(h, 1000);
frpc_free(h);
```

API (the relay has the same shape with `frps_`):

| function | meaning |
|---|---|
| `frpc_abi_version()` | ABI version, currently `2` |
| `frpc_new(json)` | parse config, allocate handle; no threads |
| `frpc_start(h)` | start a background runtime; non-blocking |
| `frpc_stop(h, ms)` | stop and shut down; `ms <= 0` means no wait |
| `frpc_free(h)` | stop if needed, then free |
| `frpc_status_json(h)` | JSON snapshot; release with `frpc_string_free` |
| `frpc_last_error()` | thread-local error, valid until the next call |
| `frpc_string_free(s)` | release a string returned by the library |

Rules:

- opaque handles; no Rust types in the headers
- every fallible entry point catches panics
- `start` is non-blocking; the runtime lives inside the handle
- `*_last_error` is per-thread; call it on the thread that saw the failure
- status strings are owned by the caller
- a handle is safe to use from multiple threads except `*_free`, which must be
  the last call

Both `.so` files can be loaded in one process. Do not link both `.a` files into
the same binary: Rust static libraries carry their own runtime and are not
meant to be merged. Use the shared libraries, or link only the role you need.

Build and try the examples (generate certs first, as in Quickstart):

```bash
cargo build --release

# C++ RAII wrapper
g++ -std=c++17 -Iinclude examples/cpp/frpc_demo.cpp \
    -Ltarget/release -lfrpc -Wl,-rpath,$PWD/target/release -o /tmp/frpc_demo
/tmp/frpc_demo examples/client.json

# Python ctypes
python3 examples/python/frpc_demo.py examples/client.json
```

The libraries use the `tracing` crate but do not install a subscriber. The CLI
binaries install one; Rust embedders can install their own. A C log callback is
on the roadmap.

## Roadmap

1. explicit per-stream flow-control windows (replace reset-on-backlog)
2. per-route byte counters and a `/status` endpoint
3. C log callback
4. PROXY protocol
5. UDP
