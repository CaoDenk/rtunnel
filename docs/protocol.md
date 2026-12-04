# rtunnel wire protocol v1

This is the whole contract between the relay and a client. It is deliberately
small so the client can be implemented in C++ (or anything else) without
pulling in a Go/Rust runtime.

## 1. Transports

| Channel | Purpose | TLS |
|---|---|---|
| control | long-lived; register routes, receive `Open`, keepalive | TLS 1.3, **mutual** auth |
| data | one per proxied user connection | TLS 1.3, **mutual** auth |

Both channels use the same private CA:

- relay presents `relay.crt`, verifies the client against `ca.crt`
- client presents `client.crt`, verifies the relay against `ca.crt`
- the client must validate the relay hostname/IP against the certificate SANs

There is no plaintext mode. Do not add one.

## 2. Framing

All control-channel messages, and the single `hello` on a data channel, are:

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------------------------------+-------------------------------+
|          length (u32, BE)     |  JSON payload (UTF-8)         |
+-------------------------------+-------------------------------+
```

- `length` counts the JSON payload only, not the 4-byte header.
- Valid range is `1..=65536`. Reject anything else **before** allocating.
- There is no padding, no compression, no framing on the data plane after
  `hello`.

## 3. Messages

`type` is the serde tag; field names are exact.

### client → relay

```json
{"type":"register","name":"api"}
{"type":"hello","conn_id":42}
{"type":"ping","ts":1730000000000}
```

### relay → client

```json
{"type":"register_ack","name":"api","ok":true}
{"type":"register_ack","name":"api","ok":false,"error":"unknown route"}
{"type":"open","name":"api","conn_id":42}
{"type":"pong","ts":1730000000000}
{"type":"error","message":"bad frame: ..."}
```

`conn_id` is a `u64`, assigned by the relay, unique among in-flight
connections. It is only meaningful to the client that received the matching
`open`; data connections are authenticated by mTLS, so guessing one is not a
useful attack surface.

## 4. Sequence

```
client                                   relay                    user
  |                                        |                       |
  |-- TCP + TLS (client cert) ------------>|                       |
  |-- register "api" --------------------->|                       |
  |<------------- register_ack ok=true ----|                       |
  |                                        |<---- TCP connect ------|
  |                                        |  check route allow[]  |
  |<------------- open {api, conn_id=42} --|                       |
  |-- TCP + TLS (client cert) ------------>|  (data listener)      |
  |-- hello {conn_id=42} ----------------->|                       |
  |                                        |  pair 42 <-> user     |
  |<=========== raw bytes (TLS) ==========>|<==== raw bytes ======>|
  |-- local TCP connect ------------------>|                       |
  |<=========== raw bytes ================>|                       |
```

The relay binds every `[[route]]` port at startup, not when a client
registers. If a user connects while no client has claimed the route, the
connection is dropped immediately.

## 5. Lifecycle rules

- **Register** may be sent more than once; the latest claim for a route wins.
  The previous control connection keeps running but stops receiving `open`.
- When a control connection drops, the relay clears that client's claims.
  In-flight data connections keep running until they close on their own.
- The client reconnects with backoff and re-registers all services.
- `ping` every 20 s is enough to keep NAT state alive. Any traffic resets it.
- `open` for a connection the client cannot serve (unknown service, local
  connect failure) should just close the data connection; the relay will time
  out the user connection after `data_timeout_ms`.

## 6. Half-close

`copy_bidirectional` semantics: when one direction reaches EOF, shut down the
write side of the other socket but keep reading the opposite direction until
it also ends. A client that closes both directions on the first EOF will
truncate responses (common bug with HTTP/1.0 and `scp`).

## 7. C++ implementation notes

- Use `boost::asio::ssl::stream<tcp::socket>` or OpenSSL `SSL` over a
  non-blocking BIO. Both handle `WANT_READ`/`WANT_WRITE` correctly.
- TLS: `SSL_VERIFY_PEER` on both sides, plus `SSL_set1_host()` (or asio's
  `host_name_verification`) on the client. Load the CA with
  `SSL_CTX_load_verify_locations`.
- Disable `SIGPIPE` (`signal(SIGPIPE, SIG_IGN)` or `MSG_NOSIGNAL`); a peer
  closing mid-write must not kill the process.
- Parse frames with an explicit state machine: read 4 bytes, validate `n`,
  then read exactly `n` bytes. Never `read()` into a buffer sized from an
  untrusted length without the cap.
- One `io_context` with a thread pool is enough. Serialize access to a single
  `ssl::stream` with a strand; never call `SSL_read` and `SSL_write` on the
  same object concurrently.
- Keep a `std::unordered_map<uint64_t, pending_connection>` on the relay side
  and an `std::unordered_map<std::string, endpoint>` for services on the
  client side.
- Bind local service connections with a connect timeout (10 s) and set
  `TCP_NODELAY` on both sockets.

## 8. Deliberate non-goals (v1)

- no multiplexing: one data TLS connection per user connection
- no UDP
- no HTTP host/path routing (use a reverse proxy behind the tunnel)
- no PROXY protocol: the relay sees the real peer IP only when it is the
  direct TCP endpoint. Behind a cloud LB, terminate the LB in TCP mode or add
  PROXY protocol support later.
- no multi-tenant auth: one client certificate per deployment
