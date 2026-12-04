# rtunnel wire protocol v2

This is the whole contract between the relay and a client. It is deliberately
small so the client can be implemented in C++ (or anything else) without
pulling in a Go/Rust runtime.

v2 replaces the separate data listener with **multiplexed streams over the
control connection**. A relay now exposes one tunnel port (the control port)
plus the public route ports.

## 1. Transport

| Channel | Purpose | TLS |
|---|---|---|
| control | register routes, `open` streams, keepalive, and all stream data | TLS 1.3, **mutual** auth |

Both sides use the same private CA:

- relay presents `relay.crt`, verifies the client against `ca.crt`
- client presents `client.crt`, verifies the relay against `ca.crt`
- the client must validate the relay hostname/IP against the certificate SANs

There is no plaintext mode. Do not add one.

## 2. Framing

Every packet on the control connection:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-------------------------------+--------+----------------------+
|          length (u32, BE)     |  kind  | body                 |
+-------------------------------+--------+----------------------+
```

- `length` counts the **kind byte plus the body**, not the 4-byte length.
- Valid range is `1..=65536`. Reject anything else **before** allocating.
- `kind = 0`: body is a JSON control message (UTF-8).
- `kind = 1`: body is a multiplexed data frame.

A data frame body:

```text
+-------------------------------+--------+----------------------+
|       stream_id (u64, BE)     | flags  | data                 |
+-------------------------------+--------+----------------------+
```

- `flags = 0` (`DATA`): payload bytes follow.
- `flags = 1` (`FIN`): half-close; data must be empty.
- `flags = 2` (`RST`): abort the stream; data must be empty.
- `flags = 3` (`WINDOW`): payload is exactly 4 bytes, a `u32` BE byte count.
  It replenishes the peer's send credit for this stream.
- Data payload is at most `65536 - 1 - 9 = 65526` bytes. The reference
  implementation reads in 16 KiB chunks.
- Unknown `kind`, short data headers, and unknown flags are protocol errors.
  The relay closes the control connection; a client should do the same.

There is no padding and no compression.

## 3. Messages

`type` is the serde tag; field names are exact.

### client → relay

```json
{"type":"register","name":"api"}
{"type":"ping","ts":1730000000000}
```

### relay → client

```json
{"type":"register_ack","name":"api","ok":true}
{"type":"register_ack","name":"api","ok":false,"error":"unknown route"}
{"type":"open","name":"api","stream_id":42}
{"type":"pong","ts":1730000000000}
{"type":"error","message":"bad frame: ..."}
```

`stream_id` is a `u64` assigned by the relay. It is unique among in-flight
streams on that control connection. The client treats it as opaque and uses it
in every data frame for that stream.

## 4. Sequence

```text
client                                   relay                    user
  |                                        |                       |
  |-- TCP + TLS (client cert) ------------>|                       |
  |-- register "api" --------------------->|                       |
  |<------------- register_ack ok=true ----|                       |
  |                                        |<---- TCP connect ------|
  |                                        |  check route allow[]  |
  |<-- open {api, stream_id=42} -----------|                       |
  |-- local TCP connect ------------------>|                       |
  |                                        |                       |
  |-- data {42, DATA, request} ----------->|==== write to user ===>|
  |<-- data {42, DATA, response} -----------|<=== read from user ===|
  |-- data {42, FIN} --------------------->|  shutdown user write  |
  |<-- data {42, FIN} ----------------------|  shutdown local write |
  |                                        |                       |
```

The relay binds every `[[route]]` port at startup, not when a client
registers. If a user connects while no client has claimed the route, the
connection is dropped immediately.

## 5. Stream lifecycle

- The relay allocates a new `stream_id`, sends `open`, and starts forwarding
  the user socket. The client creates the stream state as soon as it processes
  `open`; data frames that arrive while the local connect is still pending are
  queued.
- If the local service cannot be reached, the client sends `RST`. The relay
  closes the user socket.
- If the relay cannot write to the user socket, it sends `RST`. The client
  closes the local socket.
- `FIN` is a **half-close**. The receiver shuts down only its write side and
  keeps reading the opposite direction. Both directions must finish (or a
  `RST` must arrive) before the stream is removed.
- A `DATA` frame for an unknown `stream_id` is ignored. A stream that was
  already closed may still have frames in flight.

## 6. Flow control and backpressure

Each direction of a stream has an independent credit window. The initial
window is **256 KiB (262144 bytes)**; both sides start with that credit.

- Before sending a `DATA` frame of `n` bytes, the sender must have at least
  `n` bytes of credit for that stream, and then subtracts `n`.
- After the receiver has written `n` bytes to its local/user socket, it sends
  `WINDOW(n)`. The sender adds `n` back, capped at the initial window.
- A sender that has no credit waits. It does not drop or reset the stream, and
  it does not block other streams.
- `FIN` and `RST` do not consume credit. `WINDOW` with zero bytes is a no-op.
- A receiver may batch credit updates, but the reference implementation sends
  one `WINDOW` per written `DATA` frame.
- The window cap is per stream and per direction. A slow consumer therefore
  backpressures only its own stream.

There are still two safety limits:

- Outbound control and data packets share a bounded writer queue (64 packets
  in the reference implementation). A producer waits when it is full, which
  applies TCP backpressure to the user or local socket.
- Each stream has a bounded inbound queue (32 frames). This is a safety cap,
  not the flow-control mechanism: a peer that ignores the window and fills the
  queue is reset with `RST`. With a compliant peer the queue should not fill,
  because the window is smaller than the queue's byte capacity.

## 7. Lifecycle rules

- **Register** may be sent more than once; the latest claim for a route wins.
  The previous control connection keeps running but stops receiving `open`.
- When a control connection drops, all of its streams are closed and its
  route claims are cleared. The client reconnects with backoff and re-registers
  all services.
- `ping` every 20 s is enough to keep NAT state alive. Any traffic resets it.
- The relay does not send pings; it replies to `ping` with `pong`.
- A client certificate is one deployment identity. Do not share it between
  machines that should not be able to claim each other's routes.

## 8. C++ implementation notes

- Use `boost::asio::ssl::stream<tcp::socket>` or OpenSSL `SSL` over a
  non-blocking BIO. Both handle `WANT_READ`/`WANT_WRITE` correctly.
- TLS: `SSL_VERIFY_PEER` on both sides, plus `SSL_set1_host()` (or asio's
  `host_name_verification`) on the client. Load the CA with
  `SSL_CTX_load_verify_locations`.
- Disable `SIGPIPE` (`signal(SIGPIPE, SIG_IGN)` or `MSG_NOSIGNAL`); a peer
  closing mid-write must not kill the process.
- Parse packets with an explicit state machine: read 4 bytes, validate `n`,
  read 1 kind byte, then read exactly `n - 1` body bytes. Never size a buffer
  from an untrusted length without the 64 KiB cap.
- One `io_context` with a thread pool is enough. Serialize access to a single
  `ssl::stream` with a strand; never call `SSL_read` and `SSL_write` on the
  same object concurrently.
- Keep a `std::unordered_map<uint64_t, stream>` on both sides. A stream owns
  the local/user socket and a queue of pending writes.
- On `open`, dial the configured local service with a 10 s timeout, then
  start pumping bytes in both directions.
- Track a send window per stream direction, starting at 256 KiB. Wait for
  credit before sending `DATA`; after writing `n` bytes to the socket, send
  `WINDOW(n)`. Cap the window at 256 KiB.
- On `FIN`, call `shutdown(SHUT_WR)` on the socket, not `close()`. On `RST`,
  close immediately and cancel any pending credit wait.
- Set `TCP_NODELAY` on the control socket and on local/user sockets.
- If the control connection ends, close every stream socket and reconnect.

## 9. Deliberate non-goals (v2)

- no UDP
- no HTTP host/path routing (use a reverse proxy behind the tunnel)
- no PROXY protocol: the relay sees the real peer IP only when it is the
  direct TCP endpoint. Behind a cloud LB, terminate the LB in TCP mode or add
  PROXY protocol support later.
- no multi-tenant auth: one client certificate per deployment
- no compression
