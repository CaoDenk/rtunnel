# rtunnel TODO

Current baseline: TCP reverse tunnel, mTLS control connection, multiplexed
streams with per-stream flow control, CIDR ACLs, `libfrpc` / `libfrps` C ABI,
per-route counters, and an optional `/status` endpoint. CI covers 23 tests.

## P0 — before calling it a release

- [ ] **C log callback**
  - Add `frpc_set_log_fn` / `frps_set_log_fn`.
  - Callback receives level, UTF-8 message, and an opaque user pointer.
  - Document thread behavior: callbacks may run on runtime threads, must not
    block, and must never panic across the C ABI boundary.
  - Keep `*_last_error` unchanged and thread-local.
- [ ] **v0.1.0 release**
  - Create the `v0.1.0` git tag and GitHub Release.
  - Attach `rtunnel-relay`, `rtunnel-client`, `rtunnel-cert`,
    `libfrpc.so`/`.a`, `libfrps.so`/`.a`, headers, and SHA-256 checksums.
  - Publish a musl static build for `x86_64-unknown-linux-musl`.
  - Add a short upgrade/compatibility note for protocol v2.

## P1 — deployment-dependent

- [ ] **PROXY protocol**
  - Support PROXY protocol v1 and v2 on route listeners.
  - Add an explicit config opt-in, never trust the header by default.
  - Only accept it from configured trusted proxy CIDRs.
  - Use the recovered client IP for `[[route]] allow` / `deny`.
  - Add e2e tests for v1/v2, malformed headers, and untrusted peers.
- [ ] **UDP forwarding**
  - Extend the protocol with datagram frames and per-session timeouts.
  - Map user source addresses to UDP sessions without unbounded state growth.
  - Add config, C ABI, docs, and e2e tests.

## P2 — hardening and operations

- [ ] Per-client / per-route connection and rate limits.
- [ ] Prometheus text exposition in addition to JSON `/status`.
- [ ] Optional config reload and graceful stream draining.
- [ ] Fuzz the packet parser and data-frame decoder.
- [ ] Validate builds and tests on macOS and Windows (Linux remains primary).
- [ ] Add a minimal end-to-end benchmark for throughput and stream setup.

## Non-goals

- Wire interoperability with Go frp.
- Multi-tenant auth, billing, or tenant isolation.
- Compression.
