# Security policy

rtunnel is a network-facing daemon. Please do not open a public issue for a
suspected vulnerability.

Report it privately via GitHub Security Advisories ("Report a vulnerability"
on the repository page), or by email to the maintainer listed in `Cargo.toml`.

Include: affected version/commit, a reproducer or configuration, and the impact
you expect. You will get an acknowledgement within a few days.

## Supported versions

Only the latest release on `main` is supported while the project is pre-1.0.

## Deployment assumptions

- The single control connection requires mutual TLS and carries all
  multiplexed streams. There is no plaintext mode and no shared token.
- Per-route `allow` / `deny` lists are enforced against the real TCP peer
  address. If you put a load balancer in front, the relay sees the LB address;
  use TCP passthrough or terminate the LB with PROXY protocol support (not yet
  implemented).
- The relay is intended for a small number of trusted clients. It is not
  hardened for multi-tenant use: there is no per-client quota, billing, or
  tenant isolation.
- Unauthenticated handshakes are capped globally (512 concurrent, 5 s queue)
  to bound memory under connection floods.
- The optional `/status` endpoint is plain HTTP and unauthenticated. Bind
  `status_listen` to loopback or protect it with a firewall or reverse proxy.

## Hardening checklist

- Keep `ca.key` offline; it is only needed to issue certificates.
- Run the relay as an unprivileged user with `LimitNOFILE=65536`.
- Bind route listeners only on the interfaces you need.
- Prefer explicit `allow` lists over `0.0.0.0/0`.
- Keep `status_listen` on loopback unless you have protected it separately.
