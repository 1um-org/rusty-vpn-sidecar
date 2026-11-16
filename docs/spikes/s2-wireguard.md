# S2: pure-Rust netlink crates for kernel WireGuard

## Question
Which pure-Rust crates can create `wg0`, set keys/peer/endpoint/allowed-ips/keepalive, set address, link up, add endpoint route, default route via wg0, an ip rule, and read the last handshake, with no C library and no `wg`/`ip` binary?

## Answer
Yes: `rtnetlink` 0.24.0 (link, address, route, rule) plus `wireguard-uapi` 3.0.1 (WireGuard config and handshake over generic netlink). Both are pure Rust over libc. Verified on linux/arm64 and linux/amd64 (static musl).

## Evidence
- Handshake (arm64, peer 192.168.155.2, after `ping 10.200.0.2`):
  `last handshake: 1794851200 (unix), 2s ago`
  (amd64: `last handshake: 1794851358 (unix), 0s ago`)
- `cargo tree` (67 lines): no `*-sys` crate, no `links =` crate. Only `libc` (bindings, no C build). `netlink-sys` is pure Rust.
- `file`:
  - arm64: `ELF 64-bit LSB executable, ARM aarch64, statically linked`
  - amd64: `ELF 64-bit LSB pie executable, x86-64, static-pie linked`
- `ip route` in spike container (busybox):
  ```
  default dev wg0
  10.200.0.0/24 dev wg0 scope link src 10.200.0.1
  192.168.155.0/24 dev eth0 scope link src 192.168.155.3
  192.168.155.2 via 192.168.155.1 dev eth0
  ```
- `ip rule`:
  ```
  0: from all lookup local
  100: from all to 192.168.155.2 lookup main
  32766: from all lookup main
  32767: from all lookup default
  ```
- Ping 10.200.0.2 through the tunnel: 5/5 received (arm64).
- Harness: `spikes/s2-wireguard/test.sh` (peer uses wg/ip, test-only).

## Recommendation
- Use `rtnetlink = "0.24"` and `wireguard-uapi = "3"`. Not needed: `netlink-packet-wireguard`, `genetlink`.
- `rtnetlink` is async and needs tokio (`rt`, `macros`); a `current_thread` runtime is enough.
- Caveat: a policy rule added with rtnetlink must set `.action(RuleAction::ToTable)`. Without it the rule has action UNSPEC and the kernel silently drops the encapsulated UDP to the endpoint: no handshake, no error.
- Read the default gateway from a route dump before changing routes; the endpoint route needs it.
- `wireguard-uapi` `AllowedIp` with `cidr_mask: None` defaults to /32; set `Some(0)` for 0.0.0.0/0.
- Not tested: `defguard_wireguard_rs` (not needed for the smallest set).
