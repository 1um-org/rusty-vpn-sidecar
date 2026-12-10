# vpn-sidecar: specification and definition of done

Reconciled specification for `1um-org/rusty-vpn-sidecar` (`hardening-pia-refactor`, Wave 5B).

## 1. Goal and scope

A small static Rust container (`vpn-sidecar`) that connects a companion torrent container to a commercial VPN provider over kernel WireGuard and guarantees that the torrent client either talks through the tunnel (`wg0`) or does not talk at all. The VPN is optional: the same torrent image can also run standalone without the sidecar (`--profile novpn` in the test harness).

**This is the torrent download tunnel only** (box to VPN provider, used by the torrent client for peer and tracker traffic). It is not the tunnel between the box and its client apps.

## 2. Decisions

| Topic | Decision |
|---|---|
| WireGuard data plane | **Kernel WireGuard**, controlled over generic netlink (`wireguard-uapi`) and `rtnetlink` from Rust, with `WG_FWMARK = 0xca6c` (`51820`). |
| Userspace Rust WireGuard | Not used in this sidecar. |
| Future switch | Concrete `KernelTunnel` implementation in `src/tunnel/kernel.rs` (YAGNI single-impl traits removed). |
| Firewall control | Pure-Rust `nf_tables` netlink batch engine (`src/firewall/nft.rs` over `netlink-sys`). No `nft` binary, no `rustables`, no `libnftnl`/`libmnl`, and no `libclang`/`bindgen`. |
| Pure-Rust TLS & PIA NextGen | `rustls 0.23` (`default-features = false`) + `rustls-rustcrypto` + custom `PiaCertVerifier` pinned exclusively to PIA's `ca.rsa.4096.crt` (or `PIA_CA_CERT`), zero-DNS direct-IP HTTP/1.1 (`src/pia/`; sole exception: `PIA_REGION`'s one pre-tunnel lookup of the RSA-signed server list, section 4 step 3), ephemeral X25519 keys (`x25519-dalek 3`), and `zeroize` across all secrets. |
| Repository | **`https://github.com/1um-org/rusty-vpn-sidecar`** (root crate in `src/`, workspace members in `crates/{harness,priv-runner,ci-check}`). |

## 3. Rust boundary

All software we write is Rust. Approved non-Rust exceptions:

**Written by us, in Rust:**

- The `vpn-sidecar` binary (`src/`): environment and config validation, pure-Rust `nf_tables` firewall batches, kernel WireGuard/route/neighbour/resolver control, pure-Rust PIA TLS + port-forwarding client, health reporting, and watchdog reconnect loop.
- The test harness, privileged runner, and CI checks (`crates/{harness,priv-runner,ci-check}`, plus test-only Rust servers in `tests/harness/{control,fake-pia,internet}`).

**Used as-is, not Rust, not ported (approved exceptions):**

| Item | Language | Why it is acceptable |
|---|---|---|
| Linux kernel WireGuard | C | Part of the OS; kernel WireGuard decision (section 2) |
| Linux kernel netfilter (nftables) | C | Part of the OS; enforces the kill switch |
| Docker and Compose | Go | Development/deployment runtime only, not shipped code |
| musl libc | C | Statically linked into the musl binary (allowed under T11) |
| `rust-lld` / `rust:1-bookworm` builder | C++ / Debian | Build-time only; never shipped in `FROM scratch` |
| Test-only tools inside harness / `priv-runner` containers | C | Never shipped in the product image |
| `lscr.io/linuxserver/transmission:4.0.6` | C | Upstream torrent stand-in container, unmodified |

**Not used, and not to be ported:**

- Gluetun (Go), `wg-quick` (shell), `wg`/`ip`/`nft` CLI binaries, `libnftnl`/`libmnl`, `libclang`/`bindgen`, and C/ASM TLS/crypto libraries (`ring`, `aws-lc-rs`, `openssl`).

## 4. Architecture & Hardened Design

Two containers sharing a network namespace (`tests/harness/compose.yaml` provides the verified hardened reference):

- **`vpn` (`vpn-sidecar`):**
  - `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]` (only capability needed).
  - `read_only: true`, `security_opt: ["no-new-privileges:true"]`.
  - `tmpfs: ["/run/vpn:rw,noexec,nosuid,nodev,mode=0755"]` (holds `PIA_PORT_FILE`), writable bind mount for `/etc/resolv.conf` (written in-place with `O_TRUNC` + `O_NOFOLLOW`), IPv6 disabled (`net.ipv6.conf.{all,default}.disable_ipv6=1`).
  - `healthcheck: { test: ["CMD", "vpn-sidecar", "health"] }`.
  - **SEC-04 exception (Unraid template, `unraid/rusty-vpn-sidecar.xml`):** no `read_only` and no resolv.conf bind mount; the sidecar writes Docker's own `/etc/resolv.conf`, which the companion shares. Compensated by the `FROM scratch` one-binary rootfs, `cap_drop: [ALL]` + `NET_ADMIN`, `no-new-privileges`, and a `read_only` zero-cap companion (see `docs/security-audit.md` SEC-04, `DECISIONS.md`).
- **`transmission-vpn` (companion torrent client):**
  - `network_mode: "service:vpn"`, `cap_drop: [ALL]` (zero capabilities, blocking `AF_PACKET` raw sockets), `read_only: true`, `security_opt: ["no-new-privileges:true"]`.
  - `depends_on: vpn: { condition: service_healthy, restart: true }`.
  - Peer bind set to `wg0` IPv4 address; RPC bind `0.0.0.0:9091` (never bound to `wg0`); UPnP/NAT-PMP disabled (`"port-forwarding-enabled": false`); IPv6 bind locked (`"bind-address-ipv6": "::1"`).

Sidecar startup and runtime behaviour, in order (`src/startup.rs`, `src/run.rs`, `src/main.rs`):

1. **Apply `drop_all` immediately:** Atomically install `table inet vpn_sidecar` with `forward`, `input`, and `output` chains (`policy drop`), `ct state invalid drop`, `meta nfproto ipv6 drop`, explicit `127.0.0.11` (Docker embedded DNS) drops, and `lo` accept only.
2. **Validate everything before opening rules:** Validate `SidecarEnv` (`RPC_PORTS` default `9091`, `RPC_ALLOW_CIDR` default RFC1918, optional `OUTER_IFACE`), `VPN_MODE` (`static` or `pia`, auto-detecting `pia` if any `PIA_*` key is present), static `wg0.conf` (`O_NOFOLLOW <= 64 KiB`, IPv4 required, non-zero keys, IPv4 endpoint, no hostnames) or `PiaEnv` + `PIA_CA_CERT`, and outer interface (`gw.oif` or `OUTER_IFACE`, gateway, outer IPv4 addresses). Validation failures leave `drop_all` intact and exit non-zero.
3. **Bring up tunnel & routing (mode-specific):**
   - *Static mode:* Atomically apply runtime firewall (`apply_runtime`), bring up `wg0` with `WG_FWMARK = 0xca6c`, add endpoint route, install multi-IP `REPLY_TABLE = 51821` (`from <outer_ip>/32` at priority `100` for all outer IPv4 addresses, no L4 selectors), set outer interface ARP base reachable time (`3600 s`), add `wg0` address, install `WG_TABLE = 51820` (`blackhole default` metric `1000` + `default dev wg0` metric `0`, rule priority `200` `not fwmark 0xca6c`), and write `/etc/resolv.conf` in-place.
   - *PIA mode:* Under `drop_all`, clear stale `wg0` and `table 51820`. *Phase 1 (`PIA_REGION` and/or `PIA_USER`/`PIA_PASS`):* read the outer IPv4 nameservers from `/etc/resolv.conf` (or from the copy saved at the first start in `/var/lib/vpn-sidecar/outer-nameservers`, which wins whenever it exists (a file starting with `# Written by vpn-sidecar.` and no saved copy fails closed); a `127.0.0.11`-only file fails closed with a "use the default bridge network" error); `apply_outer_bootstrap` state 1 allows only UDP/53 to those nameservers on the outer interface; resolve `serverlist.piaservers.net` (region) and `www.privateinternetaccess.com` (user/pass); state 2 allows only TCP/443 to the union of the resolved IPs; fetch `/vpninfo/servers/v6` over `webpki-roots` TLS (`<= 1 MiB`), verify PIA's RSA-2048 SHA-256 signature with the embedded key before parsing, and pick the region's first `wg` server (region must have `port_forward` when `PIA_PF_ENABLED=true`); POST `username`/`password` (multipart, random boundary) to `/api/client/v2/token` over `webpki-roots` TLS (`<= 64 KiB`, `200` only) for the token. Any phase-1 error rolls back to `drop_all` and exits non-zero. *Phase 2 (all PIA configs):* switch atomically to `apply_bootstrap` (allowing only TCP to the pinned `(server_ip, wg_api_port)` target on outer interface); register ephemeral X25519 key via `/addKey` over direct-IP pure-Rust TLS (pinning endpoint IP to `PIA_SERVER_IP` or the region's `wg` server, `PersistentKeepalive = 25`); bring up `wg0` + routes + `/etc/resolv.conf` under bootstrap firewall; atomically switch to `apply_runtime`.
4. **Runtime firewall rules (`apply_runtime`):**
   - `forward` (`policy drop`): `ct state invalid drop`, `meta nfproto ipv6 drop`, no `accept` rules.
   - `input` (`policy drop`): `ct state invalid drop`, `meta nfproto ipv6 drop`, `127.0.0.11` drop, `lo` accept, outer-iface endpoint UDP `ct state established`, `wg0` IPv4 `ct state established,related` (+ active PIA `forwarded_port` TCP/UDP only, never `RPC_PORTS`), outer-iface `RPC_ALLOW_CIDR` -> `RPC_PORTS` TCP.
   - `output` (`policy drop`): `ct state invalid drop`, `meta nfproto ipv6 drop`, `127.0.0.11` drop, `lo` accept, outer-iface `meta mark 0xca6c` endpoint UDP, `wg0` IPv4 accept, outer-iface `RPC_ALLOW_CIDR` `RPC_PORTS` `ct state established`.
5. **Steady-state & fail-closed shutdown:**
   - Health (`src/health.rs`): healthy iff `wg0` exists and latest handshake is within `180 s` (`MAX_HANDSHAKE_AGE`) and not skewed `> 5 s` (`MAX_CLOCK_SKEW`) into the future.
   - Watchdog (`src/run.rs`): monotonic + wall-clock tracking (`15 s` initial reconnect, `180 s` steady-state), recreates missing `wg0` or calls `emergency_fail_closed`, continuously refreshes gateway neighbour entry, and manages PIA `getSignature`/`bindPort` + atomic `0644` `PIA_PORT_FILE` writes (`server_vip:PIA_PF_PORT`).
   - Any post-`drop_all` startup failure or `SIGTERM`/`SIGINT` removes `PIA_PORT_FILE` (if set), deletes `wg0`, atomically restores `apply_drop_all()`, and returns `ExitCode::from(1)` so `ZeroizeOnDrop`/`Nl` destructors run.

## 5. Definition of done (`T1..T20` + Supply-Chain & Multi-Arch Gates)

All tests in [tests/harness/DESIGN.md](../../tests/harness/DESIGN.md) (`T1..T20`), `priv-runner` (`priv_smoke tunnel net firewall pia`), `leaky-control` (`t1 t2 t6 t12`), `cargo audit`, `cargo deny --workspace --locked check all`, `ci-check deps`/`elf`/`image`, and multi-arch `amd64` + `arm64` `FROM scratch` builds:

- `T1..T12`: Core tunnel up, peer-stopped stall & zero-leak (ARP excluded per owner amendment on `T2`/`T3`), reconnect without restart, `TERM`/`KILL` zero-leak (ARP included), container removal isolation, DNS/IPv6 leak checks, same-subnet and cross-subnet (`REPLY_TABLE`) web UI, `novpn` profile, no-kernel-WG error (`T9` on disposable Linux host), `T10` idle footprint (`< 15 MB`), and `T11` Rust boundary (`image`, `elf`, `cargo tree`, `README.md`).
- `T13..T20`: Hardening & PIA verification — `wg0 -> 9091` blocked (`T13`), `RPC_ALLOW_CIDR` enforcement (`T14`), unprivileged non-WG UDP blocked (`fwmark`, `T15`), IPv6 / `forward` (`ip_forward=1`) / `ct state invalid` dropped (`T16`), partial-startup error keeps `drop_all` (`T17`), containerized `fake-pia` zero-DNS TLS + PF lifecycle (`T18`), containerized unusable `wg0` + capless `vpn` (`T19`), and `vpn`/`transmission-vpn` container hardening (`T20`).
