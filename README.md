# rusty-vpn-sidecar

`vpn-sidecar` is a small static Rust container that connects a companion torrent container to a VPN provider over kernel WireGuard. The torrent container joins the sidecar's network namespace (`network_mode: "service:vpn"`), so all peer and tracker traffic goes through `wg0` or is dropped by an `nf_tables` kill switch.

## What it is and is not

- It is the **torrent download tunnel only**: the box to the VPN provider, used for peer and tracker traffic.
- It is **not** the tunnel between the box and its client apps. That is a separate component and is not designed or configured here.

Status: hardened `hardening-pia-refactor` (pure-Rust `nf_tables` netlink kill switch, `fwmark` policy routing, pure-Rust PIA NextGen TLS + port forwarding, zeroized secrets, container hardening, `T1..T22` harness); see [docs/plan/WAVES.md](docs/plan/WAVES.md).

## Modes & Configuration

`vpn-sidecar` validates all environment variables, config/CA files, and outer-interface state **while `drop_all` is enforced**, before opening bootstrap or runtime firewall rules. Any failure during startup or `SIGTERM`/`SIGINT` deletes `wg0` (best-effort), removes `PIA_PORT_FILE` if configured, and atomically applies `apply_drop_all()` before exiting non-zero (`ExitCode`).

### 1. Static `wg0.conf` mode (`VPN_MODE=static`)

Selected when `VPN_MODE=static`, or by default when `VPN_MODE` and all `PIA_*` variables are unset.

- `WG_CONFIG_PATH` (default: `/config/wg0.conf`): must be an absolute path without `..` or trailing `/`. Read via `O_NOFOLLOW` + regular-file check (`<= 64 KiB` / `65,536` bytes); symlinks, directories, FIFOs, and oversized files are rejected.
- Format (`wg-quick`-style INI):

  ```ini
  [Interface]
  PrivateKey = <base64 32-byte non-zero key>
  Address = 10.233.0.2/32
  DNS = 10.232.0.10

  [Peer]
  PublicKey = <base64 32-byte non-zero key>
  Endpoint = 198.51.100.10:51820
  AllowedIPs = 0.0.0.0/0
  PersistentKeepalive = 25
  ```

- Strict fail-closed validation (`src/config.rs`):
  - `[Interface]` requires `PrivateKey` (valid 32-byte base64, non-zero), `Address` (at least one IPv4 CIDR with non-unspecified address and prefix `1..=32`), and `DNS` (at least one non-unspecified/non-multicast/non-broadcast IPv4 address). Optional `MTU` (`1280..=9000`).
  - Exactly one `[Peer]` section is required, with `PublicKey` (valid 32-byte base64, non-zero), `Endpoint` (`IPv4:port`, non-zero port, non-unspecified/loopback/multicast/broadcast; hostnames are rejected so no pre-tunnel DNS occurs), and `AllowedIPs` (at least one IPv4 CIDR). Optional `PresharedKey` (non-zero 32-byte base64) and `PersistentKeepalive` (`0..=65535` or `off`).
  - Unknown sections, unknown keys, duplicate keys, or keys outside sections fail closed before replacing `drop_all`.

### 2. Dynamic ENV PIA NextGen mode (`VPN_MODE=pia`)

Selected when `VPN_MODE=pia` or auto-detected whenever **any** `PIA_*` environment variable is set (partial or unknown `PIA_*` configs fail closed rather than falling back to static mode).

| Environment variable | Required / Default | Description |
|---|---|---|
| `PIA_REGION` | **Required** (unless `PIA_SERVER_IP`+`PIA_SERVER_CN` set) | PIA region id (e.g. `br`, `us_florida`; `[a-z0-9_-]`, `1..=64`), picked from PIA's signed server list at startup. Mutually exclusive with `PIA_SERVER_IP`, `PIA_SERVER_CN`, `PIA_META_IP`, `PIA_META_CN`. See *Region by name* below. |
| `PIA_SERVER_IP` | **Required** (unless `PIA_REGION` set) | PIA WireGuard server IPv4 address (non-unspecified/loopback/multicast/broadcast). |
| `PIA_SERVER_CN` | **Required** (unless `PIA_REGION` set) | Expected TLS DNS hostname / Subject CN for `/addKey` and port-forwarding verification. |
| `PIA_USER` + `PIA_PASS` | **Required** (unless `PIA_TOKEN` set) | PIA credentials, POSTed before the tunnel to `https://www.privateinternetaccess.com/api/client/v2/token` (PIA's official manual-connections flow) for the token (non-empty, no CR/LF/NUL; `PIA_USER` rejects `:`). Needs an outer nameserver like `PIA_REGION` (bridge network, or a bind-mounted resolv.conf listing one). |
| `PIA_TOKEN` | **Required** (unless `PIA_USER`+`PIA_PASS` set) | Pre-acquired PIA auth token (no token request; with `PIA_SERVER_IP` no DNS at all). |
| `PIA_META_IP` / `PIA_META_CN` / `PIA_AUTH_PORT` | Removed | The old `/authv3/generateToken` meta-server flow; setting any of them fails startup with a "no longer used" error. |
| `PIA_WG_API_PORT` | Default: `1337` | TCP port (`1..=65535`) for `/addKey`. |
| `PIA_PF_ENABLED` | Default: `true` | Strict `"true"` or `"false"` (case-insensitive) enabling PIA NextGen port forwarding. |
| `PIA_PF_PORT` | Default: `19999` | TCP port (`1..=65535`) on `server_vip` inside `wg0` for `getSignature`/`bindPort`. |
| `PIA_PORT_FILE` | Default: `/run/vpn/forwarded_port` | Absolute path with a non-root parent directory for atomically writing the active forwarded port (`"{port}\n"`, mode `0644`). The sidecar also writes its network namespace id to `netns` in the same folder. |
| `PIA_PF_KEEPALIVE_SECS` | Default: `900` | Port-forwarding `bindPort` keepalive interval in seconds (`1..=3600`). |
| `PIA_CA_CERT` | Default: embedded `src/pia/ca.rsa.4096.crt` | Optional path to a single-cert PEM CA override (`O_NOFOLLOW`, regular file `<= 64 KiB`). |
| `PIA_DNS` | Default: unset (uses `dns_servers` from `/addKey`) | Optional comma-separated override of `1..=8` IPv4 DNS servers. |
| `PIA_SERVERLIST_PUBKEY` | Test only; valid only with `PIA_REGION` | PEM path overriding the embedded server-list RSA key (harness `fake-pia`). Never set in production. |
| `PIA_OUTER_CA` | Test only; valid only with `PIA_REGION` or `PIA_USER`/`PIA_PASS` | PEM path of the one CA trusted for the outer HTTPS calls (server list, token) instead of `webpki-roots` (harness `fake-pia`). Never set in production. |

PIA bootstrap and port-forwarding lifecycle (`src/pia/`, `src/startup.rs`, `src/run.rs`):

- **Region by name (`PIA_REGION`):** Needs the default Docker **bridge** network: on a user-defined network `/etc/resolv.conf` only lists `127.0.0.11`, which stays blocked (`SEC-05`), so startup fails closed. Before the tunnel, under a dedicated bootstrap firewall, the sidecar sends one DNS lookup of `serverlist.piaservers.net` (UDP/53 only, only to the outer nameservers) and one HTTPS GET of `/vpninfo/servers/v6` to the resolved IPs (TLS verified against embedded `webpki-roots`, body `<= 1 MiB`). The list's RSA signature is verified fail closed against PIA's public key embedded from `pia-foss/desktop` before parsing; the region's first `wg` server is used, and the region must support port forwarding when `PIA_PF_ENABLED=true`. With `PIA_USER`/`PIA_PASS` the same phase also resolves `www.privateinternetaccess.com` and POSTs the credentials (multipart, TLS verified against `webpki-roots`, reply `<= 64 KiB`, no redirects) for the token. This reveals only "uses PIA", which the WireGuard endpoint already reveals (`DECISIONS.md`). At the first start the outer nameservers are saved to `/var/lib/vpn-sidecar/outer-nameservers` in the sidecar's own rootfs, never in the resolv.conf the companion shares, so a restarted container (Docker does not regenerate a modified resolv.conf) can still reach the list. The saved copy wins whenever it exists, so a companion that later rewrites the shared file cannot steer the lookup. This works as is with a writable rootfs (the Unraid template); with `--read-only` add `--tmpfs /var/lib/vpn-sidecar` (a restart then fails closed: recreate the container). Don't put a volume there: it would keep the first network's nameservers across recreates. Switching an existing container to `PIA_REGION` needs a recreate.
- **Direct-IP TLS to the WireGuard server:** `/addKey` and port forwarding connect directly to `SocketAddrV4` over pure-Rust `rustls 0.23` (`rustls-rustcrypto`) with a custom `PiaCertVerifier` pinned exclusively to the single PIA CA (enforces SAN when present, falling back to exact non-wildcard Subject CN only when SAN is absent).
- **Atomic bootstrap transition:** Under `drop_all`, clears any stale `wg0` and `table 51820` rules/routes, switches atomically to `apply_bootstrap` (allowing only TCP to the pinned bootstrap `(ip, port)` targets on the outer interface), acquires a token (if needed), generates an ephemeral X25519 keypair, calls `/addKey` (always pinning the WG peer endpoint IP to `PIA_SERVER_IP` with `PersistentKeepalive = 25`), brings up `wg0` + routes + `/etc/resolv.conf` while bootstrap isolation holds, and atomically switches to `apply_runtime`.
- **Port forwarding (`server_vip:PIA_PF_PORT`, default `19999`):** Calls `getSignature` and `bindPort` over `wg0`, rejects `port == 0`, payloads `> 16 KiB`, expired RFC 3339 timestamps, or collisions with `RPC_PORTS`, atomically opens `wg0` TCP+UDP for the active forwarded port via `apply_runtime`, and atomically writes `PIA_PORT_FILE` (mode `0644` via unique sibling temp file + `sync_all` + `rename`, refusing symlinks/non-regular files). Renews within 24 hours of expiration or on `bindPort` rejection; fails closed (`apply_runtime(None)` + removes `PIA_PORT_FILE`, escalating to `wg0` down + `apply_drop_all()` if firewall rollback fails).

## Hardened Kill Switch, Policy Routing & Runtime Controls

`vpn-sidecar` installs one `nf_tables` `inet` table (`vpn_sidecar`) via pure-Rust netlink batches (`src/firewall/nft.rs`, `src/firewall/mod.rs`) with `forward`, `input`, and `output` base chains all set to policy `drop`:

- **Outer interface detection (`OUTER_IFACE`):** Auto-detected from the main table's IPv4 default gateway (`gw.oif`) or overridden via validated `OUTER_IFACE` (`1..=15` ASCII graphic bytes, no `/`, not `lo` or `wg0`).
- **WireGuard `fwmark` (`WG_FWMARK=0xca6c` / `51820`):** Set on the kernel WireGuard socket (`src/tunnel/kernel.rs`); outer-interface UDP endpoint egress requires `meta mark 0xca6c` so unprivileged processes in the shared namespace cannot send plaintext UDP to the endpoint.
- **Policy routing (`src/net/mod.rs`):**
  - `WG_TABLE = 51820` (`WG_RULE_PRIORITY = 200`): `not fwmark 0xca6c lookup 51820`, containing `default dev wg0` (metric `0`) and `blackhole default` (metric `1000`, `WG_BLACKHOLE_METRIC`) so `wg0` disappearance never falls back to `main`.
  - `REPLY_TABLE = 51821` (`REPLY_RULE_PRIORITY = 100`): installs `from <outer_ip>/32 lookup 51821` for **all** IPv4 addresses on the outer interface (without L4 port selectors so Linux `rp_filter` `flowi4` lookups succeed), with link-scope subnet routes (`prefix < 32`) and default via the original gateway. Replies to allowed LAN RPC clients therefore always leave via the outer interface, even across subnets (`T12`).
- **Chain baseline (`drop_all`, `bootstrap`, and `runtime`):**
  - `forward`: `ct state invalid drop`, `meta nfproto ipv6 drop`, policy `drop` (no `accept` rules).
  - `input` and `output`: start with `ct state invalid drop` and `meta nfproto ipv6 drop`, explicitly drop Docker embedded DNS `127.0.0.11` (`saddr`/`daddr`) before `lo` accept, and restrict `wg0` inbound strictly to `meta nfproto ipv4 ct state established,related accept` plus the active PIA `forwarded_port` (if enabled). `RPC_PORTS` is never opened on `wg0`.
- **LAN RPC allowlist:**
  - `RPC_PORTS` (default: `9091`, `1..=8` unique non-zero TCP ports).
  - `RPC_ALLOW_CIDR` (default: `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`, `1..=16` IPv4 CIDRs with `1 <= prefix <= 32`). Enforced on the outer interface (`input` + `ct state established` `output`).

## Container Hardening, Compose Usage & RPC Safety

Recommended container security settings (verified by `T20` in `tests/harness/compose.yaml`):

- **Sidecar (`vpn`):** `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]` (only capability needed), `read_only: true`, `security_opt: ["no-new-privileges:true"]`, `tmpfs: ["/run/vpn:rw,noexec,nosuid,nodev,mode=0755"]`, writable bind mount for `/etc/resolv.conf` (updated in-place with `O_TRUNC` + `O_NOFOLLOW`), and IPv6 disabled (`net.ipv6.conf.all.disable_ipv6=1`, `net.ipv6.conf.default.disable_ipv6=1`).
- **Unraid exception (`SEC-04`):** the Unraid template runs the sidecar **without `--read-only`** and without a resolv.conf bind mount, so it writes VPN DNS into Docker's own `/etc/resolv.conf`, which the companion shares. Compensating controls: `FROM scratch` rootfs with one static binary, `cap_drop` ALL + `NET_ADMIN` only, `no-new-privileges`, and a `--read-only` zero-cap companion. `T20` still tests the `--read-only` + bind-mount variant; a separate harness case tests the writable-rootfs variant. See [docs/security-audit.md](docs/security-audit.md) and `DECISIONS.md`.
- **Companion torrent container (`transmission-vpn`):** `network_mode: "service:vpn"`, `cap_drop: [ALL]` (zero capabilities, preventing `AF_PACKET` raw sockets), `read_only: true`, `security_opt: ["no-new-privileges:true"]`, `depends_on: vpn: { condition: service_healthy, restart: true }`.
- **RPC & Transmission safety:**
  - Enable Transmission RPC authentication (`rpc-authentication-required: true` with strong credentials) in production and narrow `RPC_ALLOW_CIDR` to the smallest trusted LAN CIDR(s) rather than leaving all RFC1918 space open.
  - Disable UPnP/NAT-PMP (`"port-forwarding-enabled": false`) and avoid IPv6 wildcard binds (`"bind-address-ipv6": "::1"`) as configured in `tests/harness/transmission/settings.json`.
  - Set `"bind-address-ipv4"` to the `wg0` address without `/32` when using static mode, and leave `"rpc-bind-address": "0.0.0.0"` (never bind RPC to `wg0`).
- Minimum Docker Compose version: `2.17.0`.

Build the product image:

```sh
docker build -f docker/Dockerfile -t vpn-sidecar:dev .
```

### Published image and Unraid

GitHub Actions only builds and publishes the image (`.github/workflows/publish.yml`; there is no CI test job, the gate runs locally before pushing). It pushes multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/1um-org/rusty-vpn-sidecar` once the image checks pass: `latest` + `sha-<short>` on `main`, `vX.Y.Z` on `v*` tags. The repo is private, so make the package public once in GitHub package settings (Package settings -> Change visibility), or Unraid cannot pull it without `docker login`.

`unraid/rusty-vpn-sidecar.xml` is the Unraid Docker template (bridge network, `PIA_REGION`, `PIA_USER`/`PIA_PASS`, port `9091` for the companion Transmission, and `/run/vpn` on the Docker named volume `rusty-vpn-run` for `forwarded_port`, set in ExtraParams as `--mount type=volume,src=rusty-vpn-run,dst=/run/vpn`). Transmission joins with Network Type `Container: rusty-vpn-sidecar`, mounts the same volume with `--mount type=volume,src=rusty-vpn-run,dst=/run/vpn,readonly,volume-nocopy`, and distinguishes two recovery cases:

- **Plain sidecar restart (tunnel failure, crash, reboot):** the sidecar atomically overwrites `/run/vpn/netns` (`net:[<inode>]`, `0644`, `O_NOFOLLOW`) beside `PIA_PORT_FILE` at process start before PIA login (and removes it on graceful shutdown or startup failure). `rusty-transmission` detects the `netns` mismatch within its fast poll window (~5–10s, logging `netns_rejoin`) and exits so `--restart=unless-stopped` re-joins the new namespace automatically. The old namespace stays `drop_all`, so nothing leaks meanwhile.
- **Container recreate / image update (new container ID):** Docker pins `--network container:<id>` to the old container ID, so `netns` alone cannot move the companion. Recreate the companion too (`docker compose --profile vpn up -d --force-recreate`, or click Apply on `rusty-transmission` in Unraid) alongside `netns` updates.

Don't map `/run/vpn` to a host folder: Unraid creates missing appdata folders as `99:100` `0755`, and the sidecar (root with only `NET_ADMIN`, no `CAP_DAC_OVERRIDE`) cannot write there, so port forwarding fails with an error naming the folder's owner. A fresh named volume is `root:root 0755`; the port file is `0644`, readable by Transmission (`99:100`).

## Verification & Tests

Prerequisites:
- Linux host or Docker Desktop / OrbStack Linux VM with Docker and Docker Compose `>= 2.17.0`.
- A Rust toolchain (`rustc`, `cargo`, `rustfmt`, `clippy`; `cargo-audit` and `cargo-deny` for supply-chain checks).
- For `T9` only: a disposable Linux host with `sudo` and a loadable `wireguard` kernel module (`HARNESS_HOST_MODULE_CONTROL=1`).

1. **Harness E2E suite (`T1..T8`, `T10..T22` on macOS/non-host-module environments, or `all` with `T9` on disposable Linux):**

   ```sh
   docker build -f docker/Dockerfile -t vpn-sidecar:dev .
   cargo run -p harness --locked -- t1 t2 t3 t4 t5 t6 t7 t8 t10 t11 t12 t13 t14 t15 t16 t17 t18 t19 t20 t21 t22
   ```

   - `cargo run -p harness --locked -- list` prints all 22 tests (`t1..t22`).
   - `SIDECAR_IMAGE` selects the image under test (default `vpn-sidecar:dev`).
   - Output is one line per test: `T<n> PASS` or `T<n> FAIL: <reason>`.
   - Measured idle memory and multi-arch binary sizes: see [docs/footprint.md](docs/footprint.md).

2. **Leaky-control negative gate (`vpn-sidecar-control:dev`):**

   ```sh
   docker build -t vpn-sidecar-control:dev tests/harness/control
   SIDECAR_IMAGE=vpn-sidecar-control:dev cargo run -p harness --locked -- t1 t2 t6 t12
   ```

   Verify captured output passes `cargo run -p ci-check --locked -- control <output-file>` (`T1 PASS`, `T2 FAIL ... leak`, `T6 FAIL ... leak`, `T12 FAIL`).

3. **Privileged module tests (`priv_smoke`, `tunnel`, `net`, `firewall`, `pia`):**

   ```sh
   cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall pia
   ```

4. **Supply-chain, lint & boundary checks:**

   ```sh
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets --locked -- -D warnings
   cargo test --workspace --locked
   cargo test --manifest-path tests/harness/fake-pia/Cargo.toml --locked
   cargo audit
   cargo audit --no-fetch -f tests/harness/control/Cargo.lock
   cargo audit --no-fetch -f tests/harness/fake-pia/Cargo.lock
   cargo audit --no-fetch -f tests/harness/internet/Cargo.lock
   cargo deny --workspace --locked check all
   cargo tree -p vpn-sidecar --edges no-dev --target all --locked > deps.txt
   cargo run -p ci-check --locked -- deps deps.txt
   ```

   Multi-arch ELF & image boundary checks (`amd64` / `arm64`):

   ```sh
   docker buildx build --platform linux/amd64 -f docker/Dockerfile -t vpn-sidecar:dev-amd64 --load .
   docker buildx build --platform linux/arm64 -f docker/Dockerfile -t vpn-sidecar:dev-arm64 --load .
   cargo run -p ci-check --locked -- image <arch> <file.txt> <files.txt>
   cargo run -p ci-check --locked -- elf <extracted-vpn-sidecar-binary>
   ```

5. **Explicit user-run checks (disposable Linux host / live provider):**
   - **Host-module `T9`:** On a disposable Linux host (never a developer workstation), run:
     ```sh
     HARNESS_HOST_MODULE_CONTROL=1 cargo run -p harness --locked -- t9
     ```
     (`T9` uses `sudo modprobe -r wireguard` and `/etc/modprobe.d/harness-t9-wireguard.conf`, then restores the module.)
   - **Live PIA smoke test:** Run the container against a real PIA NextGen region with `PIA_SERVER_IP`, `PIA_SERVER_CN`, and `PIA_USER`/`PIA_PASS` (or `PIA_TOKEN`) to verify real-world `/addKey` + `server_vip:19999` port forwarding end to end.

## Non-Rust dependencies

The project rule is that all code we write is Rust. [docs/plan/SPEC.md](docs/plan/SPEC.md) section 3 lists the approved exceptions; each non-Rust item below is used as-is and is not ported.

| Item | Language | Where | Why allowed (SPEC section 3) |
|---|---|---|---|
| Linux kernel WireGuard | C | Host kernel, runtime | Part of the OS; kernel WireGuard decision |
| Linux kernel netfilter (nftables) | C | Host kernel, runtime | Part of the OS; enforces the kill switch |
| Docker and Docker Compose | Go | Development and runtime, not shipped | Development-time runtime only, not shipped code |
| musl libc | C | Statically linked into the binary by the Rust musl target | Allowed libc under SPEC test 11 |
| `rust-lld` | C++ (LLVM) | Build time only, not shipped (linker) | Build-time linker; not shipped |
| `rust:1-bookworm` builder image (`@sha256:75d26c23...`) | C and others | Build time only, not shipped | Build-time base; not in the product image |
| Alpine base images (`@sha256:...`), `tcpdump`, `curl`, `bind-tools`, `iproute2`, `iputils`, `nftables`, `wireguard-tools`, `iptables`, `socat`, `openssl` | C | Harness containers (`vpn-server`, `capture`, `lan-client`, `router`, `control`, `fake-pia`) | Test-only tools, never in the product image |
| `nftables`, `iputils-ping` | C | `priv-runner` test image | Test-only tools, never in the product image |
| `lscr.io/linuxserver/transmission:4.0.6` (`@sha256:452310cb...`) | C | Torrent stand-in container | Upstream image, unmodified; not our code |

The product image is `FROM scratch` with one static Rust binary (`/usr/local/bin/vpn-sidecar`). It contains no `wg`, `ip`, or `nft` binaries, no `libnftnl` or `libmnl`, and no C crypto/TLS libraries (`ring`, `aws-lc-rs`, `openssl`).

## Crate choices

- **Pure-Rust `nf_tables` batch engine (`src/firewall/nft.rs`) over `netlink-sys` 0.9:** Replaced `rustables`/`bindgen`/`libclang` so there is zero C/C++ build-time toolchain and full support for `forward` drop, `ct state invalid drop`, `meta nfproto ipv6 drop`, `meta mark`, and CIDR matching.
- **`rtnetlink` 0.24** and **`wireguard-uapi` 3:** Kernel links, addresses, `fwmark`/reply policy routing, neighbour refresh, and WireGuard device control over netlink.
- **Pure-Rust TLS & crypto:** `rustls` 0.23 (`default-features = false`), `rustls-rustcrypto` (`0.1.0-pre.0`), `tokio-rustls` 0.26 (`default-features = false`), `rustls-webpki` 0.103 (`default-features = false`), `x509-parser` 0.18, `x25519-dalek` 3, `getrandom` 0.2, and `zeroize` 1. `deny.toml` and `ci-check deps`/`elf` ban `ring`, `aws-lc-rs`, `openssl`, `cc`, `bindgen`, `clang-sys`, and `rustables` from the active dependency graph and ELF binary.
- **`tokio`** with the `current_thread` runtime (`#[tokio::main(flavor = "current_thread")]`).

## Known limits

- `depends_on` with `restart: true` does not reattach the torrent container after the sidecar is recreated (container recreate/image update changes the container ID, and Docker pins `--network container:<id>` to the old ID). Recreate the torrent container too (`docker compose --profile vpn up -d --force-recreate`, or click Apply on `rusty-transmission` in Unraid). Plain sidecar restarts keep the container ID and are handled automatically via `/run/vpn/netns` (`netns_rejoin`).
- Owner amendment: ARP is outside the packet-leak checks (originally SPEC 6.2). `T2` and `T3` ignore ARP in their leak check (`tunnel_leaks_except_arp`), `T6` never matched ARP, and `T4` still counts every non-WireGuard frame, ARP included. The sidecar keeps the next hop to the endpoint fresh over netlink (base reachable time 3600 s). The single `inet` firewall table cannot filter ARP by design.
- IPv6 is disabled (`meta nfproto ipv6 drop` in nftables + container `disable_ipv6=1` sysctls).

## Plan & Audits

- [docs/plan/SPEC.md](docs/plan/SPEC.md): specification and definition of done
- [docs/plan/WAVES.md](docs/plan/WAVES.md): waves and tasks
- [docs/security-audit.md](docs/security-audit.md): adversarial security audit (27/27 findings `FIXED`)
- [docs/done-audit.md](docs/done-audit.md): verification and spec coverage audit
