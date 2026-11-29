# Security Audit — `rusty-vpn-sidecar`

## 1. Header & Audit Scope

- **Repository:** `/Users/amartins/Desktop/1um/rusty-vpn-sidecar`
- **Branch:** `hardening-pia-refactor`
- **Commit:** `9a1424b`
- **Audit Type:** Adversarial security, fail-closed, secrets-handling, supply-chain, and code-hygiene audit
- **Toolchain & Environment Baseline:**
  - Host OS: macOS (`rustc 1.91.1`)
  - Local build note: `cargo check` / `cargo test` fail on macOS due to Linux-only `netlink-sys` / netlink dependencies; Linux/Docker builds are required for compilation and integration verification.
  - Supply-chain tooling: `cargo-audit` and `cargo-deny` are not yet installed locally and are absent from CI.
- **Scope:** Production sidecar crate (`src/`), Docker/Compose manifests (`docker/`, `tests/harness/compose.yaml`), CI workflows (`.github/workflows/ci.yml`), privileged test runner and harness (`crates/priv-runner/`, `crates/harness/`, `crates/ci-check/`), and repository documentation/spikes (`README.md`, `docs/`, `spikes/`).

---

## 2. Summary Table

| ID | Severity | Category | Location | Status |
| --- | --- | --- | --- | --- |
| `SEC-01` | CRITICAL | Security & Exposure (Non-WG UDP Exfiltration / Missing `fwmark`) | `src/tunnel/kernel.rs:103-106`, `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs` | `FIXED` |
| `SEC-02` | CRITICAL | Security & Exposure (`wg0` Unrestricted Inbound Exposure & Unauthenticated RPC) | `src/firewall/mod.rs`, `tests/firewall.rs`, `tests/harness/transmission/settings.json` | `FIXED` |
| `SEC-03` | CRITICAL | Security & Exposure (Outer-Interface Unrestricted RPC Exposure & Hardcoded Port) | `src/env.rs`, `src/firewall/mod.rs`, `src/startup.rs`, `tests/firewall.rs` | `FIXED` |
| `SEC-04` | HIGH | Security & Exposure (Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps) | `tests/harness/compose.yaml:51-88`, `docs/plan/SPEC.md:70-87`, `docker/Dockerfile:44-51` | `FIXED` |
| `SEC-05` | HIGH | Security & Exposure (Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel) | `src/firewall/mod.rs`, `tests/firewall.rs` | `FIXED` |
| `SEC-06` | HIGH | Security & Exposure (Hardcoded `"eth0"` Outer Interface Name) | `src/startup.rs`, `src/net/mod.rs`, `src/firewall/mod.rs`, `src/run.rs`, `tests/net.rs` | `FIXED` |
| `SEC-07` | HIGH | Security & Exposure (Missing `forward` Drop Chain) | `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs` | `FIXED` |
| `SEC-08` | HIGH | Security & Exposure (Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config) | `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`, `tests/harness/compose.yaml` | `FIXED` |
| `SEC-09` | MEDIUM | Security & Exposure (Missing `ct state invalid drop`) | `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs` | `FIXED` |
| `SEC-10` | MEDIUM | Security & Exposure (Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`) | `src/net/mod.rs`, `src/startup.rs`, `src/run.rs`, `tests/net.rs` | `FIXED` |
| `SEC-11` | MEDIUM | Security & Exposure (Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts) | `tests/harness/keys/client.key:1`, `tests/harness/keys/server.key:1`, `tests/harness/keys/server.conf:4`, `tests/harness/keys/wg0.conf:4`, `tests/harness/.gitignore:1`, `tests/harness/.run/t10/footprint.txt:1` | `FIXED` |
| `SEC-12` | MEDIUM | Security & Exposure (Insecure Test Harness Transmission Defaults & `0777` Host Dirs) | `tests/harness/transmission/settings.json:10`, `tests/harness/transmission/settings.json:35`, `tests/harness/transmission/settings.json:43-53`, `crates/harness/src/docker.rs:128` | `FIXED` |
| `SEC-13` | HIGH | Security & Exposure (Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`) | `tests/harness/compose.yaml:41-49`, `crates/priv-runner/src/main.rs:122` | `FIXED` |
| `FC-01` | HIGH | Fail-Closed (Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`) | `src/startup.rs:48-67`, `src/startup.rs:108-171`, `src/tunnel/kernel.rs:113-145`, `src/main.rs:45` | `FIXED` |
| `FC-02` | HIGH | Fail-Closed (Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall) | `src/health.rs:10-18`, `src/health.rs:29`, `src/health.rs:69-73`, `src/run.rs:37-43` | `FIXED` |
| `FC-03` | HIGH | Fail-Closed (Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`) | `src/config.rs:175-179`, `src/config.rs:191-198`, `src/config.rs:233-238`, `src/config.rs:263-271`, `src/config.rs:281-294`, `src/config.rs:296-318`, `src/net/mod.rs:96-121` | `FIXED` |
| `FC-04` | MEDIUM | Fail-Closed (Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure) | `src/run.rs:32-44`, `src/run.rs:66-103`, `src/tunnel/kernel.rs:85-109`, `src/tunnel/kernel.rs:161-165` | `FIXED` |
| `FC-05` | MEDIUM | Fail-Closed (Signal Cancellation During Startup & Unbounded Config Read) | `src/main.rs:38-70`, `src/startup.rs:103-106`, `src/startup.rs:121-171` | `FIXED` |
| `SECRET-01` | HIGH | Secrets Handling (Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials) | `Cargo.toml:10-16`, `src/config.rs:11-18`, `src/config.rs:27-47`, `src/config.rs:263-271`, `src/startup.rs:42-51`, `src/main.rs:41-69` | `FIXED` |
| `SECRET-02` | MEDIUM | Secrets Handling (Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing) | `src/net/mod.rs:351-369`, `src/config.rs:169`, `src/config.rs:177`, `src/config.rs:210`, `src/config.rs:299`, `src/config.rs:316`, `tests/harness/control/src/main.rs:152` | `FIXED` |
| `SC-01` | HIGH | Supply-Chain & Build Security (Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions) | `docker/Dockerfile:9`, `docker/Dockerfile:16-21`, `crates/priv-runner/Dockerfile:2-4`, `tests/harness/compose.yaml:42,73,91,157,186`, `tests/harness/capture/Dockerfile:1-2`, `tests/harness/lan-client/Dockerfile:1-2`, `tests/harness/vpn-server/Dockerfile:1-2`, `tests/harness/control/Dockerfile:1-8`, `tests/harness/internet/Dockerfile:1-7`, `.github/workflows/ci.yml:10-14,60,84,98,120` | `PARTIAL` |
| `SC-02` | HIGH | Supply-Chain & Build Security (`rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack) | `Cargo.toml`, `Cargo.lock`, `src/firewall/nft.rs`, `src/firewall/mod.rs` | `FIXED` |
| `SC-03` | MEDIUM | Supply-Chain & Build Security (Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries) | `.github/workflows/ci.yml:9-24`, `crates/harness/src/boundary.rs:152-172`, `crates/ci-check/src/lib.rs:169-207`, `Cargo.lock:1-1031` | `PARTIAL` |
| `KISS-01` | MEDIUM | KISS / Test Hygiene (Test-Only Helpers Compiled Into Prod Binary) | `src/firewall/mod.rs:85-99,154-179`, `src/net/mod.rs:392-401`, `src/run.rs:24-44`, `src/tunnel/kernel.rs:18-26` | `FIXED` |
| `KISS-02` | LOW | YAGNI (Speculative Single-Impl Async Traits `Tunnel` and `Steps`) | `src/tunnel/mod.rs:11-16`, `src/tunnel/kernel.rs:85`, `src/startup.rs:13-20` | `FIXED` |
| `KISS-03` | LOW | DRY (Duplicated Netlink/Link/Neighbour/Harness Helpers) | `src/net/mod.rs:82-92,170-178,440-467`, `src/tunnel/kernel.rs:64-71`, `src/startup.rs:121-122`, `src/run.rs:50-56`, `tests/net.rs:55-63,247-269`, `crates/harness/src/tests/t4.rs:76-85`, `crates/harness/src/tests/t5.rs:44-53`, `crates/harness/src/tests/t9.rs:11`, `crates/harness/src/tests/t12.rs:17` | `FIXED` |
| `KISS-04` | MEDIUM | Repo Hygiene (Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits) | `spikes/arp-silence/Dockerfile:8-9`, `spikes/s1-firewall/`, `spikes/s2-wireguard/`, `spikes/s4-docker/compose.yaml`, `docker/Dockerfile:13`, `README.md:10,14`, `docs/done-audit.md:3,81`, `docs/plan/INDEX.md`, `docs/plan/SPEC.md`, `docs/plan/WAVES.md`, `.github/workflows/ci.yml:14`, `crates/harness/src/pcap.rs:197`, `crates/harness/src/tests/t5.rs:38`, `crates/harness/src/tests/t12.rs:186`, `crates/ci-check/src/lib.rs:94-121` | `PARTIAL` |

---

## 3. Detailed Findings

### 3.1 Security & Exposure

#### `SEC-01` — Non-WG UDP Exfiltration / Missing `fwmark`
- **ID:** `SEC-01`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (Non-WG UDP Exfiltration / Missing `fwmark`)
- **file:line:** `src/tunnel/kernel.rs:103-106`, `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`
- **Description:** `firewall::apply` permits any packet matching `oifname "eth0" ip daddr <ep_ip> udp dport <ep_port> accept` and `iifname "eth0" ip saddr <ep_ip> udp sport <ep_port> ct state established accept`, while `KernelTunnel::reapply` configures `wireguard_uapi::linux::set::Device` without setting a WireGuard `fwmark`.
- **Exploit / Risk:** Any unprivileged process inside the shared network namespace (such as `transmission-vpn` or a compromised parser) can open a plain UDP socket to `<endpoint_ip>:<endpoint_port>` and exfiltrate arbitrary unencrypted payloads over `eth0` and receive replies via conntrack, completely bypassing WireGuard encryption.
- **Planned Fix or Accepted-Risk Rationale:** Set a dedicated `fwmark` (e.g. `0xca6c`) on the kernel WireGuard device over netlink, and require `meta mark <WG_FWMARK>` on the outer-interface UDP output rule in `nftables`. Unprivileged processes without `CAP_NET_ADMIN` cannot set `SO_MARK`, isolating endpoint UDP strictly to the kernel WireGuard socket.
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2` (`src/tunnel/kernel.rs` `WG_FWMARK = 0xca6c`, `src/firewall/mod.rs`, `src/firewall/nft.rs`, `src/startup.rs`, `tests/firewall.rs`, `tests/tunnel.rs`, `tests/net.rs`)

#### `SEC-02` — `wg0` Unrestricted Inbound Exposure & Unauthenticated RPC
- **ID:** `SEC-02`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (`wg0` Unrestricted Inbound Exposure & Unauthenticated RPC)
- **file:line:** `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`, `tests/harness/transmission/settings.json`, `README.md`
- **Description:** `firewall::apply` inserts `iifname "wg0" accept` and `oifname "wg0" accept` unconditionally. Transmission binds RPC to `0.0.0.0:9091` with `"rpc-authentication-required": false` and `"rpc-whitelist-enabled": false` (`tests/harness/transmission/settings.json:43-53`).
- **Exploit / Risk:** Any host on the VPN provider's tunnel subnet, compromised VPN gateway, or remote internet peer (especially once port forwarding is enabled) can open new connections to any port listening on `wg0`, including unauthenticated Transmission RPC on TCP `9091`, allowing remote torrent injection, filesystem writes, and data exfiltration.
- **Planned Fix or Accepted-Risk Rationale:** Replace `iifname "wg0" accept` with `iifname "wg0" ct state established,related accept`, plus explicit `iifname "wg0" {tcp,udp} dport <active_forwarded_port> ct state new,established accept` only when PIA port forwarding is active (rejecting forwarded port == any configured RPC port). Never permit `9091` inbound on `wg0`.
- **Status:** `FIXED` — commit `879a931` (`src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`; `wg0` restricted to `ct state established,related` + optional active `forwarded_port`, rejecting `0` or collision with `rpc_ports`; Wave 5 `tests/harness/transmission/settings.json` / `README.md` cleanup)

#### `SEC-03` — Outer-Interface Unrestricted RPC Exposure & Hardcoded Port
- **ID:** `SEC-03`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (Outer-Interface Unrestricted RPC Exposure & Hardcoded Port)
- **file:line:** `src/env.rs`, `src/firewall/mod.rs`, `src/startup.rs`, `tests/firewall.rs`
- **Description:** `RPC_PORT` is hardcoded to `9091`, and `iifname "eth0" tcp dport 9091 accept` accepts inbound TCP 9091 from any IPv4 or IPv6 source (`0.0.0.0/0` and `::/0`) without CIDR restrictions.
- **Exploit / Risk:** Combined with unauthenticated Transmission RPC bound to `0.0.0.0`, publishing `9091:9091` on a host with a public or multi-tenant network exposes unauthenticated full control of the torrent client to the entire network/internet.
- **Planned Fix or Accepted-Risk Rationale:** Make RPC port(s) ENV-configurable (default `9091`, validated non-zero `u16` list) and enforce a strict IPv4 source CIDR allowlist ENV (default `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`, fail-closed on malformed syntax, reject `0.0.0.0/0` by default) on the outer interface input rule (`ip saddr { <cidrs> } tcp dport { <ports> } ct state new,established accept`), with matching `ip daddr { <cidrs> }` on output `ct state established`.
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2` (`src/env.rs`, `src/firewall/mod.rs`, `src/startup.rs`, `tests/firewall.rs`; bounded ENV `RPC_PORTS` & `RPC_ALLOW_CIDR` enforced on outer interface)

#### `SEC-04` — Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps
- **ID:** `SEC-04`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps)
- **file:line:** `tests/harness/compose.yaml:51-88`, `docs/plan/SPEC.md:70-87`, `docker/Dockerfile:44-51`
- **Description:** Neither `tests/harness/compose.yaml` (`vpn` and `transmission-vpn`), `docs/plan/SPEC.md`, nor `README.md` configures `cap_drop: [ALL]` (retaining Docker defaults including `CAP_NET_RAW`), `security_opt: ["no-new-privileges:true"]`, or `read_only: true`. `docker/Dockerfile` sets no `USER` directive.
- **Exploit / Risk:** Any process holding default `CAP_NET_RAW` (e.g. `transmission-vpn`) can open an `AF_PACKET` raw socket and inject/sniff raw L2 Ethernet frames directly on `eth0`, completely bypassing `inet` nftables filter hooks. Missing `read_only: true` and `no-new-privileges:true` expands post-compromise persistence.
- **Planned Fix or Accepted-Risk Rationale:** Document and test `cap_drop: [ALL]` + minimal `cap_add: [NET_ADMIN]` (only on `vpn`, zero caps on `transmission-vpn`), `security_opt: ["no-new-privileges:true"]`, and `read_only: true` (with explicit writable tmpfs/bind mounts only for `/etc/resolv.conf` and forwarded port file) in Compose specs and harness Compose.
- **Status:** `FIXED` — commits `336810e`, `cbbdb8f` (`tests/harness/compose.yaml` `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]` on `vpn` only, `read_only: true`, `no-new-privileges:true`, verified by `T20`; `docs/plan/SPEC.md`/`README.md` doc sync tracked under `KISS-04` for Wave 5B)

#### `SEC-05` — Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel
- **ID:** `SEC-05`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel)
- **file:line:** `src/firewall/mod.rs`, `tests/firewall.rs`
- **Description:** `apply_drop_all()` and `apply()` accept all traffic on `lo` (`iifname "lo" accept`, `oifname "lo" accept`). On user-defined Docker networks, Docker injects iptables NAT redirecting `127.0.0.11:53` to Docker's host-side DNS proxy socket (`WAVES.md:199`).
- **Exploit / Risk:** Any process in the shared namespace that ignores `/etc/resolv.conf` and queries `127.0.0.11:53` (UDP or TCP) leaks DNS queries straight to the host's DNS resolver via loopback without ever touching `eth0` or `wg0`.
- **Planned Fix or Accepted-Risk Rationale:** Explicitly drop `ip daddr 127.0.0.11` (and `127.0.0.11` source) before `oifname "lo" accept` / `iifname "lo" accept` in all rulesets (`drop_all`, bootstrap, runtime).
- **Status:** `FIXED` — commit `879a931` (`src/firewall/mod.rs`, `tests/firewall.rs`; `127.0.0.11` saddr/daddr dropped before `lo` accept in `drop_all`, `bootstrap`, and `runtime`)

#### `SEC-06` — Hardcoded `"eth0"` Outer Interface Name
- **ID:** `SEC-06`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Hardcoded `"eth0"` Outer Interface Name)
- **file:line:** `src/startup.rs`, `src/net/mod.rs`, `src/firewall/mod.rs`, `src/run.rs`, `tests/net.rs`
- **Description:** `"eth0"` is hardcoded across `firewall::apply`, `firewall::expected_ruleset`, `LinuxSteps::net_setup` (`set_arp_base_reachable_ms`), and `run::refresh_next_hop` (`refresh_neighbour`), even though `LinuxSteps::net_setup` queries `gw.oif` dynamically (`src/startup.rs:125, 137`).
- **Exploit / Risk:** On networks/runtimes where the default-gateway interface is not `eth0` (e.g., `eth1`, `enp0s3`, Podman/Kubernetes/macvlan/multi-NIC containers), `set_arp_base_reachable_ms` fails (`NoInterface("eth0")`). If `eth0` is a secondary/management NIC while `eth1` is the default gateway, `firewall::apply` opens RPC/UDP on the wrong NIC and drops WireGuard on the real outer interface.
- **Planned Fix or Accepted-Risk Rationale:** Auto-detect the outer interface name dynamically from `gw.oif` via rtnetlink link lookup (with optional ENV override validated against non-`lo`/non-`wg0` interfaces), and pass it to `firewall`, `set_arp_base_reachable_ms`, and `run::run`.
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2` (`src/startup.rs`, `src/net/mod.rs`, `src/firewall/mod.rs`, `src/run.rs`, `tests/net.rs`; outer interface auto-detected via `gw.oif` or validated `OUTER_IFACE`, zero hardcoded `"eth0"` in `src/`)

#### `SEC-07` — Missing `forward` Drop Chain
- **ID:** `SEC-07`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Missing `forward` Drop Chain)
- **file:line:** `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`
- **Description:** `firewall::begin` creates only `input` (`HookClass::In`) and `output` (`HookClass::Out`) chains; there is no `forward` base chain (`HookClass::Forward`, policy `drop`).
- **Exploit / Risk:** If `net.ipv4.ip_forward=1` is enabled or inherited in the namespace, packets arriving on `wg0` or `eth0` can traverse `NF_INET_FORWARD` and cross between `eth0` and `wg0` without hitting `input` or `output` rules.
- **Planned Fix or Accepted-Risk Rationale:** Add `chain forward` (`hook forward`, `priority 0`, `policy drop`, `ct state invalid drop`, `meta nfproto ipv6 drop`, `drop`) to all rulesets (`drop_all`, bootstrap, runtime).
- **Status:** `FIXED` — commit `879a931` (`src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`; `forward` drop chain in all rulesets)

#### `SEC-08` — Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config
- **ID:** `SEC-08`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config)
- **file:line:** `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`, `tests/harness/compose.yaml`
- **Description:** `firewall::apply` runs in an `inet` table and opens `iifname "wg0" accept`, `oifname "wg0" accept`, and `eth0` port `9091` rules without `meta nfproto ipv4` or an upfront `meta nfproto ipv6 drop` rule; if an IPv6 endpoint is in `wg0.conf`, `firewall::apply` builds `ip6` endpoint rules (`src/firewall/mod.rs:157, 208-213`) before `startup.rs:130` rejects IPv6 endpoints; `tests/harness/compose.yaml:56-57` omits `net.ipv6.conf.default.disable_ipv6: 1` on `vpn`; `settings.json:10` sets `"bind-address-ipv6": "::"`.
- **Exploit / Risk:** Running without host/Compose IPv6 sysctls (standalone `docker run`, K8s, or dynamic `wg0`) allows IPv6 traffic over `wg0`, `eth0` port `9091`, or an IPv6 endpoint.
- **Planned Fix or Accepted-Risk Rationale:** Insert `meta nfproto ipv6 drop` at the top of `input`, `output`, and `forward` in ALL rulesets (`drop_all`, bootstrap, runtime); reject IPv6 endpoints during upfront validation before firewall switch; set `net.ipv6.conf.default.disable_ipv6: 1` in Compose.
- **Status:** `FIXED` — commit `879a931` (`src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`; `meta nfproto ipv6 drop` in `forward`/`input`/`output` + IPv4-only rules; Wave 5 Compose/settings sysctl & bind hardening)

#### `SEC-09` — Missing `ct state invalid drop`
- **ID:** `SEC-09`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Missing `ct state invalid drop`)
- **file:line:** `src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`
- **Description:** None of the nftables chains drop `ct state invalid` packets before evaluating stateless rules.
- **Exploit / Risk:** Malformed/out-of-state TCP/UDP packets matching stateless accept rules bypass conntrack validation rather than being dropped immediately.
- **Planned Fix or Accepted-Risk Rationale:** Add `ct state invalid drop` as the first rule of `input`, `output`, and `forward` chains in all rulesets.
- **Status:** `FIXED` — commit `879a931` (`src/firewall/mod.rs`, `src/firewall/nft.rs`, `tests/firewall.rs`; `ct state invalid drop` first rule in `forward`/`input`/`output`)

#### `SEC-10` — Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`
- **ID:** `SEC-10`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`)
- **file:line:** `src/net/mod.rs`, `src/startup.rs`, `src/run.rs`, `tests/net.rs`
- **Description:** (1) `net::set_default_route` installs a metric-0 default route with `.replace()`, which leaves an original default route with metric > 0 intact in `main`; (2) `startup.rs:140-143` adds `REPLY_TABLE` only for the first IPv4 address on `gw.oif`; (3) `add_reply_rule` does not validate `1..=32` prefix (`0` writes `0.0.0.0/0` in table `51821`); (4) `refresh_neighbour` stops refreshing `next_hop` after 180s handshake age (`src/run.rs:37-38`), allowing ARP probes to resume after 1h during an outage.
- **Exploit / Risk:** Non-zero metric default route remains in `main` as fallback routing off `wg0`; secondary outer IP replies leak into `wg0`; prefix `0` corrupts `REPLY_TABLE`.
- **Planned Fix or Accepted-Risk Rationale:** Migrate to `fwmark`-based policy routing (`table 51820` with `default dev wg0` + `blackhole default metric 1000`, `not fwmark <WG_FWMARK> lookup 51820`), add `REPLY_TABLE` rules for all IPv4 addresses on `<outer_if>`, and validate `1..=32` prefixes.
- **Status:** `FIXED` — commits `4a5237f`, `ef5d3a2` (`src/net/mod.rs`, `src/startup.rs`, `src/run.rs`, `tests/net.rs`; `fwmark` policy routing `table 51820` + `blackhole default`, multi-IP `REPLY_TABLE = 51821` skipping `/32` subnet routes, `1..=32` prefix check, continuous neighbour refresh)

#### `SEC-11` — Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts
- **ID:** `SEC-11`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts)
- **file:line:** `tests/harness/keys/client.key:1`, `tests/harness/keys/server.key:1`, `tests/harness/keys/server.conf:4`, `tests/harness/keys/wg0.conf:4`, `tests/harness/.gitignore:1`, `tests/harness/.run/t10/footprint.txt:1`
- **Description:** Static WireGuard private keys (`client.key`, `server.key`, `server.conf`, `wg0.conf`) are committed in git (`tests/harness/keys/README.txt:1` marks them test-only). `tests/harness/.run/` is listed in `tests/harness/.gitignore:1`, yet tracked binary artifacts (`t10/footprint.txt`, `*.pcap`, `*.bin`, `*.torrent`) remain committed in git.
- **Exploit / Risk:** Committed private keys trigger secret scanners and risk accidental copy-paste reuse; committed `.run/` 32 MiB `.bin`/`.pcap` artifacts bloat git and diverge from docs.
- **Planned Fix or Accepted-Risk Rationale:** Untrack `tests/harness/.run/` from git and replace committed static harness keys with ephemeral runtime-generated or isolated test fixtures.
- **Status:** `FIXED` — commit `336810e` (`tests/harness/.run/` untracked, static keys in `tests/harness/keys/` removed, replaced by ephemeral per-run X25519 keys in `crates/harness/src/keys.rs` and `crates/priv-runner/src/main.rs`)

#### `SEC-12` — Insecure Test Harness Transmission Defaults & `0777` Host Dirs
- **ID:** `SEC-12`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Insecure Test Harness Transmission Defaults & `0777` Host Dirs)
- **file:line:** `tests/harness/transmission/settings.json:10`, `tests/harness/transmission/settings.json:35`, `tests/harness/transmission/settings.json:43-53`, `crates/harness/src/docker.rs:128`
- **Description:** `settings.json` enables `"port-forwarding-enabled": true` (UPnP/NAT-PMP probes), `"bind-address-ipv6": "::"`, disables RPC auth/whitelists, and `crates/harness/src/docker.rs:128` sets mode `0777` on `.run/<test_id>/{pcap,seed,watch,torrents,leech}`.
- **Exploit / Risk:** Local users on a shared Linux host can tamper with `0777` harness artifacts; `settings.json` acts as an insecure copy-paste template in `README.md:61`.
- **Planned Fix or Accepted-Risk Rationale:** Disable UPnP/NAT-PMP (`"port-forwarding-enabled": false`), lock down IPv6 bind in `settings.json`, document RPC hardening, and tighten harness directory permissions.
- **Status:** `FIXED` — commit `336810e` (`tests/harness/transmission/settings.json` `port-forwarding-enabled: false` & `bind-address-ipv6: "::1"`, `crates/harness/src/docker.rs` `0755`/`0700` host dirs + `HARNESS_UID`/`HARNESS_GID`, `tests/harness/control/src/main.rs` `/run/vpn/wg.conf` `0600` + unlink)

#### `SEC-13` — Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`
- **ID:** `SEC-13`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`)
- **file:line:** `tests/harness/compose.yaml:41-49`, `crates/priv-runner/src/main.rs:122`
- **Description:** `tests/harness/compose.yaml:41-49` (`netprep`) runs `sysctl -w net.ipv6.conf.default.disable_ipv6=1` inside the host network namespace, permanently mutating the host kernel sysctl until reboot. `crates/priv-runner/src/main.rs:122` runs tests with `--privileged` instead of minimal capabilities.
- **Exploit / Risk:** Running the test harness silently mutates host networking state outside the test containers (violating test isolation and host-immutability constraints); `--privileged` masks missing-capability bugs that would fail under least-privilege `NET_ADMIN`.
- **Planned Fix or Accepted-Risk Rationale:** Remove host sysctl mutation from `netprep` (isolate sysctls per-container via Compose `sysctls:` or test-container netns) and scope `priv-runner` to minimal capabilities (`--cap-add NET_ADMIN --cap-add NET_RAW`) instead of `--privileged`.
- **Status:** `FIXED` — commit `336810e` (`netprep` host sysctl mutation removed from `tests/harness/compose.yaml`, per-container IPv6 disable `sysctls`, `crates/priv-runner/src/main.rs` scoped from `--privileged` to `--cap-drop ALL --security-opt no-new-privileges:true` + per-target minimal caps)

---

### 3.2 Fail-Closed Risks

#### `FC-01` — Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`
- **ID:** `FC-01`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`)
- **file:line:** `src/startup.rs:48-67`, `src/startup.rs:108-171`, `src/tunnel/kernel.rs:113-145`, `src/main.rs:45`
- **Description:** `startup()` executes `firewall(&cfg)` (`L54`) before `tunnel_up(&cfg)` (`L59`) and `net_setup(&cfg)` (`L64`). Semantic checks (`endpoint` IPv4 check at `L129-131`, `wg0` IPv4 address, `dns` IPv4 check at `L164`) and kernel WireGuard module availability (`tunnel_up`) run *after* `firewall(&cfg)` has replaced `drop_all` with endpoint + RPC rules. On failure, `main.rs:45` calls `exit(1)` without reverting to `drop_all` or deleting partial `wg0`.
- **Exploit / Risk:** Malformed configs (IPv6 endpoint, IPv6-only `Address`/`DNS`, missing gateway) or a missing kernel WireGuard module leave `vpn_sidecar` nftables with UDP endpoint + TCP 9091 holes (and partial `wg0`) instead of `drop_all`.
- **Planned Fix or Accepted-Risk Rationale:** Validate all config/ENV invariants before replacing `drop_all` (errors keep `drop_all`), and wrap post-`drop_all` setup so any failure in `tunnel_up`, `net_setup`, or PIA bootstrap deletes partial `wg0` and atomically re-applies `apply_drop_all()` before exiting non-zero. Add unit/containerized missing-WG-module check.
- **Status:** `FIXED` — commit `4a5237f` (`src/startup.rs`, `src/config.rs`, `src/env.rs`, `src/tunnel/kernel.rs`, `src/main.rs`)

#### `FC-02` — Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall
- **ID:** `FC-02`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall)
- **file:line:** `src/health.rs:10-18`, `src/health.rs:29`, `src/health.rs:69-73`, `src/run.rs:37-43`
- **Description:** `health::is_fresh` uses wall-clock `SystemTime::now()` and explicitly returns `true` when `t > now` (`Err(_)` from `now.duration_since(t)`, asserted by `future_handshake_is_fresh` at `src/health.rs:69-73`).
- **Exploit / Risk:** If the system clock steps backward (NTP/hypervisor correction) after a handshake, `t > now` causes `is_fresh()` to return `true` continuously until wall clock catches up, marking a dead tunnel `healthy` and preventing `run::run` from ever calling `Action::Reestablish`.
- **Planned Fix or Accepted-Risk Rationale:** Reject skewed/future handshake timestamps (`t > now + MAX_CLOCK_SKEW` e.g. `5s` => `false`) in `health::is_fresh`, and track monotonic `Instant` of handshake progression in `run::run`.
- **Status:** `FIXED` — commit `4a5237f` (`src/health.rs`, `src/run.rs`)

#### `FC-03` — Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`
- **ID:** `FC-03`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`)
- **file:line:** `src/config.rs:175-179`, `src/config.rs:191-198`, `src/config.rs:233-238`, `src/config.rs:263-271`, `src/config.rs:281-294`, `src/config.rs:296-318`, `src/net/mod.rs:96-121`
- **Description:** `DNS` is optional (`iface.dns.unwrap_or_default()` at `config.rs:236`) and only fails at the end of `net_setup`; `parse_key` (`L263-271`) accepts `[0u8; 32]`; `parse_endpoint` (`L296-318`) accepts port `0`, `0.0.0.0`, `127.0.0.1`, multicast, and IPv6; `parse_cidr` (`L281-294`) accepts `0.0.0.0/0` for `Address`; `add_addresses` (`net/mod.rs:107-109`) silently skips IPv6 leaving `wg0` without an IP; `MTU` accepts `0`.
- **Exploit / Risk:** Invalid/degenerate configs pass `parse()` and partially initialize firewall/routes/interfaces before failing or silently leaving `wg0` unaddressed.
- **Planned Fix or Accepted-Risk Rationale:** Enforce strict fail-closed validation in `config::parse` / `validate`: non-zero `PrivateKey`/`PublicKey`, valid IPv4 non-zero-port non-unspecified/non-loopback/non-multicast `Endpoint`, at least one IPv4 `Address` (`1..=32`), at least one IPv4 `DNS`, IPv4 `AllowedIPs`, and sane `MTU`.
- **Status:** `FIXED` — commit `4a5237f` (`src/config.rs`, `tests/config.rs`)

#### `FC-04` — Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure
- **ID:** `FC-04`
- **Severity:** `MEDIUM`
- **Category:** Fail-Closed (Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure)
- **file:line:** `src/run.rs:32-44`, `src/run.rs:66-103`, `src/tunnel/kernel.rs:85-109`, `src/tunnel/kernel.rs:161-165`
- **Description:** `KernelTunnel::last_handshake` returns `Ok(None)` when `wg0` is absent (`L163-165`), and `run::run` calls `tunnel.reapply(cfg)` (`L97`) which only calls `WG_CMD_SET_DEVICE` without recreating `wg0`. `last_reset` starts at `Instant::now()` (`run.rs:66`) while `startup()` never waits for initial handshake, delaying recovery 180s on boot failure. Blocking `WgSocket` netlink calls run directly inside `current_thread` tokio runtime (`main.rs:5`).
- **Exploit / Risk:** External deletion of `wg0` wedges the sidecar in a 180s no-op loop; blocking syscalls can stall signal handling.
- **Planned Fix or Accepted-Risk Rationale:** Distinguish missing `wg0` from stale handshake (recreate interface/routes or fail closed to `drop_all`), trigger initial handshake promptly, and keep blocking syscalls off the async event loop.
- **Status:** `FIXED` — commit `4a5237f` (`src/run.rs`, `src/tunnel/kernel.rs`, `src/tunnel/mod.rs`)

#### `FC-05` — Signal Cancellation During Startup & Unbounded Config Read
- **ID:** `FC-05`
- **Severity:** `MEDIUM`
- **Category:** Fail-Closed (Signal Cancellation During Startup & Unbounded Config Read)
- **file:line:** `src/main.rs:38-70`, `src/startup.rs:103-106`, `src/startup.rs:121-171`
- **Description:** `tokio::select!` in `main.rs:55-59` cancels `startup()` on `SIGTERM`/`SIGINT` and deletes `wg0` without re-applying `drop_all`, leaving `startup.rs:122` spawned task leaked until process exit if cancelled mid-flight (risk increases during Wave 4 async PIA bootstrap). `LinuxSteps::read_config` reads `/config/wg0.conf` with unbounded `std::fs::read_to_string` without checking regular-file or size limit.
- **Exploit / Risk:** Mounted FIFO/device node/huge file hangs or OOMs startup; signal cancellation during bootstrap leaves open firewall rules if netns persists.
- **Planned Fix or Accepted-Risk Rationale:** Enforce regular-file check and 64 KiB cap on config reads; re-apply `apply_drop_all()` on shutdown/cancellation; wrap all netlink connection tasks in RAII drop guards.
- **Status:** `FIXED` — commit `3291730` (`Nl` RAII) + `4a5237f` (`src/startup.rs`, `src/main.rs`, `src/net/mod.rs`)

---

### 3.3 Secrets Handling

#### `SECRET-01` — Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials
- **ID:** `SECRET-01`
- **Severity:** `HIGH`
- **Category:** Secrets Handling (Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials)
- **file:line:** `Cargo.toml:10-16`, `src/config.rs:11-18`, `src/config.rs:27-47`, `src/config.rs:263-271`, `src/startup.rs:42-51`, `src/main.rs:41-69`
- **Description:** `zeroize` is absent from `Cargo.toml`. `Key([u8; 32])`, `Interface`, `Peer`, and `WgConfig` derive `Clone` without `Zeroize`/`ZeroizeOnDrop`. `startup::read_config` holds plaintext keys in an unzeroized `String`, `parse_key` allocates an unzeroized `Vec<u8>`, and `std::process::exit(0/1)` at `main.rs:45, 50, 69` skips `Drop` destructors.
- **Exploit / Risk:** WireGuard private/preshared keys and (in Wave 4) PIA username/password/tokens remain in heap/stack memory and core dumps after parsing and exit.
- **Planned Fix or Accepted-Risk Rationale:** Add pure-Rust `zeroize` (`ZeroizeOnDrop` on `Key`, `WgConfig`, and Wave 4 PIA credentials/tokens; `Zeroizing<String>` for config/token buffers; direct stack buffer decode in `parse_key`); return `ExitCode` from `main()` instead of `std::process::exit` so destructors always run.
- **Status:** `FIXED` — commits `4a5237f`, `3edc5bf`, `113cbf9` (`Cargo.toml`, `Cargo.lock`, `src/config.rs`, `src/startup.rs`, `src/main.rs`, `src/pia/*`; Wave 4 PIA credentials, tokens, PF signatures, and key buffers apply `ZeroizeOnDrop`/`Zeroizing`, `Debug` redaction, and exact capacity pre-allocation)

#### `SECRET-02` — Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing
- **ID:** `SECRET-02`
- **Severity:** `MEDIUM`
- **Category:** Secrets Handling (Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing)
- **file:line:** `src/net/mod.rs:351-369`, `src/config.rs:169`, `src/config.rs:177`, `src/config.rs:210`, `src/config.rs:299`, `src/config.rs:316`, `tests/harness/control/src/main.rs:152`
- **Description:** `net::write_resolver` opens `/etc/resolv.conf` with `truncate(true)` without checking `symlink_metadata` for symlinks or regular-file type. `config.rs` echoes raw values (`{item}`, `{value}`, `{port}`) in parse errors. *(Test-only)* `tests/harness/control/src/main.rs:152` writes private keys to `/tmp/wg.conf` with default `0644` permissions.
- **Exploit / Risk:** Symlink at `/etc/resolv.conf` could truncate unintended target files; raw field echoing risks leaking misconfigured secrets into logs; non-atomic writes for future `forwarded_port` could expose empty/partial reads.
- **Planned Fix or Accepted-Risk Rationale:** Reject symlinks via `symlink_metadata` in `write_resolver` and `read_config`; write Wave 4 `forwarded_port` atomically via temp file + `0644` + `sync_all` + `rename`; scrub raw field values from config parse error messages.
- **Status:** `FIXED` — commits `4a5237f`, `3edc5bf`, `113cbf9` (`src/net/mod.rs`, `src/config.rs`, `src/startup.rs`, `src/pia/pf.rs`; Wave 4 `PIA_PORT_FILE` atomic `0644` symlink-rejecting write/removal implemented; Wave 5 test-only `control/src/main.rs` remains)

---

### 3.4 Supply-Chain & Build Security

#### `SC-01` — Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions
- **ID:** `SC-01`
- **Severity:** `HIGH`
- **Category:** Supply-Chain & Build Security (Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions)
- **file:line:** `docker/Dockerfile:9`, `docker/Dockerfile:16-21`, `crates/priv-runner/Dockerfile:2-4`, `tests/harness/compose.yaml:42,73,91,157,186`, `tests/harness/capture/Dockerfile:1-2`, `tests/harness/lan-client/Dockerfile:1-2`, `tests/harness/vpn-server/Dockerfile:1-2`, `tests/harness/control/Dockerfile:1-8`, `tests/harness/internet/Dockerfile:1-7`, `.github/workflows/ci.yml:10-14,60,84,98,120`
- **Description:** All Dockerfiles use mutable tags (`rust:1-bookworm`, `rust:1.91-alpine`, `alpine:3.20`, `lscr.io/linuxserver/transmission:4.0.6`) with zero `@sha256:...` digest pinning, unpinned `apt-get`/`apk` installs, and `.github/workflows/ci.yml` uses mutable action tags (`@v4`, `@v3`) instead of commit SHAs.
- **Exploit / Risk:** Upstream tag compromise or silent image rebuild injects malicious compilers/packages into product images or CI runners.
- **Planned Fix or Accepted-Risk Rationale:** Pin builder and base image digests in `docker/Dockerfile` (and harness Dockerfiles) via `@sha256:...`, and pin GitHub Actions to full 40-char commit SHAs.
- **Status:** `PARTIAL` — commit `336810e` (multi-arch `@sha256:...` digests pinned across `docker/Dockerfile`, `crates/priv-runner/Dockerfile`, `tests/harness/*/Dockerfile`, and `tests/harness/compose.yaml`; `.github/workflows/ci.yml` action SHA-pinning remains for Wave 5B)

#### `SC-02` — `rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack
- **ID:** `SC-02`
- **Severity:** `HIGH`
- **Category:** Supply-Chain & Build Security (`rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack)
- **file:line:** `Cargo.toml`, `Cargo.lock`, `src/firewall/nft.rs`, `src/firewall/mod.rs`
- **Description:** `rustables = "=0.9.0"` requires `bindgen 0.73.2` -> `clang-sys 1.9.1` -> `libclang-dev` + `linux-libc-dev-amd64-cross` + `linux-libc-dev-arm64-cross` at build time, mixing `-gnu` cross headers into musl builds and breaking macOS/non-Debian builds. It also drags `regex 1.13.1`, `ipnetwork`, `nix`, and `thiserror 2.0.21` into runtime, alongside three separate netlink stacks (`rtnetlink`, `neli` via `wireguard-uapi`, and `rustables`).
- **Exploit / Risk:** Bloated TCB, fragile cross-ABI header mixing, and inability to express hardened rules (`meta mark`, `ct state invalid`, `forward` chain, CIDR sets) cleanly.
- **Planned Fix or Accepted-Risk Rationale:** Replace `rustables` with a compact pure-Rust `nf_tables` netlink batch module over `netlink-sys`/`netlink-packet-core` + Linux UAPI constants, dropping `bindgen`/`libclang-dev`/`linux-libc-dev-*-cross`/`regex`/`nix` completely.
- **Status:** `FIXED` — commit `879a931` (`Cargo.toml`, `Cargo.lock`, `src/firewall/nft.rs`, `src/firewall/mod.rs`; `rustables`, `bindgen`, `clang-sys`, `regex`, `ipnetwork` removed in favor of pure-Rust `nf_tables` over `netlink-sys`; `nix` remains transitively via `rtnetlink`; `docker/Dockerfile` dead `libclang-dev` lines tracked for Wave 5)

#### `SC-03` — Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries
- **ID:** `SC-03`
- **Severity:** `MEDIUM`
- **Category:** Supply-Chain & Build Security (Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries)
- **file:line:** `.github/workflows/ci.yml:9-24`, `crates/harness/src/boundary.rs:152-172`, `crates/ci-check/src/lib.rs:169-207`, `Cargo.lock:1-1031`
- **Description:** `.github/workflows/ci.yml` runs no `cargo audit`, `cargo deny`, or `cargo fmt --check`, and does not trigger on `pull_request`. `boundary.rs:152-172` (`check_elf`) checks only `DT_NEEDED` and `nftnl_`/`mnl_socket`, so statically linked C crypto libraries (`ring`, `aws-lc-rs`, `openssl-sys`) compiled into a static musl binary pass `T11` and `ci-check image` silently.
- **Exploit / Risk:** Wave 4 TLS/HTTP dependencies could silently pull in C/assembly libraries violating "no non-libc C libs in product image" or vulnerable crates without CI failing.
- **Planned Fix or Accepted-Risk Rationale:** Add `cargo audit` and `cargo deny` (banning unapproved C/sys crates) locally and in `ci.yml` (plus `pull_request` trigger and `cargo fmt --check`), and extend `boundary.rs` / `ci-check` to check `Cargo.lock`/ELF symbols for forbidden C libraries.
- **Status:** `PARTIAL` — commit `804f555` (`crates/harness/src/boundary.rs`, `T11`, and `crates/ci-check` extended to detect static C symbols/bytes and activated `cargo tree` dependency graphs respecting `D-71`; `.github/workflows/ci.yml` `cargo-audit`/`cargo-deny`/PR trigger/CI wiring remains for Wave 5B)

---

### 3.5 Complexity / DRY / YAGNI / KISS & Repo Hygiene

#### `KISS-01` — Test-Only Helpers Compiled Into Prod Binary
- **ID:** `KISS-01`
- **Severity:** `MEDIUM`
- **Category:** KISS / Test Hygiene (Test-Only Helpers Compiled Into Prod Binary)
- **file:line:** `src/firewall/mod.rs:85-99,154-179`, `src/net/mod.rs:392-401`, `src/run.rs:24-44`, `src/tunnel/kernel.rs:18-26`
- **Description:** `expected_drop_all_ruleset()`, `expected_ruleset()`, and `net::ipv4_rules()` are `pub` in `src/` exclusively for integration tests; `run::Action`/`decide` and `kernel::classify_link_add_errno` are `pub` solely for in-file unit tests.
- **Exploit / Risk:** Expands production binary surface and couples prod code to test snapshot strings.
- **Planned Fix or Accepted-Risk Rationale:** Move or gate test-only helpers out of production builds (`#[cfg(test)]` or `tests/`) and keep internal unit-tested helpers private.
- **Status:** `FIXED` — commit `3291730` (`tests/common/mod.rs`, `tests/firewall.rs`, `src/firewall/mod.rs`, `src/net/mod.rs`, `src/run.rs`, `src/tunnel/kernel.rs`)

#### `KISS-02` — Speculative Single-Impl Async Traits `Tunnel` and `Steps`
- **ID:** `KISS-02`
- **Severity:** `LOW`
- **Category:** YAGNI (Speculative Single-Impl Async Traits `Tunnel` and `Steps`)
- **file:line:** `src/tunnel/mod.rs:11-16`, `src/tunnel/kernel.rs:85`, `src/startup.rs:13-20`
- **Description:** `pub trait Tunnel` (`#[allow(async_fn_in_trait)]`) has only one implementor (`KernelTunnel`) and `run.rs` bypasses it to call `KernelTunnel::reapply`; `pub trait Steps` similarly wraps 5 sequential startup calls with one implementor (`LinuxSteps`).
- **Exploit / Risk:** Unnecessary abstraction/indirection with no second implementation (`SPEC.md:17`).
- **Planned Fix or Accepted-Risk Rationale:** Remove speculative single-impl traits and use concrete types/functions cleanly (unless a genuine second abstraction is needed).
- **Status:** `FIXED` — commit `3291730` (`src/tunnel/mod.rs`, `src/tunnel/kernel.rs`, `src/startup.rs`)

#### `KISS-03` — Duplicated Netlink/Link/Neighbour/Harness Helpers
- **ID:** `KISS-03`
- **Severity:** `LOW`
- **Category:** DRY (Duplicated Netlink/Link/Neighbour/Harness Helpers)
- **file:line:** `src/net/mod.rs:82-92,170-178,440-467`, `src/tunnel/kernel.rs:64-71`, `src/startup.rs:121-122`, `src/run.rs:50-56`, `tests/net.rs:55-63,247-269`, `crates/harness/src/tests/t4.rs:76-85`, `crates/harness/src/tests/t5.rs:44-53`, `crates/harness/src/tests/t9.rs:11`, `crates/harness/src/tests/t12.rs:17`
- **Description:** `link_index`, `rtnetlink::new_connection` + `tokio::spawn` + `abort` (`run.rs` opens a new netlink socket every 5s), and netlink query helpers are duplicated across `src/net`, `src/tunnel/kernel.rs`, `src/startup.rs`, `src/run.rs`, and `tests/net.rs`; `start_transfer` and server address constants are duplicated across harness tests `t4`/`t5` and `t9`/`t12`.
- **Exploit / Risk:** Socket churn in `run.rs` and divergent fixes during Waves 2–5 refactors.
- **Planned Fix or Accepted-Risk Rationale:** Centralize RAII `Nl` netlink handle + `link_index` in `src/net/`, reuse persistent handle in `run.rs`, and share harness helpers in `crates/harness/src/tests/window.rs`.
- **Status:** `FIXED` — commits `3291730`, `804f555` (`src/net/mod.rs` `Nl`, `src/tunnel/kernel.rs`, `src/startup.rs`, `src/run.rs`, `tests/net.rs`, `tests/tunnel.rs`; Wave 5A harness DRY helpers extracted in `crates/harness/src/tests/window.rs` and `t4.rs`/`t5.rs`/`t9.rs`/`t12.rs`)

#### `KISS-04` — Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits
- **ID:** `KISS-04`
- **Severity:** `MEDIUM`
- **Category:** Repo Hygiene (Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits)
- **file:line:** `spikes/arp-silence/Dockerfile:8-9`, `spikes/s1-firewall/`, `spikes/s2-wireguard/`, `spikes/s4-docker/compose.yaml`, `docker/Dockerfile:13`, `README.md:10,14`, `docs/done-audit.md:3,81`, `docs/plan/INDEX.md`, `docs/plan/SPEC.md`, `docs/plan/WAVES.md`, `.github/workflows/ci.yml:14`, `crates/harness/src/pcap.rs:197`, `crates/harness/src/tests/t5.rs:38`, `crates/harness/src/tests/t12.rs:186`, `crates/ci-check/src/lib.rs:94-121`
- **Description:** `spikes/arp-silence/Dockerfile` references deleted files (`ruleset.nft`, `entrypoint.sh`); unused spike crates (`s1-firewall`, `s2-wireguard`, `s4-docker`) clutter the repo; `docker/Dockerfile:13` references `rustables-sys`; `.github/workflows/ci.yml:14` installs `libclang-dev` for that stale CI pipeline; `README.md`, `docs/done-audit.md`, and `docs/plan/*` contain stale Wave 5/6 and `rusty-mediabox` path drift; `ci-check control` misses `T12`; minor nits exist in `pcap.rs:197`, `t5.rs:38`, and `t12.rs:186`.
- **Exploit / Risk:** Stale documentation and broken spike files confuse operators and security reviewers about actual repo state and controls.
- **Planned Fix or Accepted-Risk Rationale:** Remove `spikes/`, reconcile `README.md`, `docs/`, `docker/Dockerfile`, and `.github/workflows/ci.yml` with the hardened Wave 2–5 architecture, and fix harness `ci-check`/`t5`/`t12`/`pcap.rs` nits.
- **Status:** `PARTIAL` — commits `3291730`, `336810e`, `804f555` (`spikes/` removed; Wave 5A resolved `docker/Dockerfile:13` dead `libclang-dev` comments/env, `pcap.rs:197`, `t5.rs:38`, `t12.rs:186`, and `ci-check control` `T12` enforcement; `README.md`, `docs/`, and `.github/workflows/ci.yml` remain for Wave 5B)

---

## 4. Planned Target Architecture (Waves 2–5)

1. **Pure-Rust `nf_tables` Netlink Batch Module + `fwmark` Policy Routing:**
   - Replace `rustables` (and its `bindgen` / `clang-sys` / `libclang-dev` / `linux-libc-dev-*-cross` / `regex` / `nix` dependency chain) with a compact pure-Rust `nf_tables` netlink batch module built over `netlink-sys` / `netlink-packet-core` + Linux UAPI constants.
   - Set a dedicated `fwmark` (e.g., `0xca6c`) on the kernel WireGuard device over netlink and require `meta mark <WG_FWMARK>` on outer-interface UDP endpoint egress in `nftables`, eliminating non-WG UDP exfiltration (`SEC-01`).
   - Enforce `ct state invalid drop`, `meta nfproto ipv6 drop`, `127.0.0.11` loopback drops, `forward` drop chain, dynamic outer interface detection, configurable RPC port(s) with strict IPv4 CIDR allowlists, and `wg0` stateful inbound restrictions (`SEC-02`, `SEC-03`, `SEC-05`, `SEC-06`, `SEC-07`, `SEC-08`, `SEC-09`).
   - Migrate routing from metric-0 `main` replacement to `fwmark`-based policy routing (`table 51820` with `default dev wg0` + `blackhole default metric 1000`, `not fwmark <WG_FWMARK> lookup 51820`) alongside `table 51821` (`REPLY_TABLE`) for all outer-interface IPv4 addresses—accounting for the Linux `rp_filter` `flowi4` source/mark constraint (`SEC-10`).

2. **Pure-Rust TLS + Zero-DNS PIA NextGen Integration:**
   - Use pure-Rust TLS (`rustls` `0.23` without `ring` or `aws-lc-rs`, evaluating `rustls-rustcrypto` vs `rustls-graviola` under the strict no-non-libc-C-libs product-image rule) verified by `cargo-audit`, `cargo-deny`, and expanded ELF/`Cargo.lock` boundary checks (`SC-03`).
   - Implement zero-DNS PIA NextGen provisioning (`authv3/generateToken` on `:443` -> `addKey` on `:1337` -> WireGuard tunnel switch -> `server_vip:19999` `getSignature`/`bindPort` + atomic `forwarded_port` write via temp file + `0644` + `sync_all` + `rename`) with `zeroize` (`ZeroizeOnDrop` / `Zeroizing<String>`) across keys, config buffers, and credentials (`SECRET-01`, `SECRET-02`).
   - Enforce fail-closed upfront validation, `apply_drop_all()` rollback on setup error or signal cancellation, monotonic/skew-bounded handshake health checks, and `ExitCode` returns (`FC-01`–`FC-05`).

3. **Hardened Compose / Docker & Repository Hygiene:**
   - Apply `cap_drop: [ALL]`, minimal `cap_add: [NET_ADMIN]` on the VPN sidecar only (zero capabilities on companion containers such as `transmission-vpn`), `read_only: true` with minimal explicit writable mounts (`/etc/resolv.conf`, forwarded port file), `security_opt: ["no-new-privileges:true"]`, and `net.ipv6.conf.default.disable_ipv6: 1` (`SEC-04`, `SEC-08`).
   - Pin all builder/base Docker images by `@sha256:...` digest and GitHub Actions by 40-char commit SHA (`SC-01`), remove host-mutating `netprep` sysctl writes and `--privileged` from `priv-runner` (`SEC-13`), and clean up `spikes/`, `.run/` git tracking, static harness keys, and stale docs (`SEC-11`, `SEC-12`, `KISS-01`–`KISS-04`).
