# Security Audit — `rusty-vpn-sidecar`

## 1. Header & Audit Scope

- **Repository:** `/Users/amartins/Desktop/1um/rusty-vpn-sidecar` (`1um-org/rusty-vpn-sidecar`)
- **Branch:** `hardening-pia-refactor`
- **Commit:** `3a0decf` (verified code, CI, and audit baseline including `49bb420`; finalized with Wave 5B documentation reconciliation)
- **Audit Type:** Adversarial security, fail-closed, secrets-handling, supply-chain, and code-hygiene audit
- **Toolchain & Environment Baseline:**
  - Verified Linux/Docker container baseline (`rust:1-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94`): `rustc 1.100.0`, `clippy 0.1.100`, `cargo-audit 0.23.0` (`advisory-db`, 1590 advisories), `cargo-deny 0.22.2`
  - Supply-chain tooling: `cargo audit` (all 4 lockfiles) and `cargo deny --workspace --locked check all` (plus `--offline --all-features`) active locally and wired into `.github/workflows/ci.yml`
  - Legacy `spikes/` directory removed in `3291730` (`docs/spikes/` retained read-only as historical Wave 0 logs)
- **Scope:** Production sidecar crate (`src/`, `Cargo.toml`, `Cargo.lock`, `deny.toml`), Docker/Compose manifests (`docker/`, `tests/harness/compose.yaml`), CI workflows (`.github/workflows/ci.yml`), privileged test runner and harness (`crates/priv-runner/`, `crates/harness/`, `crates/ci-check/`), and repository documentation (`README.md`, `docs/`, `tests/harness/DESIGN.md`).

---

## 2. Summary Table

All `27` findings (`SEC-01..13`, `FC-01..05`, `SECRET-01..02`, `SC-01..03`, `KISS-01..04`) are **`FIXED`**.

| ID | Severity | Category | Location (`3a0decf`) | Status |
| --- | --- | --- | --- | --- |
| `SEC-01` | CRITICAL | Security & Exposure (Non-WG UDP Exfiltration / Missing `fwmark`) | `src/tunnel/kernel.rs:16,206`, `src/firewall/mod.rs:286-293`, `src/firewall/nft.rs:279-286` | `FIXED` |
| `SEC-02` | CRITICAL | Security & Exposure (`wg0` Unrestricted Inbound Exposure & Unauthenticated RPC) | `src/firewall/mod.rs:228-272`, `src/pia/pf.rs:318-325`, `tests/harness/transmission/settings.json:43-53`, `README.md` | `FIXED` |
| `SEC-03` | CRITICAL | Security & Exposure (Outer-Interface Unrestricted RPC Exposure & Hardcoded Port) | `src/env.rs:16-19,57-132`, `src/firewall/mod.rs:273-283,300-311`, `src/startup.rs:633-641` | `FIXED` |
| `SEC-04` | HIGH | Security & Exposure (Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps) | `tests/harness/compose.yaml:54-97`, `crates/harness/src/tests/t20.rs:23-196`, `docs/plan/SPEC.md`, `README.md` | `FIXED` |
| `SEC-05` | HIGH | Security & Exposure (Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel) | `src/firewall/mod.rs:28,108-114,124-130`, `tests/firewall.rs` | `FIXED` |
| `SEC-06` | HIGH | Security & Exposure (Hardcoded `"eth0"` Outer Interface Name) | `src/env.rs:389-401`, `src/startup.rs:547-583`, `src/net/mod.rs:232-280`, `src/run.rs:135-143,268-274` | `FIXED` |
| `SEC-07` | HIGH | Security & Exposure (Missing `forward` Drop Chain) | `src/firewall/mod.rs:94-100`, `src/firewall/nft.rs:147-171,661-682`, `crates/harness/src/tests/t16.rs` | `FIXED` |
| `SEC-08` | HIGH | Security & Exposure (Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config) | `src/firewall/mod.rs:98-123,250-299`, `src/config.rs:398-410`, `tests/harness/compose.yaml:64-66`, `tests/harness/transmission/settings.json:10` | `FIXED` |
| `SEC-09` | MEDIUM | Security & Exposure (Missing `ct state invalid drop`) | `src/firewall/mod.rs:95-120`, `src/firewall/nft.rs:55,375-387`, `crates/harness/src/tests/t16.rs:255-341` | `FIXED` |
| `SEC-10` | MEDIUM | Security & Exposure (Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`) | `src/net/mod.rs:399-414,598-742,825-851`, `src/startup.rs:710-727`, `src/run.rs:352-354` | `FIXED` |
| `SEC-11` | MEDIUM | Security & Exposure (Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts) | `crates/harness/src/keys.rs:76-120`, `crates/priv-runner/src/main.rs:30-67,149-179`, `tests/harness/.gitignore` | `FIXED` |
| `SEC-12` | MEDIUM | Security & Exposure (Insecure Test Harness Transmission Defaults & `0777` Host Dirs) | `tests/harness/transmission/settings.json:10,35`, `crates/harness/src/docker.rs:138-165`, `tests/harness/control/src/main.rs:105,171-180` | `FIXED` |
| `SEC-13` | HIGH | Security & Exposure (Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`) | `tests/harness/compose.yaml:41-81`, `crates/priv-runner/src/main.rs:185-203,328-339`, `crates/harness/src/tests/t19.rs` | `FIXED` |
| `FC-01` | HIGH | Fail-Closed (Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`) | `src/startup.rs:363-448`, `src/tunnel/kernel.rs:21-29,73-115`, `src/main.rs:6-25,89-102` | `FIXED` |
| `FC-02` | HIGH | Fail-Closed (Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall) | `src/health.rs:6-21,25-46`, `src/run.rs:52-131` | `FIXED` |
| `FC-03` | HIGH | Fail-Closed (Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`) | `src/config.rs:91-108,310-417`, `tests/config.rs` | `FIXED` |
| `FC-04` | MEDIUM | Fail-Closed (Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure) | `src/run.rs:26-29,70-130,186-222`, `src/tunnel/kernel.rs:65-71,130-160` | `FIXED` |
| `FC-05` | MEDIUM | Fail-Closed (Signal Cancellation During Startup & Unbounded Config Read) | `src/startup.rs:28,33-101,363-448`, `src/net/mod.rs:100-109`, `src/main.rs:6-25,83-102` | `FIXED` |
| `SECRET-01` | HIGH | Secrets Handling (Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials) | `Cargo.toml:17`, `src/config.rs:12-89,425-443`, `src/pia/config.rs:58-92`, `src/pia/mod.rs:77-82,202-228`, `src/pia/http.rs:151-227`, `src/main.rs:29-103` | `FIXED` |
| `SECRET-02` | MEDIUM | Secrets Handling (Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing) | `src/net/mod.rs:759-795`, `src/pia/pf.rs:395-490`, `src/config.rs:159-499`, `src/env.rs:29-40,389-406`, `tests/harness/control/src/main.rs:105,171-180` | `FIXED` |
| `SC-01` | HIGH | Supply-Chain & Build Security (Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions) | `docker/Dockerfile:9`, `crates/priv-runner/Dockerfile:2`, `tests/harness/*/Dockerfile`, `tests/harness/compose.yaml:43,83,107,163,186`, `.github/workflows/ci.yml:16,52,67,83,94,107,120,121,145` | `FIXED` |
| `SC-02` | HIGH | Supply-Chain & Build Security (`rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack) | `Cargo.toml`, `Cargo.lock`, `docker/Dockerfile`, `crates/priv-runner/Dockerfile`, `src/firewall/nft.rs`, `src/firewall/mod.rs` | `FIXED` |
| `SC-03` | MEDIUM | Supply-Chain & Build Security (Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries) | `deny.toml`, `.github/workflows/ci.yml:17-46,141-142`, `crates/harness/src/boundary.rs:7-31,203-293`, `crates/ci-check/src/lib.rs:235-367` | `FIXED` |
| `KISS-01` | MEDIUM | KISS / Test Hygiene (Test-Only Helpers Compiled Into Prod Binary) | `tests/common/mod.rs`, `src/firewall/mod.rs`, `src/net/mod.rs`, `src/run.rs`, `src/tunnel/kernel.rs` | `FIXED` |
| `KISS-02` | LOW | YAGNI (Speculative Single-Impl Async Traits `Tunnel` and `Steps`) | `src/tunnel/mod.rs`, `src/tunnel/kernel.rs`, `src/startup.rs:104-286` | `FIXED` |
| `KISS-03` | LOW | DRY (Duplicated Netlink/Link/Neighbour/Harness Helpers) | `src/net/mod.rs:100-187`, `src/run.rs:135-183`, `crates/harness/src/tests/window.rs` | `FIXED` |
| `KISS-04` | MEDIUM | Repo Hygiene (Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits) | `README.md`, `docs/*`, `.github/workflows/ci.yml`, `docker/Dockerfile`, `crates/ci-check/src/lib.rs:94-136`, `crates/harness/src/pcap.rs:196-203` | `FIXED` |

---

## 3. Detailed Findings

### 3.1 Security & Exposure

#### `SEC-01` — Non-WG UDP Exfiltration / Missing `fwmark`
- **ID:** `SEC-01`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (Non-WG UDP Exfiltration / Missing `fwmark`)
- **Original Issue:** `firewall::apply` permitted any packet matching `oifname "eth0" ip daddr <ep_ip> udp dport <ep_port> accept` while `KernelTunnel::reapply` configured WireGuard without a socket `fwmark`, allowing unprivileged processes in the shared namespace to send plaintext UDP directly to `<endpoint_ip>:<endpoint_port>`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/tunnel/kernel.rs:16,206`: sets `WG_FWMARK = 0xca6c` (`51820`) on the kernel WireGuard device via `.fwmark(WG_FWMARK)`.
  - `src/firewall/nft.rs:279-286` and `src/firewall/mod.rs:286-293`: outer-interface UDP endpoint egress rule requires `meta mark == cfg.wg_fwmark` (`RuleBuilder::mark(cfg.wg_fwmark)`).
  - `src/net/mod.rs:598-629`: policy rule `not fwmark 0xca6c lookup 51820` (`WG_TABLE`) routes unmarked UDP to `wg0`/`blackhole`.
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2`, `cbbdb8f`.
- **Verification Evidence:** `priv-runner` (`firewall`, `tunnel`: `14/14 PASS`) and harness `T15 PASS` (`crates/harness/src/tests/t15.rs:36-115`: unprivileged `cap_drop: [ALL]` bound UDP to `10.231.0.2:51820` receives `EPERM`; unbound UDP forced off `eth0`; `eth0.pcap` carries only valid WireGuard headers).

#### `SEC-02` — `wg0` Unrestricted Inbound Exposure & Unauthenticated RPC
- **ID:** `SEC-02`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (`wg0` Unrestricted Inbound Exposure & Unauthenticated RPC)
- **Original Issue:** `iifname "wg0" accept` allowed any remote VPN peer/gateway to reach any listening port on `wg0`, including unauthenticated Transmission RPC (`9091`).
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/firewall/mod.rs:250-272`: `wg0` input allows only `meta nfproto ipv4 ct state established,related accept` plus optional `tcp`/`udp dport <forwarded_port> accept` when PIA port forwarding is active; `build_runtime_rules` (`L228-237`) rejects `forwarded_port == 0` or any collision with `rpc_ports`.
  - `src/pia/pf.rs:318-325`: `decode_pf_payload` rejects `port == 0` and any collision with `rpc_ports`.
  - `tests/harness/transmission/settings.json:9,35,43-53` and `README.md`: hardened Transmission defaults (`port-forwarding-enabled: false`, `bind-address-ipv6: "::1"`) and explicit production RPC auth + `RPC_ALLOW_CIDR` guidance documented.
- **Status:** `FIXED` — commits `879a931`, `113cbf9`, `336810e`, plus Wave 5B `README.md` reconciliation.
- **Verification Evidence:** `priv-runner` (`firewall`, `pia`: `14/14 PASS`), harness `T13 PASS` (`vpn-server` -> `10.233.0.2:9091` blocked; `input` chain contains `ct state established,related` only on `wg0`), and `T18 PASS` (PF port `41234` -> `41235` open on `wg0`, `9091` blocked, `FailAll` closes PF port).

#### `SEC-03` — Outer-Interface Unrestricted RPC Exposure & Hardcoded Port
- **ID:** `SEC-03`
- **Severity:** `CRITICAL`
- **Category:** Security & Exposure (Outer-Interface Unrestricted RPC Exposure & Hardcoded Port)
- **Original Issue:** Port `9091` was hardcoded and accepted from `0.0.0.0/0` / `::/0`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/env.rs:16-19,57-132,324-387`: configurable `RPC_PORTS` (default `9091`, `1..=8` unique non-zero ports) and `RPC_ALLOW_CIDR` (default RFC1918 `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16`, `1..=16` IPv4 CIDRs with `1 <= prefix <= 32`, rejecting `0.0.0.0/0` and malformed inputs fail-closed without echoing raw values).
  - `src/firewall/mod.rs:273-283,300-311` and `src/startup.rs:633-641`: outer-interface input and `ct state established` output rules enforce `ip saddr`/`ip daddr` CIDR masks and configured `rpc_ports`.
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2`, `cbbdb8f`.
- **Verification Evidence:** `cargo test --workspace --locked` (`src/env.rs` & `src/firewall/mod.rs` unit tests), `priv-runner` (`firewall`), and harness `T14 PASS` (`RPC_ALLOW_CIDR=10.234.0.0/24` allows `lan2-client` and blocks `lan-client`).

#### `SEC-04` — Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps
- **ID:** `SEC-04`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Missing `CAP_NET_RAW` Drop / `AF_PACKET` Bypass & Container Hardening Gaps)
- **Original Issue:** `tests/harness/compose.yaml`, `docs/plan/SPEC.md`, and `README.md` lacked `cap_drop: [ALL]`, `read_only: true`, and `no-new-privileges:true`, leaving `CAP_NET_RAW` (`AF_PACKET`) enabled by default.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `tests/harness/compose.yaml:54-104`: `vpn` enforces `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `read_only: true`, `security_opt: ["no-new-privileges:true"]`, `/run/vpn` tmpfs `0755`; `transmission-vpn` enforces `cap_drop: [ALL]` (zero capabilities), `read_only: true`, `security_opt: ["no-new-privileges:true"]`, non-root `user`, and direct `transmission-daemon` entrypoint.
  - `docs/plan/SPEC.md` and `README.md`: hardened Compose specification and `cap_drop`/`read_only`/`no-new-privileges` requirements documented.
- **Status:** `FIXED` — commits `336810e`, `cbbdb8f`, plus Wave 5B `docs/plan/SPEC.md`/`README.md` reconciliation.
- **Verification Evidence:** Harness `T20 PASS` (`crates/harness/src/tests/t20.rs:23-196` checks `docker inspect`, `/proc/1/status` `CapEff`/`NoNewPrivs`, `/proc/1/mounts` `/` `ro`, and `touch /etc/ro_probe` failure) and `T15 PASS` (unprivileged `cap_drop: [ALL]` probe).
- **Accepted exception (Unraid template, 2026-12-09, see `DECISIONS.md`):** `unraid/rusty-vpn-sidecar.xml` runs the sidecar **without `--read-only`**. Unraid has no Compose and no host bind file for `/etc/resolv.conf`, so the sidecar writes VPN DNS into Docker's own `/etc/resolv.conf`, which the companion shares via `--network container:rusty-vpn-sidecar`. Compensating controls: `FROM scratch` rootfs holding one static binary (no shell, no tools), `--cap-drop=ALL --cap-add=NET_ADMIN`, `no-new-privileges:true`, IPv6 sysctls; the companion keeps `--read-only` and zero capabilities. `T20` keeps testing the `--read-only` + bind-mounted resolv.conf variant; a separate harness case covers the writable-rootfs variant (companion sees VPN DNS through the shared Docker resolv.conf). `/run/vpn` (the forwarded-port file) is the Docker named volume `rusty-vpn-run`, `root:root 0755`, mounted read-only (`volume-nocopy`) into the companion; no capability is added for it (`CAP_DAC_OVERRIDE` and `CAP_CHOWN` were rejected). The writable rootfs also holds `/var/lib/vpn-sidecar/outer-nameservers` (the `PIA_REGION` outer nameservers kept for restarts); the companion cannot see it. The saved copy wins whenever it exists, and resolv.conf is read only when it is missing, which is only at a container's first start (a recreate makes a new rootfs and a new Docker resolv.conf), so a companion that later rewrites the shared file, even without the sidecar's header, cannot redirect the pre-tunnel DNS lookup. The same outer bootstrap carries the `PIA_USER`/`PIA_PASS` token POST to `www.privateinternetaccess.com` (2026-12-10: the meta-server `/authv3/generateToken` hung live; PIA's official flow is the v2 web API). Residual: the bootstrap UDP/53 and TCP/443 rules are per-netns, so during the bootstrap the companion could also reach those few addresses from the real IP, as with the existing bootstrap rules.

#### `SEC-05` — Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel
- **ID:** `SEC-05`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Docker Embedded DNS `127.0.0.11` Loopback Exfiltration Channel)
- **Original Issue:** Unconditional `lo` accept rules allowed DNS queries to Docker's embedded `127.0.0.11` NAT proxy over loopback.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/firewall/mod.rs:28,108-116,124-132`: `baseline_rules()` inserts `ip saddr 127.0.0.11 drop` and `ip daddr 127.0.0.11 drop` before `iifname "lo" accept` and `oifname "lo" accept` in all rulesets (`drop_all`, `bootstrap`, `runtime`).
- **Status:** `FIXED` — commit `879a931`.
- **Verification Evidence:** `priv-runner` (`firewall`), `tests/common/mod.rs:22-33`, and `T17` `assert_drop_all_ruleset` verification (`crates/harness/src/tests/window.rs:311-353`).

#### `SEC-06` — Hardcoded `"eth0"` Outer Interface Name
- **ID:** `SEC-06`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Hardcoded `"eth0"` Outer Interface Name)
- **Original Issue:** `"eth0"` was hardcoded across `firewall`, `net_setup`, and `run::refresh_next_hop`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/env.rs:122-125,389-406` and `src/startup.rs:547-583`: auto-detects outer interface from `gw.oif` via `link_name_by_index` or validates `OUTER_IFACE` (`default_gateway_v4_on`), rejecting `lo`, `wg0`, `/`, and names `> 15` bytes.
  - `src/startup.rs:634,719`, `src/firewall/mod.rs:66,244,277,288,304`, and `src/run.rs:135-143,268-274`: propagate detected/configured `outer_iface` everywhere (zero hardcoded `"eth0"` in `src/`).
- **Status:** `FIXED` — commits `879a931`, `ef5d3a2`.
- **Verification Evidence:** `src/env.rs` & `src/startup.rs` unit tests + `priv-runner` (`net`, `firewall`, `pia` using non-`eth0` `veth` names).

#### `SEC-07` — Missing `forward` Drop Chain
- **ID:** `SEC-07`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Missing `forward` Drop Chain)
- **Original Issue:** `vpn_sidecar` created only `input` and `output` chains, leaving `NF_INET_FORWARD` unfiltered if `ip_forward=1`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/firewall/nft.rs:147-171,661-682` and `src/firewall/mod.rs:94-100`: creates `ChainHook::Forward` (`type filter hook forward priority filter; policy drop;`) with `ct state invalid drop` and `meta nfproto ipv6 drop` (and zero `accept` rules) in all rulesets (`drop_all`, `bootstrap`, `runtime`).
- **Status:** `FIXED` — commit `879a931`.
- **Verification Evidence:** `priv-runner` (`firewall`) and harness `T16 PASS` (`crates/harness/src/tests/t16.rs:100-147,159-253`: forwarded probes with `net.ipv4.ip_forward=1` produce 0 packets on `wg0`/`eth0`).

#### `SEC-08` — Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config
- **ID:** `SEC-08`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Incomplete IPv6 Blocking in Firewall, Compose Sysctl & Config)
- **Original Issue:** Firewall lacked upfront `meta nfproto ipv6 drop`, `wg0` rules lacked `meta nfproto ipv4`, `compose.yaml` omitted `net.ipv6.conf.default.disable_ipv6: 1`, and `settings.json` set `"bind-address-ipv6": "::"`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/firewall/mod.rs:98-123,250-299`: `meta nfproto ipv6 drop` in `forward`, `input`, and `output` across all rulesets; `wg0` and `addr`/`cidr` rules enforce `meta nfproto ipv4`.
  - `src/config.rs:398-410` and `src/startup.rs:412-414`: IPv6 endpoints rejected during upfront validation before replacing `drop_all`.
  - `tests/harness/compose.yaml:64-66,111-113,145-146,178-180,190-191,210-212`: `net.ipv6.conf.all.disable_ipv6=1` and `net.ipv6.conf.default.disable_ipv6=1` applied per container.
  - `tests/harness/transmission/settings.json:10`: `"bind-address-ipv6": "::1"`.
- **Status:** `FIXED` — commits `879a931`, `336810e`, `cbbdb8f`.
- **Verification Evidence:** `priv-runner` (`firewall`), harness `T6 PASS` (`dns_ipv6_leaks_without_host_mld`), and `T16 PASS` (`ping -6 ::1` and `curl http://[::1]:9091/` blocked; `0` outbound IPv6 frames).

#### `SEC-09` — Missing `ct state invalid drop`
- **ID:** `SEC-09`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Missing `ct state invalid drop`)
- **Original Issue:** Chains lacked an initial `ct state invalid drop` rule.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/firewall/nft.rs:55,375-387` and `src/firewall/mod.rs:95-120`: `ct state invalid drop` is the first rule in `forward`, `input`, and `output` across `drop_all`, `bootstrap`, and `runtime`.
- **Status:** `FIXED` — commit `879a931`.
- **Verification Evidence:** `src/firewall/mod.rs:366-384`, `priv-runner` (`firewall`), and harness `T16 PASS` (`crates/harness/src/tests/t16.rs:255-341`: unsolicited TCP `FIN+ACK` arrives on `eth0` and is silently dropped with no RST/reply).

#### `SEC-10` — Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`
- **ID:** `SEC-10`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Metric-Dependent Default Route Replacement & Unchecked Prefix in `add_reply_rule`)
- **Original Issue:** `set_default_route` replaced metric-0 in `main` (leaving higher-metric defaults intact), `add_reply_rule` handled only the first outer IPv4 address without `1..=32` prefix validation, and `refresh_neighbour` stopped refreshing after 180s stale handshakes.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/net/mod.rs:399-414,598-629`: `apply_tunnel_routing` installs `blackhole default metric 1000` + `default dev wg0 metric 0` in `WG_TABLE = 51820` and `not fwmark 0xca6c lookup 51820` at priority `200`, never relying on `main` metric replacement.
  - `src/net/mod.rs:631-742` and `src/startup.rs:710-718`: `add_reply_rules` validates `!addrs.is_empty()` and `1 <= prefix <= 32`, installs link-scope subnet routes for `prefix < 32` + default via gateway in `REPLY_TABLE = 51821`, and installs `from <ip>/32 lookup 51821` (no L4 selectors, preserving `rp_filter` `flowi4` compatibility) for **all** outer IPv4 addresses.
  - `src/run.rs:126-129,352-354`: `TickPlan.refresh_neighbour` is always `true`, refreshing `next_hop` as `NUD_REACHABLE` continuously even during outages.
- **Status:** `FIXED` — commits `4a5237f`, `ef5d3a2`.
- **Verification Evidence:** `src/net/mod.rs` & `src/run.rs` unit tests, `priv-runner` (`net`: `4/4 PASS`), and harness `T2`/`T3`/`T12 PASS`.

#### `SEC-11` — Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts
- **ID:** `SEC-11`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Committed Static WireGuard Keys & Committed `.run/` Binary Artifacts)
- **Original Issue:** Static keys were committed under `tests/harness/keys/` and binary artifacts were tracked under `tests/harness/.run/`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - Removed all tracked files under `tests/harness/keys/` and `tests/harness/.run/` from git (`336810e`); `tests/harness/.gitignore` ignores `.run/`.
  - `crates/harness/src/keys.rs:76-120` and `crates/priv-runner/src/main.rs:30-67,149-179`: generate fresh ephemeral X25519 keypairs per run via `getrandom` + `x25519-dalek` (`0700` dirs, `0600` private keys/configs, `Cleanup::drop` removal in `priv-runner`).
- **Status:** `FIXED` — commit `336810e` (upgraded to `x25519-dalek 3.0.0` in `49bb420`).
- **Verification Evidence:** `git ls-files tests/harness/keys tests/harness/.run` returns empty; `priv-runner` (`14/14 PASS`) and harness (`19/19 PASS`) run cleanly with ephemeral keys.

#### `SEC-12` — Insecure Test Harness Transmission Defaults & `0777` Host Dirs
- **ID:** `SEC-12`
- **Severity:** `MEDIUM`
- **Category:** Security & Exposure (Insecure Test Harness Transmission Defaults & `0777` Host Dirs)
- **Original Issue:** `settings.json` enabled UPnP/NAT-PMP and `::` IPv6 bind, `docker.rs` created `0777` host directories, and `control` left `/tmp/wg.conf` with `0644`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `tests/harness/transmission/settings.json:10,35`: `"bind-address-ipv6": "::1"`, `"port-forwarding-enabled": false`.
  - `crates/harness/src/docker.rs:138-165`: creates host run dirs at `0755` (`0700` for `keys/` and `resolv/`) and sets `HARNESS_UID`/`HARNESS_GID` for `transmission-vpn`.
  - `tests/harness/control/src/main.rs:14,105,171-180`: writes `/run/vpn/wg.conf` with `0600` permissions and unlinks it immediately after `wg setconf`.
- **Status:** `FIXED` — commit `336810e`.
- **Verification Evidence:** `crates/harness` unit tests + harness `T1..T8, T10..T20 PASS` + `leaky-control` gate (`T1 PASS`, `T2/T6/T12 FAIL`).

#### `SEC-13` — Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`
- **ID:** `SEC-13`
- **Severity:** `HIGH`
- **Category:** Security & Exposure (Harness `netprep` Host Sysctl Mutation & Over-Privileged `priv-runner`)
- **Original Issue:** `netprep` ran `sysctl -w net.ipv6.conf.default.disable_ipv6=1` in the host network namespace and `priv-runner` launched containers with `--privileged`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `tests/harness/compose.yaml:41-81`: `netprep` removed completely; replaced by `keyprep` (`network_mode: none`, `read_only: true`, `no-new-privileges:true`) and per-container `disable_ipv6` `sysctls`.
  - `crates/priv-runner/src/main.rs:185-203,328-339`: drops `--privileged` in favor of `--cap-drop ALL --security-opt no-new-privileges:true` with minimal per-target capabilities (`priv_smoke`: none; `tunnel`/`net`: `NET_ADMIN`; `firewall`: `NET_ADMIN`+`NET_RAW` for `/bin/ping`; `pia`: `NET_ADMIN`+`SYS_ADMIN`+`NET_BIND_SERVICE` for `unshare(CLONE_NEWNET)`).
- **Status:** `FIXED` — commit `336810e`.
- **Verification Evidence:** `priv-runner` (`priv_smoke tunnel net firewall pia`: `14/14 PASS`) and harness `T6`/`T19`/`T20 PASS` with zero host sysctl mutation.

---

### 3.2 Fail-Closed Risks

#### `FC-01` — Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`
- **ID:** `FC-01`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Firewall Opened Before Semantic/Kernel/Net Validation; Partial Startup & Missing WG Module Not Reverted to `drop_all`)
- **Original Issue:** Semantic and outer-network checks ran after replacing `drop_all`, and startup errors exited without deleting partial `wg0` or restoring `drop_all`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/startup.rs:381-448`: applies `drop_all` first (`L386`), then validates environment (`read_env`), config/CA (`read_config`/`parse`), IPv4 endpoint, and outer network (`validate_net`) **before** any bootstrap or runtime firewall replacement.
  - `src/startup.rs:363-378`: `rollback_and_fail` clears PF context, deletes partial `wg0` (`tunnel_down`), and atomically re-applies `drop_all` on any post-`drop_all` error.
  - `src/tunnel/kernel.rs:21-29,73-115`: maps `EOPNOTSUPP`/`EAFNOSUPPORT`/`ENOENT` to `TunnelError::KernelWireGuardMissing`.
  - `src/main.rs:6-25,89-102`: `shutdown_cleanup` removes `PIA_PORT_FILE` (if set), deletes `wg0`, and re-applies `apply_drop_all()`.
- **Status:** `FIXED` — commit `4a5237f`.
- **Verification Evidence:** `src/startup.rs` unit tests (`bad_config_stops_after_read_and_never_applies_endpoint_rules`, `invalid_env_stops_before_firewall_and_keeps_drop_all`, `simulated_missing_wg_module_rolls_back_wg0_and_restores_drop_all`, `partial_startup_net_failure_rolls_back_wg0_and_restores_drop_all`, `pia_failure_at_any_post_drop_all_step_rolls_back_wg0_and_restores_drop_all`) and harness `T17 PASS` + `T19 PASS`.

#### `FC-02` — Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall
- **ID:** `FC-02`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Future Handshake Clock-Skew Bug Causes Fail-Open Health & Watchdog Stall)
- **Original Issue:** `health::is_fresh` returned `true` whenever `t > now`, stalling health checks and reconnects on backward clock steps.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/health.rs:6-21,25-46`: rejects future handshakes beyond `MAX_CLOCK_SKEW = 5s` (`e.duration() <= max.min(MAX_CLOCK_SKEW)`), and `check()` reports a distinct error when `t > now + MAX_CLOCK_SKEW`.
  - `src/run.rs:52-131`: `Watchdog` tracks both wall-clock (`last_seen_sys`) and monotonic `Instant` (`last_progress_at`) so NTP skew/slewing cannot suppress `TunnelAction::Reestablish`.
- **Status:** `FIXED` — commit `4a5237f`.
- **Verification Evidence:** `src/health.rs:78-113` and `src/run.rs:446-537` unit tests passing (`206 passed` workspace suite).

#### `FC-03` — Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`
- **ID:** `FC-03`
- **Severity:** `HIGH`
- **Category:** Fail-Closed (Missing Validation in `config::parse`: Optional `DNS`, Port `0`, `/0` Address, All-Zero Keys, IPv6-Only `Address`/`AllowedIPs`)
- **Original Issue:** `DNS` was optional, keys could be `[0u8; 32]`, endpoints accepted port `0`/unspecified/loopback/multicast/IPv6, addresses accepted `/0` or IPv6-only, and `MTU` accepted `0`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/config.rs:91-108,310-417`: both `parse()` and `WgConfig::validate()` enforce required IPv4 `DNS` (non-unspecified/multicast/broadcast), non-zero 32-byte `PrivateKey`/`PublicKey`/`PresharedKey`, IPv4 `Address` (`1..=32`, non-unspecified), IPv4 `AllowedIPs`, IPv4 non-zero-port non-unspecified/loopback/multicast/broadcast `Endpoint`, and `MTU` in `1280..=9000`.
- **Status:** `FIXED` — commit `4a5237f`.
- **Verification Evidence:** `tests/config.rs` (`31 passed`) and `src/config.rs:506-525`.

#### `FC-04` — Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure
- **ID:** `FC-04`
- **Severity:** `MEDIUM`
- **Category:** Fail-Closed (Reconnect Path Cannot Recreate Deleted `wg0` & Delays 180s on Initial Handshake Failure)
- **Original Issue:** Missing `wg0` was indistinguishable from no handshake, blocking `WgSocket` calls ran on the `current_thread` runtime, and initial handshake failure waited 180s.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/tunnel/kernel.rs:65-71,130-160`: `handshake_status()` returns `HandshakeStatus::Missing | Never | At(t)` and runs blocking `WgSocket` calls inside `tokio::task::spawn_blocking`.
  - `src/run.rs:26-29,70-130,186-222,337-349`: uses `INITIAL_RECONNECT_AFTER = 15s` until first handshake, `RECONNECT_AFTER = 180s` thereafter, and calls `recreate_tunnel` on `HandshakeStatus::Missing` (falling back to `emergency_fail_closed` if recreation fails).
- **Status:** `FIXED` — commit `4a5237f`.
- **Verification Evidence:** `src/run.rs:364-573` unit tests and harness `T3 PASS` (`vpn`/`transmission-vpn` `StartedAt`/`RestartCount` unchanged).

#### `FC-05` — Signal Cancellation During Startup & Unbounded Config Read
- **ID:** `FC-05`
- **Severity:** `MEDIUM`
- **Category:** Fail-Closed (Signal Cancellation During Startup & Unbounded Config Read)
- **Original Issue:** Startup signal cancellation did not restore `drop_all`, `read_config` was unbounded, and rtnetlink tasks lacked RAII abort guards.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/startup.rs:28,33-101`: `read_bounded_file` enforces `symlink_metadata` regular-file check, `O_NOFOLLOW`, `f_meta` regular-file check, and `MAX_CONFIG_BYTES = 65_536` (64 KiB) read cap.
  - `src/net/mod.rs:100-109`: `Nl` RAII guard aborts its spawned rtnetlink connection task on drop.
  - `src/main.rs:6-25,83-102`: `SIGTERM`/`SIGINT` cancellation invokes `shutdown_cleanup` (`remove_port_file`, `wg0` down, `apply_drop_all()`) and exits `1`.
- **Status:** `FIXED` — commits `3291730`, `4a5237f`.
- **Verification Evidence:** `src/startup.rs:1173-1213` unit tests (`read_config_rejects_{symlink,oversized_file,directory}`) and harness `T4 PASS` + `T17 PASS` + `T19 PASS`.

---

### 3.3 Secrets Handling

#### `SECRET-01` — Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials
- **ID:** `SECRET-01`
- **Severity:** `HIGH`
- **Category:** Secrets Handling (Missing `zeroize` on Keys, Config Buffers & Future PIA Credentials)
- **Original Issue:** WireGuard keys/configs were not zeroized, `Debug` was unredacted, and `std::process::exit` skipped destructors.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `Cargo.toml:17`: enables `zeroize = { version = "1", features = ["derive"] }`.
  - `src/config.rs:12-89,425-443`: `Key`, `Interface`, `Peer`, and `WgConfig` derive `Zeroize`/`ZeroizeOnDrop` with `[REDACTED]` `Debug` output; `parse_key` decodes directly into a `Zeroizing<[u8; 48]>` stack buffer.
  - `src/pia/config.rs:58-92`, `src/pia/mod.rs:77-82,202-228`, `src/pia/http.rs:151-227`, `src/pia/pf.rs:107-124,141-157`: `RedactedString`, `PiaAuth`, `PiaRegistration`, `PfSignature`, API response structs, and exact-capacity `build_add_key_path`/`build_get_request`/`build_get_signature_path`/`build_bind_port_path` buffers use `Zeroize`/`ZeroizeOnDrop`/`Zeroizing`.
  - `src/main.rs:29-103`: `main()` returns `std::process::ExitCode` so all destructors execute on exit.
- **Status:** `FIXED` — commits `4a5237f`, `3edc5bf`, `113cbf9`.
- **Verification Evidence:** `src/pia/config.rs:366-424`, `src/pia/mod.rs:481-489`, `src/pia/pf.rs` unit tests, and `priv-runner` (`pia`).

#### `SECRET-02` — Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing
- **ID:** `SECRET-02`
- **Severity:** `MEDIUM`
- **Category:** Secrets Handling (Resolver Symlink Following, Non-Atomic Writes & Config Value Echoing)
- **Original Issue:** `write_resolver` did not check symlinks, raw config/env values could appear in parse errors, `PIA_PORT_FILE` needed atomic regular-file writes, and `control` wrote `wg.conf` with default permissions.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/net/mod.rs:759-795`: `write_resolver` checks `symlink_metadata` + `O_NOFOLLOW` + file descriptor `is_file()` before truncating/writing `/etc/resolv.conf`.
  - `src/pia/pf.rs:395-490`: `write_port_file` / `remove_port_file` reject symlinks and non-regular files and atomically write `"{port}\n"` via unique sibling temp file (`O_NOFOLLOW`, `0o644`) + `sync_all` + `rename`.
  - `src/config.rs:159-499`, `src/env.rs:29-40,389-406`, `src/pia/config.rs:215-350`, `src/pia/http.rs:28-56`: raw secret/config/env values are never echoed in error messages.
  - `tests/harness/control/src/main.rs:105,171-180`: test-only `control` writes `/run/vpn/wg.conf` at `0o600` and unlinks it immediately after `wg setconf`.
- **Status:** `FIXED` — commits `4a5237f`, `3edc5bf`, `113cbf9`, `336810e`.
- **Verification Evidence:** `src/net/mod.rs:988-1012`, `src/pia/pf.rs`, `src/config.rs:506-525`, `src/env.rs:453-556`, `src/pia/config.rs:426-544` unit tests, and harness `T18 PASS`.

---

### 3.4 Supply-Chain & Build Security

#### `SC-01` — Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions
- **ID:** `SC-01`
- **Severity:** `HIGH`
- **Category:** Supply-Chain & Build Security (Unpinned Base Images, Unpinned Packages & Unpinned GitHub Actions)
- **Original Issue:** Dockerfiles, `compose.yaml`, and `.github/workflows/ci.yml` used mutable tags (`rust:1-bookworm`, `alpine:3.20`, `@v4`, `@v3`).
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - Multi-arch `@sha256:...` digests pinned in `docker/Dockerfile:9`, `crates/priv-runner/Dockerfile:2`, `tests/harness/capture/Dockerfile:1`, `tests/harness/control/Dockerfile:1,7`, `tests/harness/fake-pia/Dockerfile:1,7`, `tests/harness/internet/Dockerfile:1,6`, `tests/harness/lan-client/Dockerfile:1`, `tests/harness/vpn-server/Dockerfile:1`, `tests/harness/compose.yaml:43,83,107,163,186`, and `crates/harness/src/docker.rs:82`.
  - Full 40-char commit SHAs pinned in `.github/workflows/ci.yml`: `actions/checkout@11d5960a326750d5838078e36cf38b85af677262` (`v4.4.0`, `:16,52,67,94,120`), `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02` (`v4.6.2`, `:83,107,145`), and `docker/setup-buildx-action@8d2750c68a42422c14e847fe6c8ac0403b4cbd6f` (`v3.12.0`, `:121`), with `permissions: contents: read` (`:9-10`).
- **Status:** `FIXED` — commits `336810e`, `49bb420`.
- **Verification Evidence:** Local multi-arch `docker buildx build` (`amd64` + `arm64`) and `docker build` succeeded from pinned digests; `git ls-remote --tags` verified every action SHA and `ruby -ryaml -e 'YAML.load_file(".github/workflows/ci.yml")'` passed (`handover/wave5b-audit.log:112-120`).

#### `SC-02` — `rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack
- **ID:** `SC-02`
- **Severity:** `HIGH`
- **Category:** Supply-Chain & Build Security (`rustables` C++ `libclang` Build Chain, `regex` Bloat & Triple Netlink Stack)
- **Original Issue:** `rustables = "=0.9.0"` pulled `bindgen`/`clang-sys`/`libclang-dev`/cross-glibc headers/`regex`/`ipnetwork`/`nix`.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `Cargo.toml`, `Cargo.lock`, `src/firewall/nft.rs`, `src/firewall/mod.rs`: replaced `rustables` with pure-Rust `nf_tables` netlink batch engine over `netlink-sys = "0.9"`, removing `rustables`, `bindgen`, `clang-sys`, `regex`, and `ipnetwork`. (`nix` remains solely transitively under `rtnetlink 0.24`, accepted under `SC-02` / `D-50`.)
  - `docker/Dockerfile:9-30` and `crates/priv-runner/Dockerfile:1-5`: removed all `libclang-dev` and `linux-libc-dev-*-cross` packages and `BINDGEN_EXTRA_CLANG_ARGS` env vars.
- **Status:** `FIXED` — commits `879a931`, `336810e`.
- **Verification Evidence:** `cargo tree -p vpn-sidecar --edges no-dev --target all --locked` confirms zero `rustables`/`bindgen`/`clang-sys`/`regex` crates; `ci-check deps` and `ci-check elf` pass on both `amd64` and `arm64` static binaries.

#### `SC-03` — Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries
- **ID:** `SC-03`
- **Severity:** `MEDIUM`
- **Category:** Supply-Chain & Build Security (Missing `cargo-audit`/`cargo-deny` in CI & `T11` Blind to Static C Libraries)
- **Original Issue:** CI lacked `cargo audit`/`cargo deny`/`cargo fmt --check`/PR trigger, and `T11`/`ci-check` checked only `DT_NEEDED` and `nftnl_`/`mnl_socket`, missing static C crypto libs.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `Cargo.toml`, `Cargo.lock`, `crates/{harness,priv-runner}/Cargo.toml`: bumped `x25519-dalek` `"2"` -> `"3"`, remediating `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3` -> `5.1.0`).
  - `deny.toml:1-68`: bans `ring`, `aws-lc-rs`, `aws-lc-sys`, `aws-lc-fips-sys`, `openssl`, `openssl-sys`, `cc`, `bindgen`, `clang-sys`, `rustables`, `rustables-sys` from the active `[graph] targets` (`x86_64`/`aarch64` musl & gnu), per `D-71` (while `Cargo.lock` retains weak-dep `ring`/`cc` solely from `rustls-webpki`'s unactivated `ring` feature), and documents `RUSTSEC-2024-0436` (`paste 1.0.15` compile-time proc-macro under `rustls-rustcrypto`, no runtime code and no patched release).
  - `.github/workflows/ci.yml:3-7,17-46,141-142`: adds `pull_request:` trigger, `cargo fmt --check`, `cargo audit` on all 4 lockfiles, `cargo deny --workspace --locked check all` (+ `--offline --all-features`), `cargo tree` -> `ci-check deps`, and `ci-check elf`.
  - `crates/harness/src/boundary.rs:7-31,203-293` and `crates/ci-check/src/lib.rs:235-367`: check ELF symbol tables + raw bytes (`nftnl_`, `mnl_socket`, `OPENSSL_`, `BORINGSSL`, `aws_lc_`, `ring_core_`, `GFp_`, `libcrypto`, `libssl`) and active `cargo tree` graphs (`D-71`).
- **Status:** `FIXED` — commits `804f555`, `49bb420`, `3a0decf`.
- **Verification Evidence:** `cargo audit` exits `0` across workspace and all 3 standalone harness lockfiles; `cargo deny --workspace --locked check all` and `--all-features` exit `0` (`advisories ok, bans ok, licenses ok, sources ok`); `ci-check deps` exits `0`; `ci-check elf` and `T11 PASS` pass for `amd64` and `arm64`.

---

### 3.5 Complexity / DRY / YAGNI / KISS & Repo Hygiene

#### `KISS-01` — Test-Only Helpers Compiled Into Prod Binary
- **ID:** `KISS-01`
- **Severity:** `MEDIUM`
- **Category:** KISS / Test Hygiene (Test-Only Helpers Compiled Into Prod Binary)
- **Original Issue:** `expected_drop_all_ruleset`, `expected_ruleset`, `net::ipv4_rules`, and unit-test helpers were compiled into production builds.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `tests/common/mod.rs:10-188`: hosts `expected_drop_all_ruleset`, `expected_bootstrap_ruleset`, `expected_ruleset`, and `ipv4_rules` strictly under `tests/`.
  - `src/firewall/mod.rs`, `src/net/mod.rs`, `src/run.rs`, `src/tunnel/kernel.rs`: internal test helpers kept private or gated under `#[cfg(test)]`.
- **Status:** `FIXED` — commit `3291730`.
- **Verification Evidence:** `cargo build --locked --release -p vpn-sidecar` + `cargo test --workspace --locked` (`206 passed`).

#### `KISS-02` — Speculative Single-Impl Async Traits `Tunnel` and `Steps`
- **ID:** `KISS-02`
- **Severity:** `LOW`
- **Category:** YAGNI (Speculative Single-Impl Async Traits `Tunnel` and `Steps`)
- **Original Issue:** Single-implementation `Tunnel` and `Steps` traits added indirection with no second production implementation.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/tunnel/mod.rs`, `src/tunnel/kernel.rs:51-180`: concrete `KernelTunnel` methods.
  - `src/startup.rs:104-286`: `#[cfg(test)]`-gated `Backend::Fake` alongside concrete `LinuxSteps`.
- **Status:** `FIXED` — commit `3291730`.
- **Verification Evidence:** `cargo clippy --workspace --all-targets --locked -- -D warnings` (`0` warnings) + `cargo test --workspace --locked`.

#### `KISS-03` — Duplicated Netlink/Link/Neighbour/Harness Helpers
- **ID:** `KISS-03`
- **Severity:** `LOW`
- **Category:** DRY (Duplicated Netlink/Link/Neighbour/Harness Helpers)
- **Original Issue:** Netlink socket/index boilerplate and harness `start_transfer` / `WAIT` / endpoint constants were duplicated across modules and tests.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `src/net/mod.rs:100-187` and `src/run.rs:135-183`: centralized RAII `Nl` handle + `link_index`/`require_link_index` reused persistently in `run.rs`.
  - `crates/harness/src/tests/window.rs:102-611`: shared `start_transfer`, `nft_list`, `chain_block`, `assert_drop_all_ruleset`, `holder_override_yaml`, and capture helpers across `T2..T20`.
- **Status:** `FIXED` — commits `3291730`, `804f555`.
- **Verification Evidence:** `cargo test --workspace --locked` (`harness` `53 passed`, `vpn-sidecar` `99 passed`) + `19/19` harness E2E pass.

#### `KISS-04` — Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits
- **ID:** `KISS-04`
- **Severity:** `MEDIUM`
- **Category:** Repo Hygiene (Broken `spikes/`, Stale `README.md`/`docs/`/`.github/workflows/ci.yml` Drift & Harness Nits)
- **Original Issue:** Broken `spikes/`, dead `libclang`/`rustables` refs in `docker/Dockerfile` & `.github/workflows/ci.yml`, stale `README.md` & `docs/*` drift (`eth0`, `rustables`, `spikes/`, `rusty-mediabox`, `T1..T11`/`T1..T12`), and minor `ci-check control`/`pcap.rs`/`t5.rs`/`t12.rs` nits.
- **Fix & `HEAD` (`3a0decf`) Locations:**
  - `spikes/` removed (`3291730`); `docker/Dockerfile` cleaned (`336810e`); `crates/ci-check/src/lib.rs:94-136` (`check_control` requires `T12 FAIL`) and `crates/harness/src/pcap.rs:196-203`/`t5.rs`/`t12.rs` fixed (`804f555`).
  - `.github/workflows/ci.yml` updated for `fmt`, `audit`, `deny`, `deps`, `elf`, `priv-runner` (`pia`), `T1..T20`, and `leaky-control` (`t1 t2 t6 t12`) (`49bb420`).
  - `README.md`, `docs/footprint.md`, `docs/done-audit.md`, `docs/harness-matrix.md`, `docs/plan/{INDEX,SPEC,WAVES}.md`, `tests/harness/DESIGN.md`, and `docs/security-audit.md` reconciled in Wave 5B (`3a0decf` + Wave 5B docs).
- **Status:** `FIXED` — commits `3291730`, `336810e`, `804f555`, `49bb420`, `3a0decf`, plus Wave 5B docs reconciliation.
- **Verification Evidence:** `ci-check control` passes on `vpn-sidecar-control:dev` (`t1 t2 t6 t12`); `T11` `check_readme` passes; `yaml` & `cargo test --workspace --locked` pass.

---

## 4. Implemented Hardened Architecture (Waves 2–5B)

1. **Pure-Rust `nf_tables` Netlink Batch Engine + `fwmark` Policy Routing:**
   - Replaced `rustables` (and `bindgen`/`clang-sys`/`libclang-dev`/`linux-libc-dev-*-cross`/`regex`/`ipnetwork`) with a pure-Rust `nf_tables` netlink batch module (`src/firewall/nft.rs` over `netlink-sys`) speaking `NFNL_MSG_BATCH_BEGIN`..`NFNL_MSG_BATCH_END` directly with strict ACK draining.
   - Configured `WG_FWMARK = 0xca6c` (`51820`) on kernel `wg0` (`src/tunnel/kernel.rs:16,206`) and required `meta mark 0xca6c` on outer-interface UDP endpoint egress (`src/firewall/mod.rs:286-293`), eliminating unprivileged non-WG UDP exfiltration (`SEC-01`, `T15`).
   - Enforced `forward`, `input`, and `output` `policy drop` chains with `ct state invalid drop`, `meta nfproto ipv6 drop`, `127.0.0.11` Docker embedded DNS drops, dynamic `OUTER_IFACE` detection (`gw.oif` or validated `OUTER_IFACE`), `RPC_PORTS`/`RPC_ALLOW_CIDR` IPv4 allowlisting, and `wg0` `ct state established,related` + active PF port restrictions (`SEC-02`, `SEC-03`, `SEC-05`–`SEC-09`).
   - Migrated routing to `fwmark` policy routing (`WG_TABLE = 51820` with `blackhole default metric 1000` + `default dev wg0 metric 0`, priority `200` `not fwmark 0xca6c`) alongside multi-IP `REPLY_TABLE = 51821` (priority `100` `from <outer_ip>/32` for all outer IPv4 addresses without L4 port selectors, preserving Linux `rp_filter` `flowi4` compatibility) and continuous `NUD_REACHABLE` neighbour refresh (`SEC-10`).

2. **Pure-Rust TLS + Zero-DNS PIA NextGen Integration:**
   - Implemented pure-Rust TLS (`rustls 0.23` `default-features = false` + `rustls-rustcrypto 0.1.0-pre.0` + `rustls-webpki` + `x509-parser` + `x25519-dalek 3.0.0`) verified by `cargo audit`, `cargo deny --workspace --locked check all` (`deny.toml`), `ci-check deps`/`elf`, and `T11` (`SC-03`).
   - Implemented zero-DNS PIA NextGen provisioning (`authv3/generateToken` -> `/addKey` with ephemeral X25519 keypair and endpoint pinned to `PIA_SERVER_IP` -> `wg0` setup under `apply_bootstrap` -> atomic switch to `apply_runtime` -> `server_vip:19999` `getSignature`/`bindPort` lifecycle + atomic `0644` symlink-rejecting `PIA_PORT_FILE` writes) with `Zeroize`/`ZeroizeOnDrop`/`Zeroizing` and redacted `Debug` across all secrets (`SECRET-01`, `SECRET-02`, `T18`).
   - Enforced fail-closed upfront validation under `drop_all`, monotonic + skew-bounded handshake health checks (`MAX_CLOCK_SKEW = 5s`, `INITIAL_RECONNECT_AFTER = 15s`), `wg0` recreation/emergency fail-closed fallback, `ExitCode` returns from `main()`, and `wg0` down + `apply_drop_all()` cleanup on partial failure or `SIGTERM`/`SIGINT` (`FC-01`–`FC-05`, `T17`, `T19`).

3. **Hardened Compose / Docker & Supply-Chain Hygiene:**
   - Enforced `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]` on `vpn` only (zero caps on `transmission-vpn`), `read_only: true`, `security_opt: ["no-new-privileges:true"]`, hardened `settings.json`, and per-container `disable_ipv6=1` sysctls (`SEC-04`, `SEC-08`, `SEC-12`, `T20`).
   - Pinned all Dockerfiles/Compose base images by multi-arch `@sha256:...` digest (`amd64` & `arm64` `6.97MB` `FROM scratch`, `T10` `4.633 MiB` idle RAM) and pinned `.github/workflows/ci.yml` actions by 40-char commit SHA (`SC-01`), removed `netprep` and `--privileged` in `priv-runner` (`SEC-13`), replaced static keys with ephemeral per-run keys (`SEC-11`), and removed `spikes/` (`KISS-01`–`KISS-04`).
