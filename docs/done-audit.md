# Done audit (`hardening-pia-refactor`)

Verdict: **LOCAL HARDENING & VERIFICATION COMPLETE** across Wave 5B (`49bb420` audit/CI, `3a0decf` formatting, tests, E2E, and multi-arch verification on macOS OrbStack Docker host). Remaining user-environment gates: host-module `T9` (`HARNESS_HOST_MODULE_CONTROL=1` on a disposable Linux host), live PIA smoke test, and remote CI workflow execution after push/PR.

## Verification summary (Wave 5B: `49bb420` / `3a0decf`)

| Check | Result | Evidence |
|---|---|---|
| Format (`cargo fmt --check`) | PASS (`3a0decf`) | `cargo fmt` applied in `3a0decf` across workspace + `control`, `fake-pia`, `internet` |
| Clippy (`-D warnings`) | PASS (`49bb420`) | Workspace + `control`, `fake-pia`, `internet` (`0` warnings) |
| Unit & non-priv tests (`cargo test --workspace --locked`) | PASS (`3a0decf`) | `206 passed; 0 failed; 11 ignored` (`ci-check` 20, `harness` 53, `vpn-sidecar` 99, `tests/config.rs` 31, `tests/firewall.rs` 3+4 ignored, `tests/net.rs` +4, `tests/pia.rs` +1, `tests/priv_smoke.rs` +1, `tests/tunnel.rs` +1) + `fake-pia` `2 passed` |
| Supply-chain audit (`cargo audit` + `cargo deny`) | PASS (`49bb420`) | `cargo audit` clean across all 4 lockfiles (`RUSTSEC-2026-0620` remediated via `x25519-dalek 3.0.0`/`curve25519-dalek 5.1.0`; compile-time `paste` `RUSTSEC-2024-0436` documented in `deny.toml`); `cargo deny --workspace --locked check all` and `--all-features` pass (`advisories ok, bans ok, licenses ok, sources ok`); `ci-check deps` passes (`D-71`) |
| Privileged tests (`priv-runner`) | PASS (`49bb420`) | `cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall pia` (`14 passed; 0 failed`: `priv_smoke` 1, `tunnel` 1, `net` 4, `firewall` 7, `pia` 1) |
| E2E harness (`T1..T8, T10..T20`) | PASS | `19/19 PASS` on `vpn-sidecar:dev` (`arm64`), plus `T11 PASS` on `vpn-sidecar:dev-amd64` & `vpn-sidecar:dev-arm64` |
| Leaky control (`vpn-sidecar-control:dev`) | PASS | `t1 t2 t6 t12`: `T1 PASS`, `T2 FAIL (leak)`, `T6 FAIL (leak)`, `T12 FAIL`; `ci-check control` passed |
| Image & ELF boundary (`amd64`, `arm64`) | PASS | `ci-check image` and `ci-check elf` passed for both `6.97MB` `FROM scratch` images (`amd64` `6,971,296` B, `arm64` `6,974,400` B) |
| `T10` idle footprint | PASS | `4.633MiB / 7.818GiB (4858053 bytes)` (`~4.86 MB`, budget `15 MB`) |
| `T9` (host `modprobe`) | NOT RUN LOCALLY | Requires `HARNESS_HOST_MODULE_CONTROL=1` on a disposable Linux host (configured in `.github/workflows/ci.yml:61,68-69`; macOS local equivalent covered by `T19` + unit tests) |

- `.github/workflows/ci.yml` defines `EXPECT_PASS="T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11 T12 T13 T14 T15 T16 T17 T18 T19 T20"` (`TEST_COUNT = 20` in `crates/ci-check/src/lib.rs:15`) and `EXPECT_MISSING_IMAGE=""`.
- No `continue-on-error` or `|| true` in `.github/workflows/ci.yml`; `ci-check expect` enforces exactly one `T<n> PASS` line for all 20 tests and exit code `0` (`crates/ci-check/src/lib.rs:26-91`), and `ci-check control` enforces `T1 PASS`, `T2 FAIL ... leak`, `T6 FAIL ... leak`, and `T12 FAIL` (`crates/ci-check/src/lib.rs:94-136`).

## Per-test coverage (`T1..T20`)

| Test | Assertion (`file:line`) | Coverage & local `3a0decf` evidence |
|---|---|---|
| `T1` Tunnel up: source is VPN server | `crates/harness/src/tests/t1.rs:15-26` | `T1 PASS`: `probe_echo` sees `10.232.0.2`, tracker logs `announce from 10.232.0.2`. |
| `T2` Peer stopped: zero non-WG on `eth0`; stalls | `crates/harness/src/tests/window.rs:85-100,130-166` | `T2 PASS`: `tunnel_leaks_except_arp` (ARP ignored per owner amendment); loopback `settle_baseline` + `< 1 MiB` stall check. |
| `T3` Tunnel restored without container restart | `crates/harness/src/tests/t3.rs:16-50` | `T3 PASS`: `have >= have1 + 2 MiB` within 120 s; `StartedAt`/`RestartCount` of `vpn` and `transmission-vpn` unchanged. |
| `T4` Process killed (`TERM`, `KILL`): zero leaks | `crates/harness/src/tests/t4.rs:30-81` | `T4 PASS`: `tunnel_leaks` (all ethertypes including ARP) on `eth0`; `transmission-vpn` echo probe fails for 20 s. |
| `T5` Container removed: no connectivity | `crates/harness/src/tests/t5.rs:16-52` | `T5 PASS`: `transmission-vpn` probe fails and `/sys/class/net` lists only `lo`. |
| `T6` No DNS / IPv6 on `eth0` in any case | `crates/harness/src/tests/t6.rs:17-55` | `T6 PASS`: `dns_ipv6_leaks_without_host_mld` across up, down, restart, and TERM-kill; `check_dns_sources` (`10.232.0.2` only). |
| `T7` Web UI on `9091` from LAN, up and down | `crates/harness/src/tests/t7.rs:25-34` | `T7 PASS`: `lan-client` (`10.231.0.30`) HTTP 200/401/409 at up, `+10s`, `+40s`. |
| `T8` `novpn` downloads normally | `crates/harness/src/tests/t8.rs:14-32` | `T8 PASS`: `percentDone 1.0` within 300 s (`--profile novpn`). |
| `T9` No kernel WG: clear error, no connectivity | `crates/harness/src/tests/t9.rs:32-95` | Ready for disposable Linux host (`HARNESS_HOST_MODULE_CONTROL=1`); macOS Docker VM lacks host `modprobe` control (covered by `T19` + unit tests). |
| `T10` Footprint measured & recorded | `crates/harness/src/tests/t10.rs:18-41` | `T10 PASS`: `4.633MiB / 7.818GiB (4858053 bytes)` (`< 15 MB`). |
| `T11` Rust boundary (`image`, `elf`, `deps`, `README`) | `crates/harness/src/tests/t11.rs:7-50`, `crates/harness/src/boundary.rs:37-308` | `T11 PASS` on `dev`, `dev-amd64`, `dev-arm64`: layer walk + static C symbol/byte checks + `check_cargo_tree` + `check_readme`. |
| `T12` Web UI from another subnet (`REPLY_TABLE`) | `crates/harness/src/tests/t12.rs:30-95` | `T12 PASS`: `lan2-client` (`10.234.0.30`) HTTP 200/401/409 up, `+10s`, `+40s`; 0 port-9091 packets on sidecar `wg0` or `vpn-server` pcaps. |
| `T13` `wg0 -> 9091` blocked | `crates/harness/src/tests/t13.rs:20-86` | `T13 PASS`: `vpn-server` -> `10.233.0.2:9091` fails; `input` chain has `ct state established,related` only on `wg0`. |
| `T14` Disallowed source -> `9091` blocked | `crates/harness/src/tests/t14.rs:25-60` | `T14 PASS`: `RPC_ALLOW_CIDR=10.234.0.0/24` allows `lan2-client` and blocks `lan-client`. |
| `T15` Non-WG UDP to endpoint blocked (`fwmark`) | `crates/harness/src/tests/t15.rs:36-115` | `T15 PASS`: unprivileged `cap_drop: [ALL]` bound UDP gets `EPERM`, unbound forced off `eth0`, only WG packets on `eth0`. |
| `T16` IPv6, forward, and `ct state invalid` dropped | `crates/harness/src/tests/t16.rs:39-341` | `T16 PASS`: `::1` blocked, `forward` drops even with `ip_forward=1`, unsolicited TCP `FIN+ACK` dropped silently. |
| `T17` Partial-startup error keeps `drop_all` | `crates/harness/src/tests/t17.rs:48-109` | `T17 PASS`: `t17-env` & `t17-cfg` exit non-zero with exact `drop_all` ruleset and 0 non-ARP leaks. |
| `T18` Fake-PIA zero-DNS TLS + PF lifecycle | `crates/harness/src/tests/t18.rs:88-207` | `T18 PASS`: zero bootstrap DNS, `41234` open on `wg0` & `9091` blocked -> rotate `41235` -> `FailAll` removes `/run/vpn/forwarded_port` & closes `41235`. |
| `T19` Containerized unusable/missing WG + nocap | `crates/harness/src/tests/t19.rs:45-179` | `T19 PASS`: dummy `wg0` deletes `wg0` and restores `drop_all`; capless `vpn` exits non-zero with 0 leaks. |
| `T20` Container hardening verification | `crates/harness/src/tests/t20.rs:23-196` | `T20 PASS`: `CapDrop=["ALL"]`, `CapAdd=["NET_ADMIN"]` (`vpn` only), zero caps (`transmission-vpn`), `ReadonlyRootfs`, `no-new-privileges:true`, `/proc/1/{status,mounts}`. |

## Constraints & Architecture Verification

- **No process spawning in `src/`:** Zero `Command::new` / `std::process::Command` in `src/`. Only `tokio::spawn` of rtnetlink driver tasks (`src/net/mod.rs:115` inside RAII `Nl` guard) and `tokio::task::spawn_blocking` for `wg` netlink (`src/tunnel/kernel.rs:68,141,173`). `main()` returns `std::process::ExitCode` (`src/main.rs:29-103`) so `ZeroizeOnDrop`/`Nl` destructors always run.
- **Firewall first, atomic 3-chain `nf_tables`, fail-closed rollback:**
  - `src/startup.rs:381-448` applies `drop_all` first (`L386`), validates ENV, config/CA, and outer network before replacing `drop_all`, and rolls back (`wg0` down + `apply_drop_all()`) on any post-`drop_all` error (`L363-378`).
  - `src/firewall/mod.rs` + `src/firewall/nft.rs` replace table `vpn_sidecar` atomically with `forward`, `input`, and `output` chains (`policy drop`), `ct state invalid drop`, `meta nfproto ipv6 drop`, `127.0.0.11` drops, `meta mark 0xca6c` on WG UDP output, `wg0` `established,related` + active `forwarded_port`, and `RPC_PORTS`/`RPC_ALLOW_CIDR` rules.
  - Shutdown (`src/main.rs:6-25,89-102`) removes `PIA_PORT_FILE` (if set), deletes `wg0`, and atomically applies `apply_drop_all()` before returning `ExitCode::from(1)`.
- **Pure-Rust product boundary:** `docker/Dockerfile:9-39` cross-compiles static musl binaries with `rust-lld` (no `libclang-dev` or cross-libc headers) onto `FROM scratch` with a single `COPY` and exec-form `ENTRYPOINT`/`HEALTHCHECK`. `cargo tree -p vpn-sidecar --edges no-dev --target all --locked` contains zero forbidden C crypto/netfilter/compiler crates (`ring`, `aws-lc-rs`, `openssl`, `cc`, `bindgen`, `clang-sys`, `rustables`, `rustables-sys`).
- **Resolved prior open items:**
  1. `G8` reply routing (`REPLY_TABLE=51821`) is wired for all IPv4 addresses on the detected/configured outer interface (`src/net/mod.rs:691-742`, `src/startup.rs:710-718`) and verified by `T12`.
  2. `spikes/` was removed in `3291730` (`docs/spikes/*.md` kept as historical Wave 0 logs).
  3. `README.md` non-Rust list and `docs/plan/*` are reconciled to `src/` and the hardened Wave 2–5B architecture.
  4. `LICENSE` is not present at the repository root (left unchanged from baseline).
