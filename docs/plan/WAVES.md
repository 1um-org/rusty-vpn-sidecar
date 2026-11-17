# vpn-sidecar: waves and tasks

For COORDs. Read only your wave's section, plus sections 10 (gotchas) and 11 (rules for all waves). Specification: `docs/plan/SPEC.md` in the repo (project doc `claude/vpn-sidecar-handover.md`). "T1" to "T11" are the tests in SPEC section 6.

This is a starting plan. Tasks and waves may change when a spike or blocker requires it (log one line in `DECISIONS.md` and update this file). The goal and the tests may not.

Each task below is goal / files / acceptance check. COORDs group tasks into WORKERS: same module, same WORKER (max 3 tasks).

## 0. Wave 0: bootstrap and spikes

Step A runs first, alone. Step B spikes then run in parallel. Spike code goes in `spikes/<name>/` (outside the workspace, never shipped); findings go in `docs/spikes/<name>.md` (max 40 lines: question, answer, evidence, recommendation).

**Step A, lane P**

| ID | Goal | Files | Check |
|---|---|---|---|
| 0.1 | Confirm the repo exists and is writable. If not: soft block, stop wave. | none | `git push` of an empty branch succeeds |
| 0.2 | Copy the three project docs into the repo; create `RULEBOOK.md`, `DECISIONS.md`, `handover/` | `docs/plan/*`, root files | Files exist on the default branch |
| 0.3 | Workspace skeleton: root `Cargo.toml`, empty `crates/vpn-sidecar` (bin) and `crates/harness` (bin), CI workflow running `cargo build` and `cargo test` | root `Cargo.toml`, `crates/*/Cargo.toml`, `crates/*/src/main.rs`, `.github/workflows/ci.yml` | CI run green |
| 0.4 | If no `LICENSE`: log soft block. Do not add one. | `DECISIONS.md` | Line present |

**Step B, spikes (three COORDs in parallel)**

| ID | Question | Check |
|---|---|---|
| S1 firewall | Which of `nf_tables`, `rustables`, `nlink` can build the SPEC section 4 ruleset (inet table, drop policies, iif/oif match, UDP daddr and dport, TCP dport, conntrack state) with no C library and no binary? If none: estimate hand-written netlink. | `cargo tree` shows no `libnftnl`/`libmnl`/`-sys` linking them; builds for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`; the spike applies the ruleset in a `NET_ADMIN` container and a test-only `nft list ruleset` shows it |
| S2 wireguard and routes | Which pure-Rust netlink crates create a `wireguard` link, set key/peer/endpoint/allowed-ips, set address, routes and a policy rule, and read the last handshake time? Candidates from memory, unvetted: `rtnetlink` plus `netlink-packet-wireguard`, `wireguard-uapi`, `defguard_wireguard_rs`. | Same linking and target checks as S1; the spike handshakes with a stock WireGuard peer container |
| S3 CI and host | On the CI runner: is kernel WireGuard present? How can T9 make it absent (see gotcha G4)? Which Compose version is installed, and what is the minimum for `depends_on.restart: true` (believed 2.17, verify)? How to build arm64 (cross-compile to musl, no emulation, is the preferred route)? | Commands and outputs from a real CI run |
| S4 Docker behaviour | With `network_mode: service:vpn`: is `/etc/resolv.conf` shared, and does an in-place write by the sidecar reach the torrent container (G1, G2)? What happens to the torrent container's interfaces when the sidecar's PID 1 is killed, and when the container is removed (G3)? Does the `disable_ipv6` sysctl apply? | Commands and outputs from a throwaway Compose file |

**Exit:** spike reports merged; crate choices and T9 mechanism logged in `DECISIONS.md`; this file revised where findings contradict it. If S1 or S2 find that only a C library or a port would work: hard stop.

**Wave 0 results (2026-11-16, COORD-1):** all four spikes passed; reports in `docs/spikes/`. Consequences for later waves:
- 2.2 firewall: `rustables = "=0.9.0"` (`nf_tables` 0.1.0 lacks ct expressions). Its build.rs runs bindgen: build stage needs libclang on a glibc builder (build-time only, not shipped). Tighten the spike's output rule to `oifname eth0 tcp sport 9091 ct state established`; the spike's unrestricted `ct state established` rule is not the target.
- 2.3/2.4 tunnel and routes: `rtnetlink = "0.24"` + `wireguard-uapi = "3"`, tokio `current_thread`. Policy rules must set `RuleAction::ToTable` (else endpoint UDP is silently dropped). `AllowedIp` needs `cidr_mask: Some(0)` for 0.0.0.0/0.
- 2.4 DNS: write `/etc/resolv.conf` in place (O_TRUNC); rename fails with EBUSY (bind mount).
- 2.5/5.3 arm64: cross-compile on the x86_64 runner to `aarch64-unknown-linux-musl` with rust-lld, no emulation (verify with rustables' bindgen step); native `ubuntu-24.04-arm` runner is the fallback.
- T9 (4.4): CI-only separate job: `modprobe -r wireguard` + `install wireguard /bin/false` in `/etc/modprobe.d`; verified `ip link add ... type wireguard` then fails on host and in a container.
- Minimum Compose: v2.17.0 (README, 5.4). CI runner has v5.1.3.
- G3 observed: when the sidecar container stops or is removed, the torrent container keeps running with `lo` only. `depends_on.restart: true` did NOT restart it; it must be recreated (`compose up`). Not a test change; a README/operational note.

## 1. Wave 1: test harness

No sidecar code yet. Lanes H and P.

Topology (starting point):

- Network `lan`: sidecar `eth0`, the LAN client, the VPN server's outer side.
- Network `inet`: the VPN server's inner side, the fake internet host. The VPN server masquerades, so the fake internet sees the VPN server's address (T1).
- Capture: a test-only container in the sidecar's namespace, capturing `eth0` to a pcap file on a shared volume.
- Transfer for T2, T3, T8: a real torrent, seeded from the fake internet host, rate-limited so it lasts long enough to interrupt. The torrent client is the upstream Transmission image. (Now `rusty-transmission`; see the contract below.)

| ID | Goal | Files | Check |
|---|---|---|---|
| 1.1 | Fake VPN server image (stock WireGuard peer, NAT) and fixed test keys | `tests/harness/vpn-server/**`, `tests/harness/keys/**` | Container starts, interface is up |
| 1.2 | Fake internet image: seeder, tracker or direct peer, an HTTP endpoint that echoes the source address, a DNS listener that logs queries | `tests/harness/internet/**` | Echo endpoint returns the caller's address |
| 1.3 | Capture container and LAN client container | `tests/harness/capture/**`, `tests/harness/lan-client/**` | A ping on `eth0` appears in the pcap |
| 1.4 | Harness Compose file with profiles `vpn`, `novpn`, and a variable for which sidecar image to test | `tests/harness/compose.yaml` | `docker compose config` valid for both profiles |
| 1.5 | Rust driver: Compose up/down, exec, wait-for, pcap parsing (pure Rust reader), one function per T1..T11, each named and individually runnable | `crates/harness/src/**` | `cargo run -p harness -- list` prints 11 tests |
| 1.6 | The one command (suggested: `cargo run -p harness -- all`), and CI running it | `.github/workflows/ci.yml` | CI runs it; T8 green; the others fail with "sidecar image missing", not with harness errors |
| 1.7 | Leaky control: a test-only stock WireGuard client with no firewall, selectable as the "sidecar" image | `tests/harness/control/**` | Against the control: T1 passes, T2 and T6 fail with leaked packets named in the output |
| 1.8 | Freeze: tag the commit `harness-freeze`; record the red/green matrix | `docs/harness-matrix.md` | Tag exists |

**Exit:** as in the index. From the freeze on, harness assertions change only to fix a harness bug or to tighten, each with a `DECISIONS.md` line.

**Harness interface contract (fixed by lane P, wave 1):**
- The one command: `cargo run -p harness --locked -- all` (runs T1..T11). Subsets: `cargo run -p harness --locked -- t1 t2 t6`. `list` prints the 11 tests.
- Output: one line per test, exactly `T<n> PASS` or `T<n> FAIL: <reason>`; exit 0 iff every test run passes.
- Env `SIDECAR_IMAGE` selects the sidecar image under test; default `vpn-sidecar:dev` (product image, built from `docker/Dockerfile` from wave 2). If the image does not exist, every test that needs it fails with a reason containing `sidecar image missing`.
- Leaky control image: `docker build -t vpn-sidecar-control:dev tests/harness/control`. T2 and T6 failures against it contain `leak` and name the leaked packets.
- T9: env `HARNESS_HOST_MODULE_CONTROL=1` (set only in CI) allows the harness to unload and block the wireguard module (`modprobe -r wireguard`, `install wireguard /bin/false` in `/etc/modprobe.d`) for T9 and restore it afterwards. Without it T9 fails with a reason saying host module control is not allowed; it is never skipped.
- CI (`.github/workflows/ci.yml`): job `harness` runs the one command and checks the per-wave expectation lists `EXPECT_PASS` / `EXPECT_MISSING_IMAGE`; job `leaky-control` checks T1 pass, T2 and T6 fail with `leak`. Ids only ever move into `EXPECT_PASS`.
- Torrent client: `rusty-transmission` (human, 2026-11-16), used as its upstream image, never modified.

## 2. Wave 2: sidecar modules in isolation

Lane S split across two COORDs by module directory, lane P in parallel. First, one WORKER creates `src/lib.rs` with the module declarations and the trait signatures, so later tasks do not touch shared files.

| ID | Goal | Files | Check |
|---|---|---|---|
| 2.S1 | ARP silence spike: prove zero ARP frames leave `eth0` after peer stop (T2) and after sidecar kill (T4) using only netlink neighbour entries and sysctls, with the single `inet` table of SPEC section 4 | `spikes/arp-silence/**` | Capture of the T2 and T4 windows shows zero ARP frames; method written up |
| 2.0 | Module skeleton and the `Tunnel` trait (up, down, last handshake) | `crates/vpn-sidecar/src/lib.rs`, empty module files | `cargo check` |
| 2.1 | WireGuard config parser: Interface (PrivateKey, Address, DNS, MTU), Peer (PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive). Endpoint must be an IP; a hostname is a clear error. Unknown keys are a clear error or a logged skip (decide, log). | `src/config.rs`, `tests/config.rs` | Unit tests including a provider-style sample and each error case |
| 2.2 | Firewall: build and apply the fixed ruleset from the parsed endpoint, idempotent, no removal function at all | `src/firewall/**` | In a `NET_ADMIN` container: applied twice without error; a test-only `nft list ruleset` matches the expected text; a ping to a non-endpoint address is dropped |
| 2.3 | Kernel WireGuard tunnel: create `wg0`, set keys and peer, read handshake time; a missing kernel module returns a distinct error | `src/tunnel/**` | Handshake with the wave 1 VPN server container |
| 2.4 | Address, routes, DNS: `wg0` address, endpoint route via the original gateway, default route via `wg0`, resolver written in place | `src/net/**` | Route table and resolver file match the expected state in a container |
| 2.5 | Product Dockerfile: static musl build, `FROM scratch`, single binary, exec-form healthcheck | `docker/Dockerfile` | Image builds for amd64; `docker export` lists one executable |

If only an extra nftables table (`arp`/`netdev`) works, that adds to SPEC section 4: report BLOCK NEED HUMAN INPUT to the OWNER; do not implement it. (OWNER ruling 2026-11-16.)

**Exit:** all checks green in CI as ordinary `cargo test` jobs (privileged container where needed).

**Wave 2 results (2026-11-16, COORD-10):** gate met, CI run 43936672992 on 554127d (build-test, priv-tests, harness, leaky-control, image amd64/arm64 all success). Privileged module tests run with `cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall` (crate `crates/priv-runner`, test-only image `crates/priv-runner/Dockerfile`; CI job `priv-tests`). The firewall target runs on Docker's default bridge because the embedded DNS of user-defined networks adds a `table ip nat` to the container. Consequences for later waves:
- 3.1: call `firewall::apply(endpoint)` before the tunnel; read `net::default_gateway_v4` before `net::set_default_route`; endpoint route before the default route. `net::add_reply_rule` (G8) stays unwired until the human confirms (BLOCK NEED HUMAN INPUT, 2026-11-16).
- 3.4: the harness job builds `vpn-sidecar:dev` from `docker/Dockerfile` and moves T1, T6, T7 into `EXPECT_PASS` in the same commit.
- 4.6 (new): neighbour pinning for zero ARP (spike 2.S1).
- 5.3: arm64 image build in CI already done in wave 2 (job `image`); wave 5 only re-checks it.

## 3. Wave 3: wiring, tunnel up

| ID | Goal | Files | Check |
|---|---|---|---|
| 3.1 | `main.rs` startup order: kernel check, parse, firewall, tunnel, address/routes/DNS, then the run loop. Any failure after the firewall leaves the firewall in place and exits non-zero. | `crates/vpn-sidecar/src/main.rs` | A log line order test; T1 green |
| 3.2 | `health` subcommand: exit 0 if the last handshake is under about 3 minutes | `src/health.rs` | Compose marks the service healthy; unhealthy when the peer is stopped |
| 3.3 | Product `compose.yaml` as in SPEC section 4 | `compose.yaml` | `docker compose config` valid for both profiles |
| 3.4 | Harness points at the real image | lane H, `tests/harness/compose.yaml` only | T1, T6 (tunnel up), T7 (tunnel up) green in CI |

## 4. Wave 4: failure modes

| ID | Goal | Files | Check |
|---|---|---|---|
| 4.1 | Reconnect loop: detect a stale handshake, re-establish, never touch the firewall | `src/run.rs` | T2, T3 green |
| 4.2 | Signal handling (amended by owner ruling): on SIGTERM/SIGINT delete the `wg0` link over netlink, then exit 0. The firewall table is never removed or loosened (SPEC 4: "Never remove the firewall rules, including on shutdown."); routes via wg0 go with the link. After SIGKILL wg0 may remain (T4 covers it). | `src/main.rs` | T4 and T5 green |
| 4.3 | Container removal behaviour | none expected | T5 green; if not, see G3 |
| 4.4 | No kernel WireGuard: clear message naming the cause, non-zero exit, firewall already applied | `src/main.rs`, `src/tunnel/**` | T9 green using the mechanism chosen in S3 |
| 4.5 | T6 and T7 across every case above | lane H, fixes only | T6, T7 green in all cases |
| 4.6 | Neighbour pinning: after the first handshake, re-add the `eth0` neighbour of the endpoint's next hop as `NUD_PERMANENT` with the same link-layer address, over rtnetlink (spike 2.S1). Never touches the firewall. | `src/net/**` or a new `src/neigh/**` | T2 and T4 green in CI with zero ARP frames in the leak windows |
| 4.7 | Fail-closed start: before parsing the config, apply a drop-everything ruleset (the same single `inet` table `vpn_sidecar`, `input`/`output` policy `drop`, loopback only), then, after parsing, replace it atomically (one nft batch) with the endpoint ruleset, before the tunnel comes up. No start path runs without a firewall, including a config parse failure. SPEC section 4 does not forbid it: it keeps the order parse, endpoint ruleset, tunnel; it uses the one `inet` table; the replacement is atomic, so the firewall is never removed or loosened. | `src/startup.rs`, `src/firewall/**` | Order unit test (drop-all, parse, endpoint ruleset, tunnel); privileged test: with a malformed config the `vpn_sidecar` table exists with policy drop; T1 to T8 unchanged |

Tasks 4.1, 4.2 and 4.4 touch overlapping files: run 4.1 and 4.2 in one WORKER, 4.4 after. 4.6 runs before 4.1's T2 check.

Task 4.7 touches `src/startup.rs` like 4.1/4.2: run it in the same WORKER or after them.

Plan change at the wave 4 closeout (COORD-17): 2.4's endpoint route is on-link (scope link, no gateway) when the endpoint is inside eth0's prefix, else via the original gateway; 4.6 keeps the next hop's neighbour REACHABLE by re-adding it every tick while the handshake is fresh (not NUD_PERMANENT: a restarted endpoint gets a new MAC and announces it by gratuitous ARP), with eth0's ARP base_reachable_time set to 3600 s over netlink (RTM_SETNEIGHTBL). Cause: routing an on-link endpoint via the Docker gateway made the host send ICMP to the sidecar and ARP-probe it inside the T2/T3 leak windows; the sidecar's ARP reply was the leak.

Notes from wave 3 (lane S `all` run with the real image, local): T2 and T3 fail with 2 ARP frames each in the leak window (task 4.6, neighbour pinning); T4 fails with "vpn did not stop within 30 s of TERM" (PID 1 has no signal handler; task 4.2); T5 fails with `service "capture" is not running` (task 4.3: check first whether removing the vpn container takes the capture container's namespace with it, see G3; the test is not changed).

## 5. Wave 5: boundary, footprint, arm64, README

| ID | Goal | Files | Check |
|---|---|---|---|
| 5.1 | T11 check in the harness: list executables in the image, inspect the binary for dynamic links | no new files expected | T11 green |
| 5.2 | T10: measure idle memory, record the number | `docs/footprint.md` | T10 green; value recorded (budget 15 MB is a suggestion, exceeding it is reported, not hidden) |
| 5.3 | arm64 image build in CI | `.github/workflows/ci.yml`, `docker/Dockerfile` | Both architectures build in CI |
| 5.4 | README: config file, the two profiles, the one test command, minimum Compose version, crate choices with reasons, every non-Rust dependency matching SPEC section 3 | `README.md` | A fresh WORKER follows the README from a clean checkout and reaches a green run |

Note for 5.4: T11 needs a README containing the word `non-Rust` that lists every non-Rust dependency and mentions WireGuard, nftables/netfilter and Docker (T11 also reads `crates/vpn-sidecar/README.md`).

Note for 5.1: T11 currently counts Docker's empty runtime placeholder files (`.dockerenv`, `dev/console`, `etc/hostname`, `etc/hosts`, `etc/resolv.conf`) as non-Rust executables. Before touching the image, examine whether the harness measures a container export instead of the image content (a measurement bug in the harness, then reported to the owner with evidence, as the harness is frozen). The assertion is not weakened.

Note for 5.1 (from the wave 4 gate CI run 43957355144): the harness docker-save layer walker failed with a "layer ... is compressed, not supported" error. This is a harness measurement bug: the walker must handle compressed layers (e.g. gzip/zstd per the layer media type) and still inspect every file of every layer; no assertion may be weakened.

Note for 5.4: T11 also needs the README to contain the non-Rust list (the list of non-Rust code files required by SPEC); add it in wave 5.

## 6. Wave 6: done gate

One fresh COORD that has seen none of the earlier work.

| ID | Goal | Check |
|---|---|---|
| 6.1 | Clean-checkout CI run | All 11 green; link recorded |
| 6.2 | Test integrity | `git diff harness-freeze..HEAD -- crates/harness tests/harness` reviewed; every assertion change has a `DECISIONS.md` line and none weakens a test |
| 6.3 | Spec audit | Each SPEC section 6 item and each constraint in the prompt mapped to evidence (test name, CI log line, or file) in `docs/done-audit.md` |
| 6.4 | Boundary audit | `cargo tree` and the image content against SPEC section 3 |

Any failure reopens the owning wave's lane with a new task; it does not edit the test.

## 7. Wave 7: repo split

Starts only after the wave 6 done gate is met (all SPEC section 6 tests green in CI, README complete), not before. Human decision, 2026-11-16 (`DECISIONS.md`). Waves 1 to 6 are unchanged by it.

| ID | Goal | Files | Check |
|---|---|---|---|
| 7.1 | Move the sidecar to https://github.com/1um-org/rusty-vpn-sidecar keeping git history, crate at the repo root. If the repo does not exist and cannot be created: stop and ask the human. | `crates/vpn-sidecar/**` (new repo root) | `git log` in the new repo shows the sidecar's history; `cargo build --locked` at the root |
| 7.2 | Move the test harness and CI with it, no behaviour changes | `crates/harness/**`, `tests/harness/**`, `.github/workflows/ci.yml` | The one command runs all section 6 tests green in CI in the new repo |
| 7.3 | Remove `crates/vpn-sidecar` from rusty-mediabox; leave a Compose file there that uses the sidecar image | `compose.yaml`, root `Cargo.toml` | `docker compose config` valid; no sidecar source left in rusty-mediabox |
| 7.4 | Update repo name and paths in the three project docs (not repo files): `claude/vpn-sidecar-handover.md`, `claude/vpn-sidecar-plan.md`, `claude/vpn-sidecar-waves.md` | the three project docs | Each names `1um-org/rusty-vpn-sidecar` and its paths |
| 7.5 | No licence file is added | none | No `LICENSE*` file in the new repo |

**Exit:** section 6 tests pass in CI in `rusty-vpn-sidecar` from a clean checkout with one command; rusty-mediabox has no sidecar source; the three project docs point to the new repo; the report lists what moved and what did not.

## 8. Wave 8: ARP amendment, spike removal, G8 reply routing

Owner rulings 2026-11-17: ARP is outside SPEC 6.2 (T2, T3, T6 ignore it; T4 does not), and G8 is required (web UI clients on other subnets). T12 is an additive test; T7 is not modified.

| ID | Goal | Files | Check |
|---|---|---|---|
| 8.1 | ARP ignored in the T2/T3 leak check and the T6 ARP case explicit (owner amendment 2026-11-17); T4 unchanged | `crates/harness/src/pcap.rs`, `crates/harness/src/tests/window.rs`, `tests/harness/DESIGN.md` | `cargo test -p harness` green; T4 still counts ARP |
| 8.2 | Remove the three non-Rust spike files (SPEC section 3 allows no other non-Rust code) | `spikes/s2-wireguard/test.sh`, `spikes/arp-silence/entrypoint.sh`, `spikes/arp-silence/ruleset.nft` | `git ls-files spikes` lists none of the three |
| 8.3 | T12 "Web UI from another subnet" written first (`router` and `lan2-client`, wg0 capture); shown to FAIL on the unwired image | `crates/harness/src/tests/t12.rs`, `crates/harness/src/tests/mod.rs`, `tests/harness/compose.yaml`, `tests/harness/DESIGN.md` | `cargo run -p harness --locked -- t12` prints `T12 FAIL: ...` against the image without the reply rule |
| 8.4 | Wire `net::add_reply_rule` into startup after the firewall, over netlink: policy rule `from <eth0 ip>/32` to a reply table holding the eth0 subnet link route and the default route via the Docker gateway on eth0. The firewall is unchanged. | sidecar `src/main.rs`, `src/net/**` | T12 PASS; T1 to T11 unchanged |
| 8.5 | Transmission bind addresses: the peer port is bound to the wg0 address; the RPC/web UI is not bound to wg0 | `tests/harness/compose.yaml` (torrent settings only) | T12 PASS; T7 still PASS |
| 8.6 | Local series, then one gate CI run with T1 to T12 | `docs/harness-matrix.md`, `docs/plan/WAVES.md` | Matrix rows T1 to T12 filled; CI run link recorded in `DECISIONS.md` |

## 9. Test to wave map

| Test | First expected green |
|---|---|
| T8 | Wave 1 |
| T1, T6 (up), T7 (up) | Wave 3 |
| T2, T3, T4, T5, T9, T6 and T7 (all cases) | Wave 4 |
| T10, T11 | Wave 5 |
| T12 | Wave 8 |

## 10. Gotchas and known design gaps

Not verified; each is a thing to check, not a fact. Items marked **GAP** may need an addition to SPEC section 4: implement the smallest addition, add a test (adding is allowed, weakening is not), log it, and list it in the final report as a soft block for owner confirmation.

- **G1, GAP, DNS through Docker's resolver.** On user-defined networks Docker puts `127.0.0.11` in `resolv.conf`. Queries go over loopback (allowed by the ruleset) and are forwarded by the Docker daemon outside the namespace, so they would not appear on `eth0` and T6 would not see them. The sidecar must replace the resolver before the torrent client starts. Additive check: the fake internet DNS listener sees queries only from the VPN server's address, and the harness host-side sees none.
- **G2, resolver file.** Write `/etc/resolv.conf` in place; a rename would not reach the container sharing the file.
- **G3, PID 1.** Killing the sidecar process stops its container. Check what the torrent container keeps (expected: loopback only) and how T4 differs from T5 in practice. Do not add an init shim or `init: true` without reporting: it is non-Rust code in the container.
- **G4, T9 mechanism.** Creating a `wireguard` link makes the kernel load the module automatically, so the module must be blocked on the host for this test. Do this only on the CI runner, never on a developer host without it being explicit in the README.
- **G5, `Cargo.lock`.** Shared by all lanes; see the index, section 3.
- **G6, scratch image.** No shell: healthcheck and entrypoint in exec form only.
- **G7, conntrack.** "Established replies" for port 9091 needs a conntrack-state match. The chosen firewall crate must support it. A stateless source-port rule is weaker; do not substitute it silently.
- **G8, GAP, endpoint and reply routing.** With the default route on `wg0`, WireGuard's own UDP still has to leave by `eth0` (route to the endpoint via the original gateway, added before the default is replaced). Separately, replies to web UI clients that are not on the sidecar's own subnet would follow the default route into the tunnel. T7 as specified tests a client on the same network and would pass anyway. Likely fix: a policy rule so replies from the `eth0` address leave by `eth0`. Additive test: a client reaching 9091 through the published port from another network. (wave 8: wired; T12 is the additive test)
- **G9, IPv6.** The sysctl disables it and the `inet` table drops it; keep both.
- **G10, harness honesty.** A harness that cannot fail proves nothing. The leaky control (task 1.7) is not optional.

## 11. Rules for all waves

- Tasks are sized for the weakest WORKER: one module, explicit files, a check that is a command with an expected output.
- A report without evidence is rejected.
- Nothing in `tests/harness/**` is ever copied into the product image.
- No agent edits `docs/plan/SPEC.md`.
- Hard stops and soft blocks: index, section 5.
