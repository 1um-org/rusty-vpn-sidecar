# Done audit (wave 6)

Verdict: DONE. Verified HEAD c2ed0ed. CI run https://github.com/1um-org/rusty-mediabox/actions/runs/43982158312 (workflow_dispatch, conclusion success).

## CI run

| Job | Conclusion | Evidence |
|---|---|---|
| build-test | success | clippy `-D warnings` on the workspace plus control and internet; build; test |
| priv-tests | success | `cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall` |
| harness | success | `cargo run -p harness --locked -- all`; T1..T11 PASS (log 23:49:24 to 23:58:32); "Wave expectation check passed (harness exit code 0)" |
| leaky-control | success | control: T1 PASS, T2 FAIL leak (ARP + TCP), T6 FAIL leak (port 53); "Leaky control check passed" |
| image (amd64) | success | "ELF 64-bit LSB pie executable, x86-64, static-pie linked"; "Image assertions passed" |
| image (arm64) | success | "ELF 64-bit LSB executable, ARM aarch64, statically linked"; "Image assertions passed" |

- EXPECT_PASS="T1 T2 T3 T4 T5 T6 T7 T8 T9 T10 T11" and EXPECT_MISSING_IMAGE="" (no expected-fail list).
- No `continue-on-error` and no `|| true` in ci.yml. "Run all tests" and "Run control tests" use `set +e ... exit 0`, but the next step enforces the result: ci-check expect needs exactly one line per T1..T11, `T<n> PASS` exact, and exit 0 when all 11 are listed (crates/ci-check/src/lib.rs:37-76). A missing exit-code file makes ci-check exit 2.
- ci-check unit tests: missing PASS line lib.rs:243, duplicate lib.rs:254, wrong reason lib.rs:263, non-zero exit lib.rs:273, control lib.rs:283-297. Gap: no test for a T<n> with zero lines or for an empty EXPECT_PASS. The code handles zero lines ("found 0", lib.rs:55-66).
- T10 in CI: vpn idle memory 1.023 MiB (budget 15 MiB).

## Per test: spec line, asserting code, CI evidence

| Test | Assertion (file:line) | Covers the spec line? | CI (run 43982158312, harness log) |
|---|---|---|---|
| 1 Tunnel up: source is the VPN server address | t1.rs:17 echo must see 10.232.0.2; tracker announce | yes | T1 PASS 23:49:24 |
| 2 Peer stopped: zero non-WG packets on eth0; stalls | window.rs:26-34 tunnel_leaks (any ethertype incl. ARP); window.rs:72 stall < 1 MiB | yes | T2 PASS 23:50:45 |
| 3 Restored without container restart | t3.rs:19-41 +2 MiB within 120 s; StartedAt/RestartCount of vpn and transmission-vpn unchanged | yes | T3 PASS 23:52:26 |
| 4 Process killed: zero leaked packets | t4.rs:66-71 tunnel_leaks after kill, TERM and KILL; probe from torrent container | yes | T4 PASS 23:54:22 |
| 5 Container removed: torrent container has no connectivity | t5.rs:24-38 probe fails and only `lo` remains | yes | T5 PASS 23:55:00 |
| 6 No DNS / IPv6 on eth0 in any case | t6.rs:28-40 dns_ipv6_leaks in the up, peer-stopped, restarted and TERM-killed cases; G1 check | yes, with one note: T6 has no KILL case or removal case. Outbound DNS/IPv6 in those cases is still caught by T4's any-frame leak check, and after a removal there is no eth0. | T6 PASS 23:56:05 |
| 7 Web UI on 9091 from LAN, tunnel up and down | t7.rs:25-35 at up, +10 s and +40 s after stop | yes (same-subnet client; see G8 below) | T7 PASS 23:57:10 |
| 8 novpn downloads normally | t8.rs:19 percentDone 1.0 within 300 s | yes | T8 PASS 23:57:36 |
| 9 No kernel WG: clear error, no connectivity | t9.rs:45,56,60,67-77 | yes. Dependents are probed from `capture`, which shares the same namespace as transmission-vpn; `up` failing also counts. | T9 PASS 23:57:44 (module really blocked on the runner) |
| 10 Footprint measured and recorded | t10.rs:26-36 | yes | T10 PASS; 1.023 MiB |
| 11 Rust boundary | boundary.rs check_image + check_elf; check_readme (t11.rs:12-21) | Partly. The image part is fully covered. "README lists every non-Rust dependency, matching section 3" is only a keyword check in the harness (frozen as is). I checked it by hand: README.md:98-116 (after the COORD-24 README fixes) lists the section 3 items and more. | T11 PASS 23:58:32 |
| Plus: amd64 and arm64 images | ci.yml image matrix + ci-check image | yes | both image jobs success |
| Plus: README covers config, profiles, test command | not asserted by the harness; checked by hand: README:12-35 config, :43-55 profiles, :63-67 test command | yes | n/a |

No SPEC section 6 requirement is left without coverage. The weak points are the README "matching section 3" check (keyword-only) and the T6 cases, both noted above.

## Freeze audit

Command: `git diff harness-freeze..HEAD -- tests/harness crates/harness`

There are 9 files and about 24 hunks. Each change has a DECISIONS.md line (148, 149, 150, 157, 159/161, 165, 169). No hunk weakens a test.

| Hunk group | Class | Verdict and reason |
|---|---|---|
| crates/harness/Cargo.toml (flate2, ruzstd) | setup | Pure-Rust decoders for T11. |
| docker.rs:144-167 Compose::up retry | driving | Retries only when the output contains the registry rate-limit strings, at most 4 attempts. The final `up` must succeed, and any other error is returned unchanged. Not weaker. |
| rpc.rs (`via`, `Rpc::loopback`, HttpResponse alias, unit test) | refactor/setup | No assertion is involved. |
| tests/window.rs:52-62 T2/T3 stall baseline | measurement, **doubtful but accepted** | The baseline have0 is now read after `stop vpn-server` returns, over loopback from `capture`. Before, it was read before the 2 s sleep and the stop. Against the frozen code this is numerically looser, because in-tunnel progress before the peer was gone is no longer counted. Against SPEC 6.2 ("the transfer stalls" once the peer is stopped) it measures the stated property more exactly. The leak window still opens before the stop (`start` index is read before the stop). The probes at +15/+25 s, the 1 MiB limit and the leak check are unchanged. Loopback RPC emits no eth0 frame. Owner ruling DECISIONS:159. In CI, have0=3407872 for both T2 and T3. |
| t4.rs:12,50 and t5.rs:8,24,32 probes moved from `capture` to `transmission-vpn` | **tightening** | The frozen probe ran in `capture`, which exits when eth0 disappears. That made the exec fail, and a failed exec counted as a failed probe, so the frozen check passed vacuously. SPEC 6.4/6.5 name the torrent container. T5 also lists /sys/class/net in the torrent container, and that must succeed (`?`, t5.rs:32), so T5 cannot pass vacuously. T4 can still log "probe exec failed, counted as failed probe" (t4.rs:58), which is the same behaviour as frozen. |
| t9.rs:47-50 `up("vpn", ["internet","vpn"])` | driving | Frozen `&[]` brought up the whole profile (it never reached the assertions). Assertions unchanged: blocked link add (t9.rs:45), non-zero exit (:56), log mentions wireguard (:60), dependents blocked (:67-77). |
| boundary.rs T11 walker (docker save, every layer, gzip/zstd, decode failure is an error, 3 new unit tests) | measurement, stricter | It covers every layer, files deleted in later layers included, and filters nothing by name. Docker's runtime placeholder files are not image content, so they are no longer seen (they came from the container export). Matches SPEC 6.11 "the product image contains". check_elf is unchanged. |
| tests/harness/DESIGN.md (3 hunks) | doc | Matches the code. "no RPC inside the window" became "no RPC over eth0 inside the window", which matches the loopback baseline. |

ARP: still counted as a leak (crates/harness/src/pcap.rs:186-205, unchanged since freeze; unit test pcap.rs:341). The COORD-2 exclusion was reverted (DECISIONS:103). The leaky control in CI shows an ARP frame counted. (2026-11-17: ARP ruled outside 6.2 for T2/T3/T6, owner amendment)

Count by class: setup/driving/refactor/doc 12; measurement 7 (1 doubtful-accepted: window.rs stall baseline); tightening 5; weakening 0.

## Constraints

- No process spawning in crates/vpn-sidecar/src: no Command::new or std::process::Command. The only spawns are tokio::spawn of netlink connections (startup.rs:119, run.rs:50, tunnel/kernel.rs:59). std::process::exit appears only in main.rs.
- Firewall before tunnel: startup.rs:29-75 runs drop-all inet table (:34) -> config parse (:45) -> endpoint ruleset (:50, atomic replace) -> wg0 link add (:55) -> routes (:60). Reconnect (run.rs:94-96) only re-applies the WireGuard device config on the existing wg0 and never touches the firewall or the link.
- Nothing deletes or loosens the table: firewall/mod.rs:47-50 does Add/Del/Add of the table in one atomic batch, so the table is never absent. Both chains use policy drop (:52-58). The signal handler (main.rs:55-70) deletes only the wg0 link (owner ruling DECISIONS:151) and exits 0. The firewall is untouched.
- Product image: docker/Dockerfile:44 `FROM scratch`, :46 a single COPY of the static musl binary, exec-form ENTRYPOINT and HEALTHCHECK (:50-51). CI confirms static linking on both arches.
- cargo tree (musl, both arches): no nftnl, mnl, libwg or openssl. netlink-sys and wireguard-uapi have no `links` key and no build script. clang-sys (links=clang) comes in only via bindgen as a build-dependency of rustables, so it is build-time only (DECISIONS:86).
- musl libc: SPEC 6.11 says "links no C library other than libc (or none, if built static)". musl statically linked is libc, so it is allowed. README.md:104 lists it.
- Torrent image is unmodified: compose.yaml:5 `${TORRENT_IMAGE:-lscr.io/linuxserver/transmission:4.0.6}`, with no build entry. Profiles vpn/novpn are present (compose.yaml:12,26,33). network_mode service:vpn and depends_on service_healthy with restart:true are set.
- Non-Rust files we wrote:
  - spikes/s2-wireguard/test.sh, spikes/arp-silence/entrypoint.sh, spikes/arp-silence/ruleset.nft: reported to the human (DECISIONS:128), still undecided. They are not product or test code. (removed 2026-11-17 per human decision; history keeps them)
  - docker/Dockerfile:23-28 `case "$TARGETARCH"`, plus the exit-code lines in ci.yml: OWNER ruling, build configuration (DECISIONS:132).
  - tests/harness/compose.yaml:33-36 netprep `sh -c` with three echo commands: COORD-6/COORD-2 rulings (DECISIONS:99, 110).
  - tests/harness/vpn-server/Dockerfile:4 `sh -c "wg-quick up ... && exec sleep infinity"`: wg-quick is a stock test-only tool (SPEC 3 row 4).
  - ci.yml "Inspect image" step (docker create/export/tar/cp/file, multi-line shell): stock commands that only collect the file list and `file` output; all assertions are in the Rust tool ci-check (`ci-check image`). Kept as CI configuration by COORD-24.
- README non-Rust list vs SPEC section 3: the README lists everything in section 3, plus build-time items that section 3 does not list (musl, libclang, kernel headers, rust-lld, the rust:1-bookworm builder) and priv-runner test-image tools. libclang has a ruling (DECISIONS:86). The others are build-time toolchain and are not shipped. README fixed by COORD-24: names bindgen run by rustables' build script (no rustables-sys), names Debian, lists sudo as a side effect.

## Open items for the owner

1. G8 reply-routing policy rule: built but not wired (BLOCK, DECISIONS:117). Web UI clients outside the sidecar's subnet would get their replies through the tunnel. T7 tests only a same-subnet client.
2. The spike shell and nft files (DECISIONS:128): keep or remove.
3. README non-Rust list includes build-time toolchain items that SPEC section 3 does not list (musl, kernel headers, rust-lld, builder image). Confirm they fall under build-time/not shipped.
4. T2/T3 stall baseline (owner ruling DECISIONS:159): numerically looser than the frozen code, but faithful to SPEC 6.2. Confirm.
5. LICENSE: none, as instructed (DECISIONS:84, 96).
