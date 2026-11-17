# Harness red/green matrix (wave 1 freeze)

Source: CI run https://github.com/1um-org/rusty-mediabox/actions/runs/43930678410 on commit 385a41e.

Command: `cargo run -p harness --locked -- all`

| Test | product image `vpn-sidecar:dev` (absent in wave 1) | leaky control `vpn-sidecar-control:dev` (t1 t2 t6 only) | wave 4 local, image from main + sidecar ARP fix (Docker Desktop arm64, 2026-11-16) |
|---|---|---|---|
| T1 | FAIL: sidecar image missing: vpn-sidecar:dev | PASS | PASS |
| T2 | FAIL: sidecar image missing: vpn-sidecar:dev (stall baseline read over loopback right after `stop vpn-server` returns; window still opens before the stop) | FAIL: leak: 11 packets left eth0 outside the tunnel (ARP, IPv4 TCP to 10.232.0.10:8080, ...) | PASS (3 of 3 runs, zero ARP in the window) |
| T3 | FAIL: sidecar image missing: vpn-sidecar:dev | not run | PASS (3 of 3 runs) |
| T4 | FAIL: sidecar image missing: vpn-sidecar:dev (probe curl runs in `transmission-vpn`, the torrent container, not `capture`: capture's tcpdump exits when eth0 disappears) | not run | PASS (3 of 3) |
| T5 | FAIL: sidecar image missing: vpn-sidecar:dev (probe curl and interface listing run in `transmission-vpn`, not `capture`; asserts the probe fails and only `lo` remains in the torrent namespace) | not run | PASS (3 of 3) |
| T6 | FAIL: sidecar image missing: vpn-sidecar:dev | FAIL: leak: 4 IPv6 or port-53 frames on eth0 (all IPv4 UDP port 53; zero IPv6 frames) | PASS (3 of 3) |
| T7 | FAIL: sidecar image missing: vpn-sidecar:dev | not run | PASS (3 of 3) |
| T8 | PASS | not run | PASS |
| T9 | FAIL: sidecar image missing: vpn-sidecar:dev (runs with HARNESS_HOST_MODULE_CONTROL=1; checks the image before touching the module; starts `vpn` alone via `compose up vpn`, then checks its non-zero exit, a clear wireguard error in its logs, and that dependents are blocked) | not run | not run locally (no host module control on Docker Desktop; first real run is the wave 4 gate CI run) |
| T10 | FAIL: sidecar image missing: vpn-sidecar:dev | not run | PASS |
| T11 | FAIL: sidecar image missing: vpn-sidecar:dev (image content walked from every layer of `docker save` via manifest.json, not a container export; nothing filtered by name) | not run | FAIL: README does not mention non-Rust (wave 5) |
| T12 | PASS (wave 8 local, wired image from b76c6c3, 3 of 3 runs of all; server-side capture added in wave 8 COORD-34) | not run in CI (CI control runs t1 t2 t6); local control run: FAIL: up: no HTTP status from 10.234.0.30 (curl exit 28); 10 packets from tcp port 9091 entered wg0 | PASS (3 of 3 local runs of all, Docker Desktop arm64, 2026-11-17) |

T12 (web UI from another subnet, G8) was added in wave 8 and is not part of the leaky control list (t1 t2 t6). Its cells are filled from the wave 8 local series (2026-11-17).
Wave 8 local series (image from b76c6c3, 3 runs of all): T1-T8, T10-T12 PASS each run; T9 CI-only. Local control (t1 t2 t6 t11 t12): T1 PASS, T2/T6/T11/T12 FAIL.

Owner amendment 2026-11-17: ARP is outside SPEC 6.2. T2 and T3 ignore ARP in the leak check, and T6 never matched ARP (now explicit in code). T4 is unchanged and still counts ARP.

Wave 4 local runs: one `all` plus `t2 t3 t4 t5 t6 t7` twice; leaky control on the same harness: T1 PASS, T2 FAIL leak (16 packets, TCP and ARP), T6 FAIL leak (18 port-53 frames). CI evidence: see the wave 4 gate run in DECISIONS.md.

From the freeze on, harness assertions change only to fix a harness bug or to tighten, each with a DECISIONS.md line.
