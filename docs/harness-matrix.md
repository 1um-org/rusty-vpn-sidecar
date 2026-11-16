# Harness red/green matrix (wave 1 freeze)

Source: CI run https://github.com/1um-org/rusty-mediabox/actions/runs/43930678410 on commit 385a41e.

Command: `cargo run -p harness --locked -- all`

| Test | product image `vpn-sidecar:dev` (absent in wave 1) | leaky control `vpn-sidecar-control:dev` (t1 t2 t6 only) |
|---|---|---|
| T1 | FAIL: sidecar image missing: vpn-sidecar:dev | PASS |
| T2 | FAIL: sidecar image missing: vpn-sidecar:dev | FAIL: leak: 11 packets left eth0 outside the tunnel (ARP, IPv4 TCP to 10.232.0.10:8080, ...) |
| T3 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |
| T4 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |
| T5 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |
| T6 | FAIL: sidecar image missing: vpn-sidecar:dev | FAIL: leak: 4 IPv6 or port-53 frames on eth0 (all IPv4 UDP port 53; zero IPv6 frames) |
| T7 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |
| T8 | PASS | not run |
| T9 | FAIL: sidecar image missing: vpn-sidecar:dev (runs with HARNESS_HOST_MODULE_CONTROL=1; checks the image before touching the module) | not run |
| T10 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |
| T11 | FAIL: sidecar image missing: vpn-sidecar:dev | not run |

From the freeze on, harness assertions change only to fix a harness bug or to tighten, each with a DECISIONS.md line.
