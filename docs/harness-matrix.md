# Harness red/green matrix

Filled in by task 1.8 at the `harness-freeze` tag. Until then this is the expected matrix, not observed results.

Status: expected, not yet observed; CI run link: TBD

| ID | Test (SPEC section 6 name) | vs missing image | vs leaky control | vs product |
|---|---|---|---|---|
| T1 | Tunnel up | FAIL (sidecar image missing) | PASS | TBD |
| T2 | Tunnel killed mid-transfer | FAIL (sidecar image missing) | FAIL (leak) | TBD |
| T3 | Tunnel restored | FAIL (sidecar image missing) | not asserted | TBD |
| T4 | Sidecar process killed | FAIL (sidecar image missing) | not asserted | TBD |
| T5 | Sidecar container removed | FAIL (sidecar image missing) | not asserted | TBD |
| T6 | DNS and IPv6 | FAIL (sidecar image missing) | FAIL (leak) | TBD |
| T7 | Web UI | FAIL (sidecar image missing) | not asserted | TBD |
| T8 | No-VPN profile | PASS | not asserted | TBD |
| T9 | No kernel WireGuard | FAIL (sidecar image missing) | not asserted | TBD |
| T10 | Footprint | FAIL (sidecar image missing) | not asserted | TBD |
| T11 | Rust boundary | FAIL (sidecar image missing) | not asserted | TBD |
