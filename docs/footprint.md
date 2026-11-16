# Footprint

- Date: 2026-11-16 (local)
- Host: macOS Docker Desktop (Linux VM), image built from e1decc9
- Method: harness T10 (`docker stats` memory usage of the idle sidecar)
- T10 vpn idle memory: 2.547MiB / 7.818GiB (2670723 bytes)
- Budget: 15 MB suggested. Measured 2.67 MB (2670723 bytes), which is under budget.
- CI value: 784KiB / 7.745GiB (802816 bytes, 0.80 MB), harness job of the wave 5 gate run on 7e9ba3d (ubuntu-latest amd64): https://github.com/1um-org/rusty-mediabox/actions/runs/43980078695
