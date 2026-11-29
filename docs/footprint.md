# Footprint

- Date: 2026-11-29 (local)
- Branch & Commit: `hardening-pia-refactor` at `3a0decf` (post-Wave 5B `Cargo.lock`, dependency audit, formatting, and multi-arch rebuild)
- Host: macOS OrbStack Docker (Linux VM)
- Method: harness `T10` (`docker stats --no-stream` memory usage of idle `vpn-sidecar:dev` after 30 s) and multi-arch `docker buildx build` + `docker inspect` / `docker cp`

## Measured Idle RAM (`T10`)

- `tests/harness/.run/t10/footprint.txt`: `vpn idle memory: 4.633MiB / 7.818GiB (4858053 bytes)`
- Measured usage: `4.633 MiB` (`4,858,053` bytes, `~4.86 MB`)
- Budget: `15 MB` (`15 MiB` / `15,728,640` bytes) suggested — strictly under budget (`0` warnings)

## Multi-Arch Static `FROM scratch` Image & Binary Sizes

| Architecture | Image tag | `FROM scratch` image size | Binary ELF type (`usr/local/bin/vpn-sidecar`) | Binary byte size |
|---|---|---|---|---|
| `linux/amd64` | `vpn-sidecar:dev-amd64` | `6.97MB` (`6,971,296` bytes) | `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, not stripped` | `6,971,296` bytes |
| `linux/arm64` | `vpn-sidecar:dev-arm64` | `6.97MB` (`6,974,400` bytes) | `ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked, not stripped` | `6,974,400` bytes |

Both architectures pass `ci-check image`, `ci-check elf`, and `SIDECAR_IMAGE=<tag> cargo run -p harness --locked -- t11`.
