# rusty-mediabox

`vpn-sidecar` is a Rust container that connects to a VPN provider over kernel WireGuard, so a torrent client sharing its network namespace cannot send traffic outside the tunnel. It covers the torrent download tunnel only.

Status: under construction, wave 1: test harness.

## Running the tests

Run the whole suite with one command:

```sh
cargo run -p harness --locked -- all
```

Requirements: Docker with Compose v2.17.0 or newer.

Set `SIDECAR_IMAGE` to choose the sidecar image under test (default `vpn-sidecar:dev`).

> **Warning:** T9 changes host kernel module state (it unloads and blocks the `wireguard` module). It only runs when `HARNESS_HOST_MODULE_CONTROL=1` is set explicitly. This is intended for disposable CI runners, not developer hosts.

## Plan

- [docs/plan/SPEC.md](docs/plan/SPEC.md): specification and definition of done
- [docs/plan/WAVES.md](docs/plan/WAVES.md): waves and tasks

## License

No license has been chosen yet.
