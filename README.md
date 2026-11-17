# rusty-vpn-sidecar

`vpn-sidecar` is a small Rust container that connects the torrent client to a VPN provider over kernel WireGuard. The torrent client shares the sidecar's network namespace, so it cannot send traffic outside the tunnel. If the tunnel is down, it has no network at all (kill switch).

## What it is and is not

- It is the **torrent download tunnel only**: the box to the VPN provider, used for peer and tracker traffic.
- It is **not** the tunnel between the box and its client apps. That is a separate component and is not designed or configured here.

Status: wave 5 (boundary, footprint, README); see docs/plan/WAVES.md.

## Running it

The target is a Debian host with Docker Compose. The Compose stack (`compose.yaml`) lives in the integration repo https://github.com/1um-org/rusty-mediabox: steps 1 and 3 run there, step 2 runs here.

1. Put the VPN provider's WireGuard config at `./wg0.conf`. Compose mounts it read-only at `/config/wg0.conf`.

   The accepted format is the standard one providers hand out:

   ```ini
   [Interface]
   PrivateKey = <base64 private key>
   Address = 10.233.0.2/32
   DNS = 10.232.0.10

   [Peer]
   PublicKey = <base64 public key>
   Endpoint = 10.231.0.2:51820
   AllowedIPs = 0.0.0.0/0
   PersistentKeepalive = 25
   ```

   Rules:
   - `[Interface]` needs `PrivateKey`, `Address` and `DNS`.
   - Exactly one `[Peer]`, with `PublicKey`, `Endpoint` and `AllowedIPs`.
   - `Endpoint` must be an IP address and port (`IP:port`), not a hostname.
   - Unknown keys or sections are errors. The sidecar then exits and nothing is opened.

2. Build the sidecar image:

   ```sh
   docker build -f docker/Dockerfile -t vpn-sidecar .
   ```

3. Start with the VPN on:

   ```sh
   docker compose --profile vpn up -d
   ```

   The sidecar is healthy only after a WireGuard handshake with the provider, so with an unreachable endpoint `vpn` stays unhealthy and the torrent container does not start.

   Or start with the VPN off (no sidecar, the torrent client alone):

   ```sh
   docker compose --profile novpn up -d
   ```

- The torrent image is used unmodified. The stand-in is `lscr.io/linuxserver/transmission:4.0.6`, set by `TORRENT_IMAGE`, until `rusty-transmission` is ready.
- The web UI is on port 9091.
- Transmission bind addresses: with Transmission stopped, set `"bind-address-ipv4"` in `./config/settings.json` to the `Address` from `wg0.conf` without the `/32` (for example `10.233.0.2`), so peers bind to the tunnel. Leave `"rpc-bind-address"` at `0.0.0.0`; it must not be the wg0 address. The harness does this with a mounted settings file: `tests/harness/transmission/settings.json` is mounted at `/defaults/settings.json`. The Transmission image is not modified.
- Web UI from other networks: at startup, after the firewall and before the default route moves to wg0, the sidecar adds a policy rule `from <eth0 address>/32 lookup 51821` (priority 100) and table 51821 (the eth0 subnet, and a default via the original Docker gateway on eth0). Replies to web UI clients on other networks therefore leave by eth0, never wg0. The firewall is unchanged, and the rule and table stay through reconnects. Test 12 checks this with a client behind a router.
- Minimum Docker Compose version: 2.17.0.

## Tests

The test harness runs 12 tests (T1-T12) with one command from a clean checkout:

```sh
docker build -f docker/Dockerfile -t vpn-sidecar:dev .
cargo run -p harness --locked -- all
```

- `SIDECAR_IMAGE` selects the sidecar image under test (default `vpn-sidecar:dev`).
- Single tests: `cargo run -p harness --locked -- t1 t2 t12` (any of T1 to T12; `list` prints them all).
- T12: the Transmission web UI (port 9091) is reachable from a client on another subnet through a router, with the tunnel up and down, and the fake VPN server sees no packets from port 9091.
- Output: one line per test, `T<n> PASS` or `T<n> FAIL: <reason>`.
- Measured idle memory: see [docs/footprint.md](docs/footprint.md).

Prerequisites:
- A Debian host (Linux) with a loadable `wireguard` kernel module.
- Docker and Docker Compose 2.17.0 or newer.
- A Rust toolchain.
- `sudo` for T9 (see side effects below).
- `HARNESS_HOST_MODULE_CONTROL=1` for T9. Without it T9 fails. It is never skipped.

Privileged module tests (each runs in a privileged test container):

```sh
cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall
```

GitHub Actions (CI only) runs the workflow on pushes to `main` and on manual dispatch only. T9 runs for real only there, because it needs a disposable runner.

## Side effects on the host

- **sudo**: T9 runs `sudo modprobe`, `sudo tee` and `sudo rm` on the host (as root) to unload, block and restore the `wireguard` module. Other tests do not use `sudo`.
- **netprep** (run by the harness) disables IPv6 on the bridges `rmbx-lan` and `rmbx-inet` and on the host `default` interface. It lasts until reboot.
- **T9** (only with `HARNESS_HOST_MODULE_CONTROL=1`) unloads the `wireguard` kernel module, blocks it through `modprobe.d`, and then restores it. Use this only on disposable CI runners, not developer hosts.

## Non-Rust dependencies

The project rule is that all code is Rust. SPEC section 3 lists the approved exceptions. Each non-Rust item below is used as-is and is not ported.

| Item | Language | Where | Why allowed (SPEC section 3) |
|---|---|---|---|
| Linux kernel WireGuard | C | Host kernel, runtime | Part of the OS; the kernel WireGuard decision (section 2) |
| Linux kernel netfilter (nftables) | C | Host kernel, runtime | Part of the OS; it enforces the kill switch |
| Docker and Docker Compose | Go | Development and runtime, not shipped | Development-time runtime only, not shipped code |
| musl libc | C | Statically linked into the binary by the Rust musl target | The libc allowed by SPEC test 11 |
| libclang | C++ | Build time only, not shipped (bindgen, run by the `rustables` build script) | Build-time tool; not linked into the product |
| Linux kernel headers (`linux-libc-dev-*-cross`) | C | Build time only, not shipped | Build-time headers for bindgen |
| rust-lld | C++ (LLVM) | Build time only, not shipped (linker) | Build-time linker; not shipped |
| `rust:1-bookworm` builder image (Debian userland, apt, `/bin/sh` for the Dockerfile `RUN` steps) | C and others | Build time only, not shipped | Build-time base; not in the product image |
| alpine base images, tcpdump, curl, bind-tools, iproute2, iputils, wireguard-tools, iptables | C | Harness containers (vpn-server, capture, lan-client, router, control) | Test-only tools, never in the product image |
| nftables, iputils-ping, libclang | C | priv-runner test image | Test-only tools, never in the product image |
| `lscr.io/linuxserver/transmission` | C | Torrent stand-in container | Upstream image, unmodified; not our code |

The product image is `FROM scratch` with one static Rust binary. It contains no `wg`, `ip` or `nft` binaries and no `libnftnl` or `libmnl`. Ports to Rust required by this component: none.

## Crate choices

- **rustables 0.9** (pinned `=0.9.0`) for nftables over netlink. It links no C library and runs no binary; its build script runs bindgen (libclang) at build time only, to read kernel header constants. `nf_tables` 0.1.0 was rejected because it has no `ct` expression.
- **rtnetlink 0.24** for links, addresses and routes, and **wireguard-uapi 3** for the WireGuard device, both over netlink.
- **tokio** with the `current_thread` runtime (`#[tokio::main(flavor = "current_thread")]`).

## Known limits

- `depends_on` with `restart: true` does not reattach the torrent container after the sidecar is recreated. Recreate the torrent container too: `docker compose --profile vpn up -d --force-recreate`.
- Owner amendment: ARP is outside SPEC 6.2. T2 and T3 ignore ARP in their leak check, T6 never matched ARP, and T4 still counts every non-WireGuard frame, ARP included. The sidecar keeps the next hop to the endpoint fresh over netlink (re-added while the tunnel is fresh, `eth0` ARP base reachable time 3600 s). The kernel still answers ARP requests on the local link. The single `inet` firewall table cannot filter ARP, by design.
- IPv6 is disabled.

## Plan

- [docs/plan/SPEC.md](docs/plan/SPEC.md): specification and definition of done
- [docs/plan/WAVES.md](docs/plan/WAVES.md): waves and tasks
