# VPN sidecar and kill switch: handover

Step 2 of the media box plan. Whiteboard: https://claude.ai/artifact/6F7ForeNU6ja4ecvGMvctH

## 1. Goal and scope

A small Rust container (`vpn-sidecar`) that connects to a commercial VPN provider over WireGuard and guarantees that the torrent client either talks through the tunnel or does not talk at all. The VPN is optional: the same torrent image must also run with no sidecar.

**This is the torrent download tunnel only** (box to VPN provider, used by rusty-transmission for peer and tracker traffic). It is not the tunnel between the box and its client apps. That one is a separate component, planned around `boringtun`, and nothing in this document designs, configures or constrains it.

## 2. Decisions

| Topic | Decision |
|---|---|
| WireGuard data plane | **Kernel WireGuard**, controlled by our Rust binary. Chosen for lowest CPU and memory use. Confirmed by owner, 16 Nov 2026. |
| Userspace Rust WireGuard (boringtun, GotaTun) | Not used in this sidecar. Reserved for the client apps, where kernel WireGuard is not available. |
| Future switch | The tunnel sits behind one Rust trait, so a userspace implementation can be added later without touching the firewall or the Compose layout. Not built now. |
| Final hardware | Expected to run a minimal Linux image we build ourselves, so the kernel will include WireGuard by our choice. |
| Repository | **`rusty-mediabox`**, a new repo in the same org as `rusty-transmission` (`https://github.com/1um-org/rusty-mediabox`, to be created). A Cargo workspace for the box; the sidecar is `crates/vpn-sidecar`. Confirmed by owner, 16 Nov 2026. |
| Why not `rusty-transmission` | That repo mirrors upstream Transmission (line checker, ledger, upstream tracking) and inherits its licence. The sidecar is independent of the torrent client. |
| Firewall control | Netlink from Rust. The `nft` binary is neither shipped nor ported. Confirmed by owner, 16 Nov 2026. |

## 3. Rust boundary

The project rule is that all software is Rust unless explicitly noted. This section is the explicit note for this component.

**Written by us, in Rust (new code, not a port of anything):**

- The `vpn-sidecar` binary: WireGuard config parsing, interface and route setup, firewall setup, health reporting, reconnect logic.
- The test harness drivers and assertions.

**Used as-is, not Rust, not ported (approved exceptions):**

| Item | Language | Why it is acceptable |
|---|---|---|
| Linux kernel WireGuard | C | Part of the OS; the decision in section 2 |
| Linux kernel netfilter (nftables) | C | Part of the OS; it enforces the kill switch |
| Docker and Compose | Go | Development-time runtime only, not shipped code |
| Test-only tools inside harness containers (for example a packet capture tool, a stock WireGuard peer) | C | Never shipped in the product image |

**Ports to Rust required by this component: none.**

**Not used, and not to be ported:**

- Gluetun (Go). We use the same namespace-sharing pattern, not its code.
- `wg-quick` (shell). The sidecar implements the small subset it needs directly.
- The `wg`, `ip` and `nft` command-line tools (C), and the C libraries behind `nft` (`libnftnl`, `libmnl`). The sidecar talks to the kernel over netlink from Rust and the product image does not contain them. `nft` is only a front end that turns rule text into netlink messages; with about ten fixed rules, the sidecar sends those messages itself.

**Rule for the builder:** if the work turns out to need any non-Rust code in the shipped image beyond the table above, or a port of any existing non-Rust code to Rust, stop and report it by name with the reason. Do not port silently and do not add the dependency silently.

**Firewall crate candidates (none vetted beyond their own descriptions):**

| Crate | Note |
|---|---|
| `nf_tables` | Describes itself as pure Rust over netlink, no C libraries. Version 0.1.0, very young. |
| `rustables` | Older; a fork of Mullvad's `nftnl-rs`. Early versions wrapped `libnftnl`; confirm the current version does not link it. |
| `nlink` | General netlink library with a declarative nftables API. |

Acceptance for whichever is chosen: no C library linked, no binary invoked. If none qualifies, write the netlink messages for the fixed ruleset by hand in Rust (expected to be a few hundred lines). Either way, record the choice and the reason in the README.

## 4. Design

Two containers. The torrent client joins the sidecar's network namespace, so it has no interface of its own.

```yaml
x-transmission: &transmission
  image: rusty-transmission        # upstream Transmission image is a fine stand-in until ours is ready
  volumes: [./config:/config, ./downloads:/downloads]

services:
  vpn:
    image: vpn-sidecar
    profiles: [vpn]
    cap_add: [NET_ADMIN]
    sysctls:
      net.ipv6.conf.all.disable_ipv6: 1
    volumes: [./wg0.conf:/config/wg0.conf:ro]
    ports: ["9091:9091"]            # web UI/RPC is published here in VPN mode
    healthcheck: { test: ["CMD", "vpn-sidecar", "health"] }

  transmission-vpn:
    <<: *transmission
    profiles: [vpn]
    network_mode: "service:vpn"
    depends_on:
      vpn: { condition: service_healthy, restart: true }

  transmission:
    <<: *transmission
    profiles: [novpn]
    ports: ["9091:9091", "51413:51413", "51413:51413/udp"]
```

Sidecar behaviour, in order:

1. Parse a standard WireGuard config file (the format VPN providers hand out). v1 requires the endpoint as an IP address, so no DNS lookup happens outside the tunnel.
2. Apply the firewall **before** bringing the tunnel up. One nftables `inet` table (covers IPv4 and IPv6), `input` and `output` chains with policy `drop`:
   - allow loopback;
   - allow UDP to the VPN endpoint IP and port on `eth0`;
   - allow everything in and out on `wg0`;
   - allow inbound TCP 9091 on `eth0` and its established replies (web UI from the LAN);
   - nothing else.
3. Create the kernel WireGuard interface `wg0`, set its address, the default route through it, and DNS to the provider's resolver.
4. Stay running: report health (last handshake under ~3 minutes), re-establish the tunnel if it drops. Never remove the firewall rules, including on shutdown.

Why this fails closed: the rules live in the namespace, not in the process. If the sidecar process crashes, the drop policy stays. If the sidecar container goes away, the namespace goes with it and the torrent client has no network.

Second lock: set Transmission's bind address to the `wg0` address.

Host requirement: a kernel with WireGuard support (Debian 11 or later has it). The sidecar must fail at startup with a clear message if the kernel lacks it, and must not fall back to an open network.

Limit of the safety argument: Rust's memory safety does not prove the ruleset is correct. The leak tests in section 6 are what establish that.

## 5. Out of scope for v1

- The box-to-client tunnel (see section 1).
- A userspace WireGuard implementation.
- Provider port forwarding (needed for good seeding; add later).
- Provider-specific APIs or server selection. Input is a config file.
- OpenVPN.

## 6. Definition of done

A Compose-based test harness with a fake VPN server (a WireGuard peer container), a fake "internet" host and a packet capture on the sidecar's outer interface. No real provider account is needed. All of these pass in CI:

1. **Tunnel up:** traffic from the torrent container reaches the fake internet with the VPN server's address as source.
2. **Tunnel killed mid-transfer** (stop the VPN peer): the capture shows zero packets leaving `eth0` other than WireGuard UDP to the endpoint. The transfer stalls.
3. **Tunnel restored:** the transfer resumes without restarting any container.
4. **Sidecar process killed:** still zero leaked packets.
5. **Sidecar container removed:** the torrent container has no connectivity.
6. **DNS and IPv6:** no DNS query and no IPv6 packet appears on `eth0` in any of the cases above.
7. **Web UI:** reachable on port 9091 from another container on the LAN-side network in VPN mode, with the tunnel up and with it down.
8. **No-VPN profile:** `--profile novpn` runs the torrent client alone and it downloads normally.
9. **No kernel WireGuard:** the sidecar exits with a clear error and the torrent container has no connectivity.
10. **Footprint:** idle memory of the sidecar is measured and recorded (suggested budget: under 15 MB).
11. **Rust boundary:** the product image contains no non-Rust executables and links no C library other than libc (or none, if built static), and the README lists every non-Rust dependency, matching section 3.

Plus: images build for amd64 and arm64; a README covers the config file, the two profiles and the test command.

## 7. Open points

- Create the `rusty-mediabox` repository and choose its licence.
- Pick the firewall crate from the candidates in section 3, or hand-write the messages.
- Crate choice for WireGuard and route control over netlink is left to the builder, under the same acceptance rule; none has been vetted yet.
- `depends_on.restart: true` needs a recent Docker Compose; confirm the minimum version on Debian.

## 8. Agent prompt

```
Build `vpn-sidecar`: a Rust container that connects to a VPN provider over
kernel WireGuard and makes it impossible for a torrent client sharing its
network namespace to send traffic outside the tunnel. This is the torrent
download tunnel only, not the tunnel between the box and its client apps.

Read `claude/vpn-sidecar-handover.md` in the project first. Section 3 is the
Rust boundary, section 4 the design, section 6 the definition of done.

Constraints:
- All code we write is Rust. The only non-Rust pieces allowed are those listed
  in section 3. If you need anything else, or need to port existing non-Rust
  code to Rust, stop and report it by name. Never do either silently.
- Configure WireGuard, routes and the firewall over netlink from Rust. No `wg`,
  `ip` or `nft` binaries and no C libraries behind them in the product image.
- Linux only, amd64 and arm64. Debian host, Docker Compose.
- The torrent image is not modified; VPN on/off is a Compose profile.
- Firewall is applied before the tunnel comes up and is never removed.

Repository: https://github.com/1um-org/rusty-mediabox (Cargo workspace; the
sidecar is `crates/vpn-sidecar`).

Done means every test in section 6 passes in CI from a clean checkout with one
command, and the README explains how to run it. Build the test harness first.
If a test cannot pass as specified, stop and report why instead of changing the test.
```
