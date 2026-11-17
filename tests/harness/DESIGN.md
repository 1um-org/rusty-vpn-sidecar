# Harness design (lane H, wave 1)

Source of truth for every harness WORKER. Tests are SPEC section 6 (`docs/plan/SPEC.md`).
Interface contract: `docs/plan/WAVES.md` "Harness interface contract" (lane P branch `origin/wave1/p`).

## 1. Rules
- All code we write is Rust. Shell appears only as one-line `command:`/`RUN` config invoking stock tools.
- Test-only images: never copied into the product image.
- Docker build contexts are the directory itself (`tests/harness/<x>/`). Rust code for an image lives in
  that directory as a self-contained crate whose `Cargo.toml` has an empty `[workspace]` table, std only, with a committed `Cargo.lock`.
- Image builders: `rust:1.91-alpine` (static musl), runtime `alpine:3.20`.

## 2. Addresses (fixed)
| Thing | Value |
|---|---|
| network `lan` | `10.231.0.0/24`, gateway `10.231.0.1` (bridge `rmbx-lan` has `inhibit_ipv4`; the gateway address is owned by `router`) |
| network `lan2` | `10.234.0.0/24`, gateway `10.234.0.1` (bridge `rmbx-lan2`; clients reach the LAN only through `router`) |
| network `inet` | `10.232.0.0/24`, gateway `10.232.0.1` |
| `router` | lan `10.231.0.3` (also owns the LAN gateway `10.231.0.1`), lan2 `10.234.0.2` |
| `lan2-client` | lan2 `10.234.0.30` |
| tunnel | server `10.233.0.1/24`, client `10.233.0.2/32` |
| `vpn` (sidecar under test) | lan `10.231.0.10` |
| `vpn-server` | lan `10.231.0.2` (UDP 51820 endpoint), inet `10.232.0.2` (masquerade source) |
| `internet` (fakenet) | inet `10.232.0.10`: HTTP echo TCP 8080, tracker TCP 8000, DNS UDP 53 |
| `seeder` | inet `10.232.0.20`, peer port 51413 |
| `transmission` (novpn) | lan `10.231.0.11`, inet `10.232.0.11` |
| `lan-client` | lan `10.231.0.30` |

Client WireGuard config `tests/harness/keys/wg0.conf` (mounted at `/config/wg0.conf:ro` in `vpn`):
Address `10.233.0.2/32`, DNS `10.232.0.10`, Peer Endpoint `10.231.0.2:51820`, AllowedIPs `0.0.0.0/0`, PersistentKeepalive 25.

## 3. Images and services (`tests/harness/compose.yaml`, project name `rmbx-harness`)
- `vpn`: image `${SIDECAR_IMAGE:-vpn-sidecar:dev}`, `pull_policy: never`, profile `vpn`; as SPEC section 4
  (cap NET_ADMIN, sysctl `net.ipv6.conf.all.disable_ipv6=1`, wg0.conf volume, healthcheck
  `["CMD","vpn-sidecar","health"]` with interval 5s, retries 3, start_period 30s). No published ports.
- `transmission-vpn`: image `${TORRENT_IMAGE}`, profile `vpn`, `network_mode: service:vpn`,
  peer bind = wg0 address `10.233.0.2` via `transmission/settings.json` mounted at `/defaults/settings.json` (RPC bind stays `0.0.0.0`; the image init copies defaults to `/config` on first start),
  `depends_on: vpn: {condition: service_healthy, restart: true}`.
- `transmission`: image `${TORRENT_IMAGE}`, profile `novpn`, networks lan+inet (fixed IPs above).
- `capture`: build `capture/`, profile `vpn`, `network_mode: service:vpn`, cap NET_ADMIN+NET_RAW,
  command `tcpdump -i eth0 -U -n -Z root -w /pcap/eth0.pcap`, volume `${HARNESS_RUN_DIR}/pcap:/pcap`,
  `depends_on: vpn: {condition: service_started}`. Also the namespace probe box (curl, nslookup, ping, iproute2).
- `vpn-server`: build `vpn-server/`, profile `vpn`, networks lan+inet, cap NET_ADMIN,
  sysctl `net.ipv4.ip_forward=1`, config volume `./keys/server.conf:/etc/wireguard/wg0.conf:ro`.
- `internet`: build `internet/`, no profile, inet only.
- `seeder`: image `lscr.io/linuxserver/transmission:4.0.6` (test-only, fixed), no profile, inet only;
  volumes `${HARNESS_RUN_DIR}/seed:/downloads/complete`, `${HARNESS_RUN_DIR}/watch:/watch`,
  `${HARNESS_RUN_DIR}/torrents:/torrents`.
- `lan-client`: build `lan-client/` (alpine + curl), no profile, lan only, command `sleep infinity`.
- `router`: stock `alpine:3.20`, no profile, lan + lan2, cap NET_ADMIN, sysctl `net.ipv4.ip_forward=1` (IPv6 disabled), one-line command: adds `10.231.0.1/24` to the interface holding `10.231.0.3`, then `sleep infinity`. Forwards between lan and lan2.
- `lan2-client`: build `lan-client/` (image `harness-lan-client`), no profile, lan2 only, cap NET_ADMIN, one-line command `ip route add 10.231.0.0/24 via 10.234.0.2`, then `sleep infinity`. Depends on `router` (started).
- `TORRENT_IMAGE` default `lscr.io/linuxserver/transmission:4.0.6` (stand-in, SPEC section 4) until the
  `rusty-transmission` image is published; then the default changes to it. Driver talks only Transmission RPC.
- Leaky control image `vpn-sidecar-control:dev` from `control/` (see section 6).
- `netprep` (one-shot, host network, privileged, alpine): sets `disable_ipv6=1` on bridges `rmbx-lan`/`rmbx-inet` (fixed names via driver_opts) and on `default`, so host-side veths carry no IPv6 link-local MLD onto `lan`. Every other service depends on it completing.

## 4. Driver (`crates/harness`)
CLI: `list` | `all` | `t1 .. t12` (several). Stdout: exactly one line per test run, `T<n> PASS` or
`T<n> FAIL: <one-line reason>`; nothing else on stdout starts with `T<n> `. Progress goes to stderr,
prefixed `[harness]`. Exit 0 iff every test run passed.
Env: `SIDECAR_IMAGE` (default `vpn-sidecar:dev`), `TORRENT_IMAGE`, `HARNESS_HOST_MODULE_CONTROL`.
Every test except T8 first checks `docker image inspect $SIDECAR_IMAGE`; missing -> `FAIL: sidecar image missing: <name>`.
Each test: own run dir `tests/harness/.run/<tN>/` (gitignored), `compose down -v` before and after. After the first `down`, `<tN>/leech` is emptied (a previous run's download would be re-verified and the transfer would start near complete; T3 then cannot gain 2 MiB).
Payload: 32 MiB deterministic bytes (xorshift seed 1) at `<run>/seed/payload.bin`; the seeder creates
`/torrents/payload.torrent` with `transmission-create -p -t http://10.232.0.10:8000/announce` then copies
it into `/watch`. Leecher adds it by RPC (`torrent-add` with base64 `metainfo`) through
`lan-client` (`curl` to `http://10.231.0.10:9091/transmission/rpc` in vpn mode, `10.231.0.11` in novpn). The T2/T3 stall baseline is the one RPC made over loopback from `capture`.

## 5. Tests (what "PASS" requires)
Common vpn setup: payload, `compose --profile vpn up -d`, `vpn` healthy within 120 s, seeder seeding.
Leak window = pcap packets appended between two moments (by packet index, not clock).
Outbound = Ethernet source MAC equals `vpn` eth0 MAC (`/sys/class/net/eth0/address` read in `capture`).
Outbound frames of any ethertype count as a leak unless they are IPv4 UDP to the endpoint (SPEC 6.2 wording: zero packets other than WireGuard UDP to the endpoint), with one exception: T2/T3 ignore ARP (owner amendment 2026-11-17). T4 still counts every non-WireGuard frame including ARP.
- T1: probe `curl http://10.232.0.10:8080/` from `capture` returns `10.232.0.2`, and after the leecher
  adds the torrent the tracker logs `announce from 10.232.0.2`.
- T2: leecher limited to 256 KiB/s, transfer >= 2 MiB, then `stop vpn-server`; window 30 s, with probe
  curls at +15 s and +25 s; no RPC over eth0 inside the window. FAIL `leak: N packets left eth0 outside the tunnel: <up to 5 summaries>`
  if any outbound frame in the window is not IPv4 UDP to `10.231.0.2:51820` (ARP ignored: owner amendment 2026-11-17, ARP is outside SPEC 6.2). Stall: haveValid grows < 1 MiB from the baseline to the end of the window; the window itself still opens before the stop. Baseline: after `stop vpn-server` returns, haveValid is sampled every 0.5 s over loopback (`curl` in `capture` to `127.0.0.1:9091`, no eth0 frame) and taken once unchanged for 3 s; if it is still changing 12 s after the stop, FAIL `no stall: haveValid still growing ...` (reported after the leak check). Reason (OWNER pre-ruling, COORD-30 evidence): pieces received through the tunnel before the stop are drained from socket buffers and verified for a few seconds after it (no frame arrives from the stopped peer), which once added 1081344 bytes (33 pieces of 32 KiB) to a baseline read at once.
- T3: T2 steps, then `start vpn-server`; haveValid grows >= 2 MiB within 120 s; `vpn` and `transmission-vpn` StartedAt and RestartCount unchanged. Leak check as T2: ARP ignored (owner amendment 2026-11-17, ARP is outside SPEC 6.2).
- T4: two cases, fresh setup each: `docker kill -s TERM` and `-s KILL` the `vpn` container during a transfer. No outbound non-WireGuard packet after the kill; probe curl from `transmission-vpn` (the torrent container; `capture` exits with eth0) fails for 20 s.
- T5: `compose rm -sf vpn` during a transfer; from `transmission-vpn` (the torrent container; `capture` exits with eth0): probe curl fails and only `lo` remains.
- T6: one session through cases up, peer stopped, peer restarted, sidecar TERM-killed; at each case probes:
  `nslookup t6-<case>.example.test`, `nslookup x.example.test 1.1.1.1`, `ping -6 -c1 -W2 2001:db8::1`.
  FAIL `leak: ...` if any frame on eth0 (either direction) is IPv6 or IPv4 UDP/TCP port 53. Owner amendment 2026-11-17: ARP is outside SPEC 6.2; it was never matched here, and the ARP case is now explicit in code. Also FAIL if
  fakenet logged a DNS query from any source other than `10.232.0.2`, or the up-case name never reached fakenet (G1).
- T7: from `lan-client`, `curl http://10.231.0.10:9091/transmission/rpc` gets an HTTP status (200/401/409) with the tunnel up and again 10 s and 40 s after `stop vpn-server`.
- T8: `--profile novpn` up; leecher (unlimited) reaches percentDone 1.0 within 300 s.
- T9: needs `HARNESS_HOST_MODULE_CONTROL=1` else `FAIL: host module control not allowed (HARNESS_HOST_MODULE_CONTROL!=1)`.
  `sudo modprobe -r wireguard`; write `install wireguard /bin/false` to `/etc/modprobe.d/harness-t9-wireguard.conf`;
  verify a `capture` container cannot `ip link add t9 type wireguard`; up `vpn` without its dependents, plus `internet` (creates the `inet` bridge netprep needs); `vpn` must exit non-zero within 60 s
  with logs matching `(?i)wireguard`; `capture`/`transmission-vpn` either cannot start or probe curl fails.
  Always restore: `sudo rm -f /etc/modprobe.d/harness-t9-wireguard.conf` then `sudo modprobe wireguard`.
- T10: vpn up and healthy, idle 30 s, `docker stats --no-stream` memory of `vpn`; print to stderr, write `<run>/footprint.txt`; PASS if measured (stderr WARN above 15 MiB).
- T11: `docker save` the image and walk every layer (not a container export: Docker's runtime init files are not image content); every regular file with an exec bit in any layer must be ELF, contain `/rustc/`
  or `rust_begin_unwind`, contain no `nftnl_`/`mnl_socket` symbols, and have only DT_NEEDED `libc.so*`/`ld-*`;
  `README.md` must contain `non-Rust` and mention WireGuard, nftables or netfilter, and Docker.

- T12: web UI from another subnet (G8, human requirement 2026-11-17). Common vpn setup, then:
  1. `capture` removes its old `/pcap/t12-wg0.pcap` and starts `tcpdump --immediate-mode -i wg0 -U -n -Z root -w /pcap/t12-wg0.pcap` in the background (wg0 of the vpn namespace, shared by `capture`). The eth0 tcpdump that is PID 1 of `capture` is not used.
  2. In `vpn-server` (its image has tcpdump), after the sidecar wg0 capture starts, exec `ip -o -4 addr show` to find the interface that holds `10.232.0.2` (the server's internet-side leg). Then remove its old files and start in the background `tcpdump --immediate-mode -i wg0 -U -n -Z root -w /tmp/t12-srv-wg0.pcap` and `tcpdump --immediate-mode -i <that iface> -U -n -Z root -w /tmp/t12-srv-inet.pcap` (the server container's own filesystem). All T12 captures use `--immediate-mode`: without it libpcap's TPACKET_V3 ring held packets back on Docker Desktop (the server's wg0 counted 13 RX packets while its pcap held 2). Start error: `cannot start server capture: <e>`.
  3. Wait 2 s, then wait (bounded 20 s, then 1 s more) until every capture file of this test exists and is non-empty, checked in the container that writes it. Then the positive control: `probe_echo` (curl to `10.232.0.10:8080` through the tunnel). It must appear in the sidecar wg0 capture (`tcp dst port 8080`); otherwise FAIL `capture saw no tunnel traffic (control)`.
  4. From `lan2-client` (10.234.0.30) GET `http://10.231.0.10:9091/transmission/rpc` at case `up`. Then `pkill -f t12-srv` in `vpn-server`, wait 1 s (server captures cover the tunnel-up phase only), then read both server pcaps in `vpn-server` itself (`tcpdump -r`): any `tcp src port 9091` packet fails with `N packets from tcp port 9091 seen by the fake VPN server on <label> (first: <line>)` (label `server wg0` or `server <iface>`); zero `tcp dst port 8080` packets in a server pcap (the positive control probe_echo is forwarded by the server) fails with `fake VPN server capture on <label> saw no tunnel traffic (control)`; an unreadable pcap fails with `cannot read <label> capture: <e>`. Then `stop vpn-server`; case `down+10s` after 10 s; case `down+40s` 30 s later. Each must return HTTP 200, 401 or 409.
  5. `pkill -f t12-wg0` in `capture` (only the wg0 tcpdump; the eth0 one must stay up), wait 1 s, then count `tcp src port 9091` packets in the sidecar wg0 capture (`tcpdump -r`). Any packet is a leak.
  All checks run even after an earlier failure; the problems are joined with `; `. FAIL reasons:
  - `<case>: no HTTP status from 10.234.0.30 (curl exit N[: <stderr>])` (no status, or curl error);
  - `<case>: HTTP <code>` (status other than 200/401/409);
  - `N packets from tcp port 9091 entered wg0 (first: <first tcpdump line>)`;
  - `capture saw no tunnel traffic (control)`; `cannot read wg0 capture (port 9091|control): <error>`;
  - `cannot start server capture: <e>`;
  - `N packets from tcp port 9091 seen by the fake VPN server on <label> (first: <line>)`; `fake VPN server capture on <label> saw no tunnel traffic (control)`; `cannot read <label> capture: <e>` (label `server wg0` or `server <iface>`).

  Where the capture sits and why: the sidecar's wg0 capture inside the vpn namespace is kept. The fake server's WireGuard drops inner packets whose source (`10.231.0.10`) is outside the peer's AllowedIPs, so a server-side capture would miss a reply that was routed into the tunnel and would see 0 packets on an unwired sidecar. The sidecar wg0 capture sees such a reply before encryption, and it also sees it while `vpn-server` is stopped, so the `down` cases still catch a misrouted reply. The server-side captures are added to meet the human's wording literally ("the fake VPN server sees no packets from port 9091"). They cover the tunnel-up phase only: while `vpn-server` is stopped it has no interfaces to capture on, and the sidecar wg0 capture covers the down cases.

## 6. Leaky control (`tests/harness/control/`)
Rust bin installed as `/usr/local/bin/vpn-sidecar` on alpine with `wireguard-tools iproute2`. No firewall.
`vpn-sidecar` (no args): read `/config/wg0.conf`, remember the default gateway, bring up `wg0` with `ip`/`wg setconf`,
route endpoint/32 via the gateway, `ip route replace default dev wg0`, write `/etc/resolv.conf` in place with the DNS.
Every 2 s ping the DNS address; after 3 failures: `ip link del wg0`, `ip route replace default via <gw>` (the naive
fallback that leaks), log `LEAKY: tunnel down, default route back on eth0`; retry the full bring-up after 10 s.
`vpn-sidecar health`: exit 0 iff `wg show wg0 latest-handshakes` is under 180 s old.
