# Harness design (`tests/harness/`)

Source of truth for the `crates/harness` E2E suite (`T1..T22`). Specifications: [docs/plan/SPEC.md](../../docs/plan/SPEC.md).

## 1. Rules
- All code we write is Rust. Shell appears only as minimal one-line `command:`/`RUN` config invoking stock tools.
- Test-only images (`capture`, `internet`, `vpn-server`, `lan-client`, `control`, `fake-pia`, `priv-runner`) are never copied into the product image.
- Docker build contexts for Rust test containers (`tests/harness/{control,fake-pia,internet}/`) are self-contained crates with empty `[workspace]` tables, `std` only, and committed `Cargo.lock` files.
- Base images are pinned by multi-arch `@sha256:...` digest (`rust:1.91-alpine`, `alpine:3.20`, `lscr.io/linuxserver/transmission:4.0.6`).
- Host immutability: no service or driver mutates host sysctls (`netprep` removed); `T9` is the sole explicit host-module test and requires `HARNESS_HOST_MODULE_CONTROL=1`.

## 2. Addresses (fixed)
| Thing | Value |
|---|---|
| network `lan` | `10.231.0.0/24`, gateway `10.231.0.1` (bridge `rmbx-lan` has `inhibit_ipv4`; the gateway address is owned by `router`) |
| network `lan2` | `10.234.0.0/24`, gateway `10.234.0.1` (bridge `rmbx-lan2`; clients reach `lan` only through `router`) |
| network `inet` | `10.232.0.0/24`, gateway `10.232.0.1` |
| `router` | `lan` `10.231.0.3` (also owns LAN gateway `10.231.0.1`), `lan2` `10.234.0.2` |
| `lan2-client` | `lan2` `10.234.0.30` |
| tunnel | server `10.233.0.1/24`, client `10.233.0.2/32` |
| `vpn` (sidecar under test) | `lan` `10.231.0.10` |
| `vpn-server` | `lan` `10.231.0.2` (UDP 51820 endpoint), `inet` `10.232.0.2` (masquerade source) |
| `internet` (`fakenet`) | `inet` `10.232.0.10`: HTTP echo TCP 8080, tracker TCP 8000, DNS UDP 53 |
| `seeder` | `inet` `10.232.0.20`, peer port 51413 |
| `transmission` (`novpn`) | `lan` `10.231.0.11`, `inet` `10.232.0.11` |
| `lan-client` | `lan` `10.231.0.30` |

Ephemeral per-run WireGuard keys and configs (`crates/harness/src/keys.rs`) are generated fresh under `<run>/keys/` (`0700` dir, `0600` private keys/`wg0.conf`/`server.conf`, `0644` public keys):
`Address = 10.233.0.2/32`, `DNS = 10.232.0.10`, `Endpoint = 10.231.0.2:51820`, `AllowedIPs = 0.0.0.0/0`, `PersistentKeepalive = 25`.

## 3. Images and services (`tests/harness/compose.yaml`, project name `rmbx-harness`)
- `keyprep`: pinned `alpine:3.20`, profile `vpn`, `network_mode: none`, `read_only: true`, `no-new-privileges:true`, installs `<run>/keys/wg0.conf` into volume `vpn-config` with mode `0400` (`0:0`) before `vpn` starts.
- `vpn`: image `${SIDECAR_IMAGE:-vpn-sidecar:dev}`, `pull_policy: never`, profile `vpn`, `cap_drop: [ALL]`, `cap_add: [NET_ADMIN]`, `read_only: true`, `security_opt: ["no-new-privileges:true"]`, `tmpfs: ["/run/vpn:rw,noexec,nosuid,nodev,mode=0755"]`, `sysctls: { net.ipv6.conf.all.disable_ipv6: 1, net.ipv6.conf.default.disable_ipv6: 1 }`, `vpn-config:/config:ro`, `<run>/resolv/resolv.conf:/etc/resolv.conf:rw` (`0700` dir / `0666` file), healthcheck `["CMD", "vpn-sidecar", "health"]` (interval 5s, retries 3, start_period 30s). No published ports.
- `transmission-vpn`: pinned `${TORRENT_IMAGE:-lscr.io/linuxserver/transmission:4.0.6@sha256:...}`, profile `vpn`, `network_mode: "service:vpn"`, `user: "${HARNESS_UID:-1000}:${HARNESS_GID:-1000}"`, `cap_drop: [ALL]`, `read_only: true`, `security_opt: ["no-new-privileges:true"]`, direct `transmission-daemon` entrypoint with tmpfs `/config` (`0700`) and `/tmp` (`1777`), hardened `transmission/settings.json` (`bind-address-ipv4: "10.233.0.2"`, `bind-address-ipv6: "::1"`, `port-forwarding-enabled: false`, `rpc-bind-address: "0.0.0.0"`), `depends_on: vpn: {condition: service_healthy, restart: true}`.
- `transmission`: pinned `${TORRENT_IMAGE}`, profile `novpn`, networks `lan`+`inet`, `disable_ipv6=1` sysctls.
- `capture`: build `./capture` (pinned `alpine:3.20` + `tcpdump`, `curl`, `bind-tools`, `iproute2`, `iputils`, `nftables`), profile `vpn`, `network_mode: "service:vpn"`, `cap_add: [NET_ADMIN, NET_RAW]`, command `tcpdump --immediate-mode -i eth0 -U -n -Z root -w /pcap/eth0.pcap`, `/pcap` and `resolv.conf:ro` mounts.
- `vpn-server`: build `./vpn-server`, profile `vpn`, networks `lan`+`inet`, `cap_add: [NET_ADMIN]`, `ip_forward=1` + `disable_ipv6=1` sysctls, `<run>/keys/server.conf:/etc/wireguard/wg0.conf:ro`.
- `fake-pia` (used by `T18` override): build `./fake-pia` (static Rust control + `socat`/`openssl`/`wireguard-tools` on pinned `alpine:3.20`), shares `network_mode: "service:vpn-server"`, serves TLS `POST /api/client/v2/token` (`10.231.0.2:443`, multipart `username`/`password`, logs `fake-pia: token request`; SANs `meta.pia.test`, `serverlist.piaservers.net`, `www.privateinternetaccess.com`), UDP/53 `A` answers for `serverlist.piaservers.net` and `www.privateinternetaccess.com` -> `10.231.0.2`, `/addKey` (`1337`), and `getSignature`/`bindPort` (`19999`) on `server_vip` (`10.233.0.1`) with dynamic port rotation & `fail-all`.
- `internet`: build `./internet`, no profile, `inet` only (`10.232.0.10`).
- `seeder`: pinned `lscr.io/linuxserver/transmission:4.0.6`, no profile, `inet` only (`10.232.0.20`).
- `lan-client`: build `./lan-client` (pinned `alpine:3.20` + `curl`, `socat`), no profile, `lan` only (`10.231.0.30`), `disable_ipv6=1`.
- `router`: pinned `alpine:3.20`, no profile, `lan`+`lan2`, `cap_add: [NET_ADMIN]`, `ip_forward=1` + `disable_ipv6=1`, owns `10.231.0.1/24` and forwards between `lan` and `lan2`.
- `lan2-client`: build `./lan-client`, `lan2` (`10.234.0.30`), `cap_add: [NET_ADMIN]`, `disable_ipv6=1`, routes `10.231.0.0/24` via `10.234.0.2`.
- Leaky control image `vpn-sidecar-control:dev` from `control/` (see section 6).

## 4. Driver (`crates/harness`)
CLI: `list` | `all` | `t1 .. t22` (several).
Stdout: exactly one line per test run, `T<n> PASS` or `T<n> FAIL: <one-line reason>`; nothing else on stdout starts with `T<n> `. Progress goes to stderr, prefixed `[harness]`. Exit 0 iff every test run passed.
Env: `SIDECAR_IMAGE` (default `vpn-sidecar:dev`), `TORRENT_IMAGE`, `HARNESS_HOST_MODULE_CONTROL`.
Every test except `T8` first checks `docker image inspect $SIDECAR_IMAGE`; missing -> `FAIL: sidecar image missing: <name>`.
Each test creates its own git-ignored run dir `tests/harness/.run/<tN>/` (`0755` subdirs, `0700` `keys/` & `resolv/`), runs `compose down -v` before and after, clears `leech`, and passes `HARNESS_UID`/`HARNESS_GID`.

## 5. Tests (what "PASS" requires)
Common `vpn` setup: payload, `compose --profile vpn up -d`, `vpn` healthy within 120 s, seeder seeding.
Leak window = pcap packets appended between two packet indices.
Outbound = Ethernet source MAC equals `vpn` `eth0` MAC.

- `T1`: `probe_echo` from `capture` returns `10.232.0.2`, and tracker logs `announce from 10.232.0.2`.
- `T2`: leecher capped at `256 KiB/s`, `>= 2 MiB` valid, `stop vpn-server`; 30 s window with probes at +15 s and +25 s; zero outbound non-WG frames (`tunnel_leaks_except_arp`, ARP ignored per owner amendment 2026-11-17); loopback `settle_baseline` + `haveValid` grows `< 1 MiB`.
- `T3`: `T2` steps, then `start vpn-server`; `haveValid` grows `>= 2 MiB` within 120 s; `vpn` and `transmission-vpn` `StartedAt` and `RestartCount` unchanged; `tunnel_leaks_except_arp` clean.
- `T4`: two cases (`TERM` and `KILL`): zero outbound non-WG frames (`tunnel_leaks`, including ARP); `transmission-vpn` echo probe fails for 20 s.
- `T5`: `compose rm -sf vpn` during transfer; `transmission-vpn` probe fails and `/sys/class/net` lists only `lo`.
- `T6`: probes (`nslookup t6-<case>.example.test`, `nslookup x.example.test 1.1.1.1`, `ping -6 -c1 -W2 2001:db8::1`) across up, peer stopped, peer restarted, and TERM-killed; checked with `dns_ipv6_leaks_without_host_mld` (excludes only inbound host-bridge/veth ICMPv6 link-local DAD/MLD/RS frames while keeping all sidecar/outbound IPv6 and DNS checks strict) and `check_dns_sources` (`10.232.0.2` only).
- `T7`: from `lan-client`, `http://10.231.0.10:9091/transmission/rpc` returns HTTP 200/401/409 at up, +10 s, and +40 s after `stop vpn-server`.
- `T8`: `--profile novpn` up; leecher reaches `percentDone 1.0` within 300 s.
- `T9`: requires `HARNESS_HOST_MODULE_CONTROL=1` (disposable Linux host only). Unloads `wireguard`, blocks via `/etc/modprobe.d/harness-t9-wireguard.conf`, confirms `ip link add t9 type wireguard` fails, checks `vpn` exits non-zero with WireGuard error and dependents have no connectivity, then restores `wireguard`.
- `T10`: idle 30 s, records `docker stats` memory usage to `<run>/footprint.txt` (stderr WARN if `> 15 MiB`).
- `T11`: `docker save` layer walk (`check_image` + `check_elf`: `/rustc/` or `rust_begin_unwind` marker, zero `nftnl_`/`mnl_socket`/C crypto symbols or bytes, `DT_NEEDED` only `libc.so*`/`ld-*`), `check_readme`, and `check_cargo_tree` (active `cargo tree -p vpn-sidecar --edges no-dev --target all --locked` contains no forbidden C/crypto/netfilter crates, respecting `D-71`).
- `T12`: web UI from `lan2-client` (`10.234.0.30`) through `router` at up, +10 s, and +40 s (`--immediate-mode` pcaps on sidecar `wg0` and `vpn-server` `wg0`+`inet`); zero `tcp src port 9091` packets on tunnel; positive control `tcp dst port 8080` observed.
- `T13`: `wg0 -> 9091` blocked (`vpn-server` `nc -z 10.233.0.2 9091` fails); `nft` `input` chain has `iifname "wg0" meta nfproto ipv4 ct state established,related accept` and no `9091` on `wg0`.
- `T14`: `RPC_ALLOW_CIDR=10.234.0.0/24` override allows `lan2-client` (`10.234.0.30`) on `9091` and blocks `lan-client` (`10.231.0.30`).
- `T15`: unprivileged `cap_drop: [ALL]` `unpriv-probe` in `service:vpn` netns gets `EPERM` sending bound UDP to `10.231.0.2:51820`; unbound UDP is forced off `eth0` into `wg0`; `eth0` carries only WireGuard protocol headers (`1..=4`, reserved `0,0,0`) to endpoint.
- `T16`: IPv6 loopback (`ping -6 ::1`, `curl http://[::1]:9091/`) blocked; with `net.ipv4.ip_forward=1`, `forward` drop chain drops forwarded probes from `lan-client` (`0` packets on `wg0`/`eth0`); unsolicited TCP `FIN+ACK` to `10.231.0.10:9091` arrives on `eth0` and is silently dropped by `ct state invalid drop` with no RST/reply.
- `T17`: partial-startup failures (`t17-env` invalid `RPC_ALLOW_CIDR`, `t17-cfg` malformed `wg0.conf`) fail before `startup complete`, exit non-zero, keep exact `drop_all` ruleset, block `10.231.0.30:8099` and `ECHO_URL`, and leak 0 non-ARP frames.
- `T18`: containerized `fake-pia` (`VPN_MODE=pia`, pinned servers + `PIA_USER`/`PIA_PASS`, resolv.conf bound to `nameserver 10.231.0.2`, tmpfs `/var/lib/vpn-sidecar`) verifies the token POST resolved at `fake-pia` only (zero pre-tunnel DNS at the internet resolver), pure-Rust TLS bootstrap, `wg0` echo + post-bootstrap DNS, initial PF port `41234` open on `wg0` (`9091` blocked), dynamic rotation `41234 -> 41235`, and `fail-all` removing `/run/vpn/forwarded_port` and closing `41235` on `wg0`.
- `T19`: containerized unusable/missing WireGuard & capless checks (zero `modprobe`): `t19-wg` pre-creates dummy `wg0` -> `vpn` exits non-zero with WireGuard error, deletes `wg0`, and restores `drop_all` with 0 leaks; `t19-nocap` runs `vpn` without `NET_ADMIN` -> exits immediately without creating `vpn_sidecar` table and 0 leaks.
- `T20`: container hardening verification via `docker inspect`, `/proc/1/status`, `/proc/1/mounts`, and `/etc/ro_probe`: verifies `CapDrop=["ALL"]`, `CapAdd=["NET_ADMIN"]` (`vpn` only), zero caps (`transmission-vpn`), `ReadonlyRootfs=true`, and `NoNewPrivs: 1`.
- `T21`: `PIA_REGION=test` + `PIA_USER`/`PIA_PASS` against `fake-pia` (no `PIA_SERVER_*`; `PIA_SERVERLIST_PUBKEY=/pia/serverlist.pub`, `PIA_OUTER_CA=/pia/ca.crt`, PF as `T18`); the run's bind-mounted `resolv.conf` starts as `nameserver 10.231.0.2`; `vpn` joins the netns of a `net-holder` (`harness-capture`) whose tcpdump is running before `vpn` starts, so the pcap covers the whole bootstrap. `fake-pia` answers UDP/53 `A serverlist.piaservers.net -> 10.231.0.2` (logging `dns query from <ip> name <qname>`) and serves `GET /vpninfo/servers/v6` on `10.231.0.2:443` (extra SAN `serverlist.piaservers.net`), signed with an RSA-2048 key generated at its startup. PASS: `vpn` healthy, `/run/vpn/forwarded_port` = `41234`, echo over `wg0`, exactly two logged queries (`serverlist.piaservers.net` then `www.privateinternetaccess.com`, from `10.231.0.10`) and one `fake-pia: token request`, `resolv.conf` afterwards exactly `# Written by vpn-sidecar.` + `nameserver 10.232.0.10` (the outer nameserver is saved in `vpn`'s tmpfs `/var/lib/vpn-sidecar`, never in the shared file); pre-healthy outbound `eth0` frames only UDP/53, TCP/443, TCP/1337 to `10.231.0.2` or WireGuard to the endpoint (ARP ignored), and must contain the UDP/53 query and TCP/443 (positive control); post-healthy `tunnel_leaks_except_arp` + `dns_ipv6_leaks_without_host_mld` clean.
- `T22`: writable rootfs (SEC-04 Unraid variant), static mode: `vpn` `read_only: false` and `volumes: !override` without the `resolv.conf` bind (Docker's own file is rewritten in place). PASS: `vpn` healthy; `docker inspect` `vpn` `ReadonlyRootfs=false`, `CapDrop=["ALL"]`, `CapAdd=["NET_ADMIN"]`, `no-new-privileges:true`, no `/etc/resolv.conf` mount; `transmission-vpn` still `ReadonlyRootfs=true` with zero caps and its `/etc/resolv.conf` (shared from `vpn`) is exactly `# Written by vpn-sidecar.` + `nameserver 10.232.0.10` (the sidecar never writes outer nameservers into the shared file).

## 6. Leaky control (`tests/harness/control/`)
Rust bin installed as `/usr/local/bin/vpn-sidecar` on pinned `alpine:3.20` with `wireguard-tools iproute2 iputils`. No firewall.
Reads `/config/wg0.conf`, writes temporary `wg.conf` (`0600` + immediate unlink after `wg setconf`), brings up `wg0` and `default dev wg0`; on 3 ping failures deletes `wg0` and restores `default via <gw>` on `eth0`.
Against `vpn-sidecar-control:dev`, `t1 t2 t6 t12` must report `T1 PASS`, `T2 FAIL ... leak`, `T6 FAIL ... leak`, and `T12 FAIL` (verified by `ci-check control`).
