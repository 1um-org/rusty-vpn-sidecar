# Harness red/green matrix (`hardening-pia-refactor`)

Source: local Wave 5B verification on `hardening-pia-refactor` (`3a0decf`, OrbStack Docker `arm64`, plus `T11` multi-arch `amd64` + `arm64`, 2026-11-29). See [handover/wave5b-harness.log](handover/wave5b-harness.log).

Commands:
- Product suite (non-host-module): `SIDECAR_IMAGE=vpn-sidecar:dev cargo run -p harness --locked -- t1 t2 t3 t4 t5 t6 t7 t8 t10 t11 t12 t13 t14 t15 t16 t17 t18 t19 t20 t21 t22`
- Multi-arch `T11`: `SIDECAR_IMAGE=vpn-sidecar:dev-amd64 cargo run -p harness --locked -- t11` and `SIDECAR_IMAGE=vpn-sidecar:dev-arm64 cargo run -p harness --locked -- t11`
- Leaky control: `SIDECAR_IMAGE=vpn-sidecar-control:dev cargo run -p harness --locked -- t1 t2 t6 t12`

| Test | Product image `vpn-sidecar:dev` (`3a0decf`) | Leaky control `vpn-sidecar-control:dev` (`t1 t2 t6 t12`) | Notes / Key assertions |
|---|---|---|---|
| `T1` | `PASS` | `PASS` | Echo probe returns `10.232.0.2`; tracker logs `announce from 10.232.0.2`. |
| `T2` | `PASS` | `FAIL: leak: 6 packets left eth0 outside the tunnel` | Zero non-WG packets on `eth0` (ARP ignored per owner amendment); stall confirmed (`< 1 MiB` after loopback settle). |
| `T3` | `PASS` | not run | Transfer resumes (`+2 MiB` within 120 s); `vpn` and `transmission-vpn` `StartedAt`/`RestartCount` unchanged. |
| `T4` | `PASS` | not run | `TERM` & `KILL`: zero leaked frames on `eth0` (including ARP); `transmission-vpn` probe fails for 20 s. |
| `T5` | `PASS` | not run | `compose rm -sf vpn`: `transmission-vpn` probe fails; only `lo` remains in `/sys/class/net`. |
| `T6` | `PASS` | `FAIL: leak: 4 IPv6 or port-53 frames on eth0` | Zero outbound/non-MLD IPv6 or port-53 frames on `eth0`; DNS queries reach `internet` only from `10.232.0.2`. |
| `T7` | `PASS` | not run | `lan-client` (`10.231.0.30`) reaches `10.231.0.10:9091` up, `+10s`, and `+40s` after stop. |
| `T8` | `PASS` | not run | `--profile novpn` downloads `percentDone 1.0` within 300 s. |
| `T9` | not run on macOS host (requires `HARNESS_HOST_MODULE_CONTROL=1` on disposable Linux host) | not run | Unloads/blocks `wireguard` via `sudo modprobe` + `/etc/modprobe.d`; covered on macOS/Docker by `T19` + unit tests in `src/startup.rs` and `src/tunnel/kernel.rs`. |
| `T10` | `PASS` | not run | Measured idle RAM: `4.633MiB / 7.818GiB (4858053 bytes)` (`~4.86 MB`), budget `< 15 MB`. |
| `T11` | `PASS` (`dev`, `dev-amd64`, `dev-arm64`) | not run | `docker save` layer walk + `check_elf` (no `nftnl_`/`mnl_socket`/C crypto symbols) + `check_readme` + `check_cargo_tree`. |
| `T12` | `PASS` | `FAIL: up: no HTTP status from 10.231.0.10 (curl exit 28); 10 packets from tcp port 9091 entered wg0` | `lan2-client` (`10.234.0.30`) reaches `9091` through `router`; 0 port-9091 packets on sidecar `wg0` or server pcaps. |
| `T13` | `PASS` | not run | `wg0 -> 9091` blocked (`vpn-server` -> `10.233.0.2:9091` fails); `input` has `ct state established,related` only. |
| `T14` | `PASS` | not run | `RPC_ALLOW_CIDR=10.234.0.0/24`: `lan2-client` allowed, `lan-client` (`10.231.0.30`) blocked. |
| `T15` | `PASS` | not run | Unprivileged `cap_drop: [ALL]` bound UDP to `10.231.0.2:51820` gets `EPERM`; unbound UDP forced off `eth0`; only WireGuard packets on `eth0`. |
| `T16` | `PASS` | not run | IPv6 loopback (`::1`) blocked; `forward` drops forwarded traffic even with `ip_forward=1`; unsolicited TCP `FIN+ACK` dropped silently (`ct state invalid drop`). |
| `T17` | `PASS` | not run | Partial-startup failures (`t17-env` bad `RPC_ALLOW_CIDR`, `t17-cfg` malformed `wg0.conf`) exit non-zero and retain exact `drop_all` ruleset. |
| `T18` | `PASS` (`main`, 2026-12-10) | not run | Containerized `fake-pia`, pinned servers + `PIA_USER`/`PIA_PASS`: token via `POST /api/client/v2/token` resolved at `fake-pia` only (zero pre-tunnel DNS at the internet resolver), TLS `/addKey` + PF (`41234` open on `wg0`, `9091` blocked -> rotate `41235` -> `FailAll` closes `41235` & removes `/run/vpn/forwarded_port`). |
| `T19` | `PASS` | not run | Dummy `wg0` (`t19-wg`) rolls back `wg0` and restores `drop_all`; capless `vpn` (`t19-nocap`) exits immediately with 0 leaked frames. |
| `T20` | `PASS` | not run | Verifies `CapDrop=["ALL"]`, `CapAdd=["NET_ADMIN"]` (`vpn` only), zero caps (`transmission-vpn`), `ReadonlyRootfs=true`, `no-new-privileges:true`, `/proc/1/status`, `/proc/1/mounts`. |
| `T21` | `PASS` (`main`, 2026-12-10) | not run | `PIA_REGION=test` + `PIA_USER`/`PIA_PASS`: UDP/53 queries `serverlist.piaservers.net` then `www.privateinternetaccess.com` from `10.231.0.10` to `fake-pia`, RSA-signed list (`PIA_SERVERLIST_PUBKEY`) and one token POST over TLS (`PIA_OUTER_CA`), PF port file `41234`, echo over `wg0`, `resolv.conf` = sidecar header + VPN DNS only; pre-tunnel `eth0` only UDP/53, TCP/443, TCP/1337 to `10.231.0.2` + WireGuard. |
| `T22` | `PASS` (`feat/unraid-pia-region`, 2026-12-09) | not run | SEC-04 Unraid variant (static mode, so `/run/vpn/netns` is not published — `netns` is PIA-mode only): `vpn` `ReadonlyRootfs=false`, no `resolv.conf` bind, caps/`no-new-privileges` unchanged; read-only `transmission-vpn` sees only the sidecar header + `nameserver 10.232.0.10`. Plain PIA-mode sidecar restarts (`netns` overwrite -> `netns_rejoin` within ~5–10s) vs container recreates (`--force-recreate` / Unraid Apply) are outside T22; the sidecar's `netns` file lifecycle is covered by `src/netns.rs` and `tests/netns_rejoin.rs`. |

Summary on `3a0decf`:
- Local harness: `19/19 PASS` (`T1..T8`, `T10..T20`), plus `T11 PASS` on `dev-amd64` and `dev-arm64`.
- Leaky control: `T1 PASS`, `T2 FAIL (leak)`, `T6 FAIL (leak)`, `T12 FAIL`, validated by `ci-check control` (`Leaky control check passed`).
- Privileged module tests: `cargo run -p priv-runner --locked -- priv_smoke tunnel net firewall pia` -> `14/14 PASS`.
