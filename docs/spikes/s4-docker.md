# Spike S4: network_mode service:a behaviour (G1, G2, G3, G9)

## Question
With `b: network_mode: "service:a"` on a user-defined network: is resolv.conf shared and can a rewrite it; what happens to b when a dies, is removed, or is recreated; is IPv6 off in b?

## Answer
1. resolv.conf: shared. Both show `nameserver 127.0.0.11`, same inode, same bind mount. In-place overwrite by a is seen by b. Temp-file + `mv` over it fails with `Resource busy` (EBUSY), so rename is impossible.
2. a PID 1 killed: `kill 1` / `kill -9 1` from exec are ignored (init semantics). `docker kill a` (Exited 137) and `compose stop a`: b stays Running, but its eth0 is gone. b has only `lo`, no route, `ping gw` = Network unreachable. `compose start a` does not restore eth0 in b.
3. a removed (`rm -f`): b still Running, lo only. Plain `compose up -d` recreates b (`Recreate`) and b gets eth0 back (192.168.155.2/24, gateway ping OK). `depends_on ... restart: true` did NOT restart b on `compose restart a` or `up -d --force-recreate a` (b StartedAt unchanged, still lo-only). b needs recreation; restart:true does not give it.
4. `sysctls: net.ipv6.conf.all.disable_ipv6: 1` on a: b shows `disable_ipv6=1`, `ip -6 addr` lists 0 inet6 addresses.

## Evidence
- `docker version`: client 28.3.2 (darwin/arm64, orbstack), server 29.4.0 (linux/arm64). `docker compose version`: v5.1.2.
- a and b: `stat -c %i /etc/resolv.conf` = 97441793 in both; `mount`: `/dev/vdb1 on /etc/resolv.conf type btrfs` in both (bind mount).
- After `echo nameserver 9.9.9.9 > /etc/resolv.conf` in a: b `cat` shows `nameserver 9.9.9.9`.
- `mv /etc/resolv.conf.tmp /etc/resolv.conf` in a: `mv: can't rename ... Resource busy`, rc=1.
- After `docker kill a`: `a: running=false exit=137`; `b: running=true`; b `/proc/net/dev` shows only `lo`; `ping -c2 192.168.155.1` -> `sendto: Network unreachable`.
- After `compose start a`: a has eth0 192.168.155.2; b still lo-only.
- After `compose up -d` (post rm): `Container s4spike-b-1 Recreate`, then b `inet 192.168.155.2/24 ... eth0`, ping 0.111 ms.
- restart:true test: `compose restart a` and `up -d --force-recreate a` left b `started=17:28:17` unchanged; the next plain `up -d` printed `Container s4spike-b-1 Recreated`.

## Recommendation
- G2: write resolv.conf in place (open with O_WRONLY|O_TRUNC, write). Rename fails with EBUSY on this setup, so do not use it.
- G1: the replacement must be done in place, before the torrent client starts. b sees a's change immediately, so T6 can rely on this one write from the sidecar.
- G3: killing the sidecar PID 1 stops a; b survives as a running container with lo only (no eth0, no route). That is the expected "loopback only" state, and it is a fail-closed state for traffic. Recovery requires recreating b (compose up after a is recreated); restart:true on the dependency does not do it. Harness note: in T4 (process killed) and T5 (container removed) b is left with lo only; the tests' meaning (no leak / no connectivity) is unchanged. Recovery afterwards needs b recreated.
- G9: sysctl on a is inherited by b (disable_ipv6=1, no inet6). Keep the sysctl and the `inet` table drop as both are required.
- No init shim was needed; no `init: true` was used.

## Notes
- Spike stack torn down with `docker compose -p s4spike down`. Compose file: /Users/amartins/Desktop/1um/rusty-mediabox/spikes/s4-docker/compose.yaml
- Unrelated containers on the host were not touched.
