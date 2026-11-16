# Spike S3: CI host (ubuntu-latest)

Question: On GitHub Actions ubuntu-latest, is kernel WireGuard present, can T9 make it absent, what Docker/Compose versions exist, minimum Compose for `depends_on.<svc>.restart: true`, and the arm64 build route?

Answer:
1. WireGuard: present as a loadable module (wireguard.ko.zst, kernel 7.0.0-1019-azure). modprobe rc=0; ip link add wgt type wireguard rc=0.
2. T9: works. Module is not built-in. modprobe -r rc=0, then install wireguard /bin/false in /etc/modprobe.d/block-wg.conf. Host ip link add rc=2 ("Unknown device type"); same from docker run --cap-add NET_ADMIN alpine rc=2.
3. Docker Engine 29.4.2, Compose v5.1.3. Minimum Compose for depends_on.restart: v2.17.0 (release notes: "introduce restart for depends_on", https://github.com/docker/compose/releases/tag/v2.17.0). docker compose config on a restart: true file rc=0.
4. arm64: x86_64 to aarch64-unknown-linux-musl cross-compile with rust-lld (link-self-contained=yes), no emulation: "ARM aarch64, statically linked". x86_64-musl also builds. Native ubuntu-24.04-arm runner exists: uname -m = aarch64.

Evidence (run https://github.com/1um-org/rusty-mediabox/actions/runs/43918788540, all 3 jobs success):
- "modprobe rc=0", "ip link add rc=0", wireguard.ko.zst path
- "modprobe -r rc=0", "lsmod: wireguard absent"
- "host ip link add rc=2", "Error: Unknown device type."
- "container rc=2", "Error: Unknown device type."
- "Docker Compose version v5.1.3"; "v2.17.0: * introduce restart for depends_on"
- "rc=0" from docker compose config
- "ELF 64-bit LSB executable, ARM aarch64, statically linked"
- "aarch64" from ubuntu-24.04-arm job

Recommendation:
- T9: on the CI runner only, sudo modprobe -r wireguard plus install wireguard /bin/false in modprobe.d, in a separate job. Not on developer hosts without an explicit README note.
- Min Compose: v2.17.0. Runner has v5.1.3.
- arm64: cross-compile to aarch64-unknown-linux-musl on x86_64 with rust-lld, no emulation. Native ubuntu-24.04-arm as fallback only.

Blockers: none. Run 43918636216 failed only in T9 (bash -e on expected failure); fixed in run 43918788540.
