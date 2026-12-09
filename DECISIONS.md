# Decisions

One line per decision. Newest at the bottom.

- 2026-12-09 — `PIA_REGION` picks the server from PIA's signed list, at the cost of one pre-tunnel DNS lookup of `serverlist.piaservers.net` plus HTTPS to it; this reveals only "uses PIA", which the WireGuard endpoint already reveals (Adriano, plan decision 3; agy #1).
- 2026-12-09 — The sidecar runs without `--read-only` in the Unraid template so Docker's shared `/etc/resolv.conf` gets VPN DNS for the companion; SEC-04 exception, compensated by the `FROM scratch` one-binary rootfs, `cap_drop ALL` + `NET_ADMIN`, `no-new-privileges`, and a `--read-only` zero-cap companion (Adriano, plan decision 2; agy #2).
- 2026-12-09 — `/etc/resolv.conf` keeps the outer nameservers as `# vpn-sidecar outer-nameserver <ip>` comments and the parser prefers them, because Docker does not regenerate a modified resolv.conf on container restart; without them `PIA_REGION` would fail after every restart (agy-approved deviation).
- 2026-12-09 — Pre-tunnel DNS allows UDP/53 only (no TCP/53) to the resolv.conf nameservers on the outer interface; the client never uses TCP and treats a truncated reply as an error (agy-approved deviation).
- 2026-12-09 — The first `wg` and first `meta` server of the region are used, like pia-foss/manual-connections; no latency probing (agy-approved).
- 2026-12-09 — `webpki-roots` (CDLA-Permissive-2.0, Mozilla root data) gets a scoped `deny.toml` licence exception; it only verifies the public TLS cert of `serverlist.piaservers.net`, defense in depth behind PIA's RSA signature (agy-approved).
- 2026-12-09 — `PIA_SERVERLIST_PUBKEY` and `PIA_SERVERLIST_CA` are test-only overrides, valid only with `PIA_REGION`, so the harness fake-pia can sign and serve its own list (precedent: `PIA_CA_CERT`) (agy-approved).
- 2026-12-09 — `rsa` and `sha2` are direct deps but already in `Cargo.lock` via `rustls-rustcrypto` (no new crates besides `webpki-roots`); RUSTSEC-2023-0071 (Marvin) is not flagged, so no ignore entry; only public-key signature verification is used.
- 2026-12-09 — The server-list download is capped at 1 MiB (live list 184 KB); the existing 64 KiB cap for PIA API replies is unchanged.
- 2026-12-09 — CI publishes multi-arch (`linux/amd64`, `linux/arm64`) `ghcr.io/1um-org/rusty-vpn-sidecar` on main (`latest`, `sha-<short>`) and `v*` tags (`vX.Y.Z`); packages public, repo private (Adriano, plan decision 1).
- 2026-12-09 — The Unraid template leaves `<WebUI/>` empty because transmission-daemon serves no web UI; remote clients use `http://[IP]:9091/transmission/rpc` (agy, from W2).
- 2026-12-09 — The pre-tunnel DNS client accepts every A record in the answer section (no CNAME owner-name chasing); a spoofed answer can only make startup fail, because the PIA signature is the root of trust.
- 2026-12-09 — Pre-tunnel DNS replies are accepted with `ct state established,related`, matching the existing bootstrap rules.
- 2026-12-09 — New modules keep their own error enums and convert to `String` at the startup boundary, following the existing `startup.rs` pattern (pre-existing debt against "one error type per crate").
- 2026-12-09 — `tests/common/mod.rs` keeps `#[allow(dead_code)]` on shared test helpers like the existing ones: each integration-test binary uses a different subset, so `#[expect]` would be unfulfilled in some of them.
- 2026-12-09 — Files already over 500 lines (`startup.rs`, `firewall/mod.rs`, `pia/config.rs`, `pia/mod.rs`, `pia/http.rs`) grew slightly; all new logic is in new files under 500 lines. Splitting them is a follow-up.
