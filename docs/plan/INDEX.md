# vpn-sidecar: plan index

Standalone repository: `https://github.com/1um-org/rusty-vpn-sidecar` (root Cargo workspace).
Detail for COORDs is in [docs/plan/WAVES.md](WAVES.md). The specification is [docs/plan/SPEC.md](SPEC.md) (sections 3–5).

## 1. Core Principles & Live Reconciled Docs

**Fixed principles:**

- Pure-Rust product code (`src/`): all code we write is Rust, with no C libraries (`libnftnl`, `libmnl`, `openssl`, `ring`, `aws-lc-rs`, `libclang`/`bindgen`) in the product binary or build graph.
- Fail-closed kill switch: `drop_all` before anything else; never open or loosen rules during partial failure or shutdown; all tests must be honest and never weakened.

**Live plan & audit documents:**

| Repo path | Content |
|---|---|
| `docs/plan/SPEC.md` | Specification and definition of done (reconciled with Wave 2–5B hardening & PIA NextGen refactor). |
| `docs/plan/INDEX.md` | This plan index. |
| `docs/plan/WAVES.md` | Wave & task history (v1 Waves 0–8 + hardening/PIA refactor Waves 1–5B). |
| `DECISIONS.md` | Decision log (dated entries; replaces the older local `handover/DECISIONS.md` `D-1`..`D-94` log). |
| `docs/security-audit.md` | Adversarial security audit (`27/27` findings `FIXED`). |
| `docs/done-audit.md` | Verification & spec coverage audit (`T1..T20`, `priv-runner`, `cargo audit`/`cargo deny`). |
| `docs/harness-matrix.md` | Red/green verification matrix across product & `leaky-control` images. |
| `docs/footprint.md` | Multi-arch `FROM scratch` sizes and `T10` idle RAM measurement. |
| `docs/spikes/*.md` | Historical Wave 0 spike reports (kept read-only as historical records). |

## 2. Repository Ownership Layout

| Area | Paths |
|---|---|
| Sidecar (`vpn-sidecar`) | `Cargo.toml`, `src/**`, `tests/*.rs`, `tests/common/**` |
| Harness & Privileged Runner | `crates/harness/**`, `crates/priv-runner/**`, `tests/harness/**` |
| Packaging & CI Gates | `.github/**`, `docker/**`, `crates/ci-check/**`, `deny.toml`, `README.md`, `docs/**` |

`Cargo.lock` is generated cleanly by Cargo and audited via `cargo audit` and `cargo deny`.

## 3. Phases / Waves

| Phase | Purpose | Exit gate / Status | Tests targeted |
|---|---|---|---|
| v1 Waves 0–8 | Initial standalone `rusty-vpn-sidecar` split, `T1..T12`, `REPLY_TABLE`, multi-arch `FROM scratch` | Complete (`9a1424b` on `main`) | `T1..T12` |
| Hardening Wave 1 | Adversarial audit (`27` findings), pure-Rust TLS & architecture plan (`DECISIONS.md`) | Complete (`d07ca80`) | — |
| Hardening Wave 2 | Fail-closed startup, `zeroize` + `ExitCode`, monotonic/skew-bounded health, trait & helper cleanup | Complete (`4a5237f`, `3291730`) | Unit + `priv-runner` |
| Hardening Wave 3 | Pure-Rust `nf_tables` batch engine (`3` chains), `WG_FWMARK=0xca6c`, `table 51820` + `blackhole`, `OUTER_IFACE` auto-detection, multi-IP `REPLY_TABLE`, `RPC_PORTS`/`RPC_ALLOW_CIDR` | Complete (`879a931`, `ef5d3a2`) | `priv-runner` (`tunnel`, `net`, `firewall`) |
| Hardening Wave 4 | Pure-Rust PIA NextGen TLS (`rustls-rustcrypto`), zero-DNS `/authv3/generateToken` + `/addKey`, `server_vip:19999` PF lifecycle, atomic `0644` `PIA_PORT_FILE` | Complete (`3edc5bf`, `113cbf9`) | Unit + `priv-runner` (`pia`) |
| Hardening Wave 5A | Digest-pinned images, `keyprep`/ephemeral keys, container hardening (`cap_drop: [ALL]`, `read_only`, `no-new-privileges`), `T13..T20`, strengthened `ci-check` & `boundary.rs` | Complete (`336810e`, `804f555`, `cbbdb8f`) | `T1..T8, T10..T20` |
| Hardening Wave 5B | `RUSTSEC-2026-0620` remediation (`x25519-dalek 3`), `cargo audit`/`cargo deny`, SHA-pinned `.github/workflows/ci.yml` (since 2026-12-10 `publish.yml`, image + publish only), `cargo fmt`, full E2E/multi-arch/footprint & docs reconciliation | Complete locally (`49bb420`, `3a0decf` + Wave 5B docs) | `T1..T8, T10..T20`, `leaky-control`, `priv-runner`, `audit`/`deny` |

## 4. Hard stops and invariants

- Any non-Rust code or C crypto/netfilter library introduced into the product binary (`src/`, `docker/Dockerfile`).
- Any firewall rule removal or loosening during partial failure, reconnect, or shutdown (`apply_drop_all()` must be enforced).
- Any test assertion weakened to pass.
- Host mutations (`sudo` / `modprobe` / host `/proc/sys`) outside explicit `HARNESS_HOST_MODULE_CONTROL=1` `T9` on a disposable Linux runner.
