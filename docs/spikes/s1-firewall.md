# S1: Firewall crate for the kill-switch ruleset

## Question
Which Rust crate builds the fixed nftables ruleset over netlink with no C library linked and no nft binary?

## Answer
`rustables` 0.9.0 works: full ruleset applied, `ct state established` included, no libnftnl/libmnl.
`nf_tables` 0.1.0 rejected: its `Expr` enum has no conntrack expression, so `ct state` cannot be expressed.

## Evidence
Spike: `spikes/s1-firewall` (empty `[workspace]`). Built in rust:1-bookworm for the musl target (bindgen's libclang cannot dlopen from a static musl host).

`cargo tree -e normal` grep nftnl/mnl: 0 matches. Build-only: bindgen 0.73.2, clang-sys (build.rs runs bindgen; not linked at runtime).

`file`:
- arm64: `ELF 64-bit LSB executable, ARM aarch64, version 1 (SYSV), statically linked`
- amd64: `ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked`

Apply test (alpine, `--cap-add NET_ADMIN`, binary run with `10.9.9.9 51820`, then test-only `nft list ruleset`); amd64 output identical:
```
table inet mediabox {
	chain input {
		type filter hook input priority filter; policy drop;
		iifname "lo" accept
		iifname "eth0" ip saddr 10.9.9.9 udp sport 51820 ct state established accept
		iifname "wg0" accept
		iifname "eth0" tcp dport 9091 accept
	}
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "eth0" ip daddr 10.9.9.9 udp dport 51820 accept
		oifname "wg0" accept
		oifname "eth0" ct state established accept
	}
}
```

## Recommendation
Use `rustables = "=0.9.0"`. Caveats: the build needs libclang (bindgen) at build time, so the build stage must install it; the musl build needs a glibc build host or vendored bindings.
