//! T11 helpers: image content and binary inspection. DESIGN.md section 5, T11.
use crate::Result;

/// `docker create` + `docker export` the image, walk the tar (tar crate), run check_elf on every
/// regular file with any exec bit; remove the temp container. Err names every offending file.
pub fn check_image(_image: &str) -> Result<()> {
    unimplemented!()
}

/// ELF (goblin); Rust marker (`/rustc/` or `rust_begin_unwind`); no `nftnl_` / `mnl_socket` bytes;
/// DT_NEEDED only `libc.so*` / `ld-*`. Err message names the file and the reason.
pub fn check_elf(_name: &str, _bytes: &[u8]) -> Result<()> {
    unimplemented!()
}

/// README contains `non-Rust` (case-insensitive) and mentions WireGuard, nftables or netfilter, and Docker.
pub fn check_readme(_text: &str) -> Result<()> {
    unimplemented!()
}
