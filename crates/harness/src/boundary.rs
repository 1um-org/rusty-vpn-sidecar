//! T11 helpers: image content and binary inspection. DESIGN.md section 5, T11.
use crate::Result;
use std::io::Read;
use std::process::Command;

/// `docker create` + `docker export` the image, walk the tar (tar crate), run check_elf on every
/// regular file with any exec bit; remove the temp container. Err names every offending file.
pub fn check_image(image: &str) -> Result<()> {
    let out = Command::new("docker")
        .args(["create", image, "/nonexistent"])
        .output()
        .map_err(|e| format!("docker create {image}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker create {image} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let result = inspect_container(&id);
    let _ = Command::new("docker").args(["rm", "-f", &id]).output();
    result
}

fn inspect_container(id: &str) -> Result<()> {
    let out = Command::new("docker")
        .args(["export", id])
        .output()
        .map_err(|e| format!("docker export {id}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker export {id} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let mut archive = tar::Archive::new(&out.stdout[..]);
    let entries = archive.entries().map_err(|e| format!("reading image tar: {e}"))?;
    let mut bad = Vec::new();
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("reading image tar: {e}"))?;
        let header = entry.header();
        if !header.entry_type().is_file() {
            continue;
        }
        let mode = header.mode().map_err(|e| format!("reading image tar: {e}"))?;
        if mode & 0o111 == 0 {
            continue;
        }
        let name = entry
            .path()
            .map_err(|e| format!("reading image tar: {e}"))?
            .display()
            .to_string();
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|e| format!("reading {name} from image: {e}"))?;
        if let Err(e) = check_elf(&name, &bytes) {
            bad.push(e);
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("\n"))
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// ELF (goblin); Rust marker (`/rustc/` or `rust_begin_unwind`); no `nftnl_` / `mnl_socket` bytes;
/// DT_NEEDED only `libc.so*` / `ld-*`. Err message names the file and the reason.
pub fn check_elf(name: &str, bytes: &[u8]) -> Result<()> {
    let elf = goblin::elf::Elf::parse(bytes).map_err(|_| format!("{name}: not an ELF executable (non-Rust)"))?;
    if !contains(bytes, b"/rustc/") && !contains(bytes, b"rust_begin_unwind") {
        return Err(format!("{name}: no Rust marker (/rustc/ or rust_begin_unwind)"));
    }
    for banned in [&b"nftnl_"[..], &b"mnl_socket"[..]] {
        if contains(bytes, banned) {
            return Err(format!("{name}: contains forbidden symbol {}", String::from_utf8_lossy(banned)));
        }
    }
    let bad_libs: Vec<&str> = elf
        .libraries
        .iter()
        .copied()
        .filter(|l| !(l.starts_with("libc.so") || l.starts_with("ld-")))
        .collect();
    if !bad_libs.is_empty() {
        return Err(format!("{name}: DT_NEEDED outside libc/ld: {}", bad_libs.join(", ")));
    }
    Ok(())
}

/// README contains `non-Rust` (case-insensitive) and mentions WireGuard, nftables or netfilter, and Docker.
pub fn check_readme(text: &str) -> Result<()> {
    let lower = text.to_lowercase();
    if !lower.contains("non-rust") {
        return Err("README does not mention non-Rust".to_string());
    }
    if !(lower.contains("wireguard") || lower.contains("nftables") || lower.contains("netfilter")) {
        return Err("README does not mention WireGuard, nftables or netfilter".to_string());
    }
    if !lower.contains("docker") {
        return Err("README does not mention Docker".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readme_cases() {
        assert!(check_readme("Non-Rust pieces: none. Uses WireGuard in Docker.").is_ok());
        assert!(check_readme("Uses netfilter inside Docker, all Rust.").is_err());
        assert!(check_readme("non-Rust: none. WireGuard only.").is_err());
        assert!(check_readme("non-Rust: none. nftables, no container runtime.").is_err());
    }

    #[test]
    fn script_is_not_elf() {
        let err = check_elf("run.sh", b"#!/bin/sh").unwrap_err();
        assert!(err.contains("not an ELF"), "{err}");
    }

    #[test]
    fn current_exe_rust_marker() {
        let path = std::env::current_exe().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        match check_elf("test-exe", &bytes) {
            Ok(()) => {}
            Err(e) => {
                // Non-ELF hosts (macOS) fail earlier; DT_NEEDED may legitimately differ.
                assert!(
                    e.contains("not an ELF") || e.contains("DT_NEEDED") || e.contains("forbidden"),
                    "unexpected error: {e}"
                );
                assert!(!e.contains("no Rust marker"), "{e}");
            }
        }
    }
}
