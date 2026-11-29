//! T11 helpers: image content and binary inspection. DESIGN.md section 5, T11.
use crate::Result;
use std::io::Read;
use std::path::Path;
use std::process::Command;

const FORBIDDEN_SYMBOLS: &[&str] = &[
    "nftnl_",
    "mnl_socket",
    "OPENSSL_",
    "BORINGSSL",
    "aws_lc_",
    "ring_core_",
    "GFp_",
    "libcrypto",
    "libssl",
];

const FORBIDDEN_CRATES: &[&str] = &[
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl-sys",
    "openssl",
    "cc",
    "bindgen",
    "clang-sys",
    "rustables",
    "rustables-sys",
];

/// Walks every file of every image layer from `docker save` (a superset of the merged image
/// filesystem, including files later deleted), excluding Docker's runtime init layer, which is
/// not image content. Runs check_elf on every regular file with any exec bit. Err names every
/// offending file.
pub fn check_image(image: &str) -> Result<()> {
    let out = Command::new("docker")
        .args(["save", image])
        .output()
        .map_err(|e| format!("docker save {image}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker save {image} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    walk_save_tar(&out.stdout)
}

fn normalize(path: &str) -> &str {
    path.strip_prefix("./").unwrap_or(path)
}

/// Reads the outer `docker save` tar: manifest.json, then each listed layer blob in order.
fn walk_save_tar(save: &[u8]) -> Result<()> {
    let manifest_bytes = read_outer_entries(save, |p| p == "manifest.json")?
        .remove("manifest.json")
        .ok_or("docker save output has no manifest.json")?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| format!("parsing manifest.json: {e}"))?;
    let entries = manifest.as_array().ok_or("manifest.json is not an array")?;
    if entries.len() != 1 {
        return Err(format!(
            "manifest.json has {} entries, expected 1",
            entries.len()
        ));
    }
    let layers: Vec<String> = entries[0]["Layers"]
        .as_array()
        .ok_or("manifest.json entry has no Layers array")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(|s| normalize(s).to_string())
                .ok_or_else(|| "manifest.json Layers entry is not a string".to_string())
        })
        .collect::<Result<_>>()?;
    if layers.is_empty() {
        return Err("manifest.json has no layers".to_string());
    }
    let blobs = read_outer_entries(save, |p| layers.iter().any(|l| l == p))?;
    let mut bad = Vec::new();
    for layer in &layers {
        let bytes = blobs.get(layer).ok_or_else(|| {
            format!("layer {layer} listed in manifest.json is missing from docker save output")
        })?;
        let tar_bytes = decompress_layer(layer, bytes)?;
        walk_layer(&tar_bytes, &mut bad)?;
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(bad.join("\n"))
    }
}

type Blobs = std::collections::HashMap<String, Vec<u8>>;

/// Collects the outer-tar entries whose normalized path satisfies `want`.
fn read_outer_entries(save: &[u8], want: impl Fn(&str) -> bool) -> Result<Blobs> {
    let mut archive = tar::Archive::new(save);
    let mut found = std::collections::HashMap::new();
    let entries = archive
        .entries()
        .map_err(|e| format!("reading docker save tar: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("reading docker save tar: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("reading docker save tar: {e}"))?
            .display()
            .to_string();
        let path = normalize(&path).to_string();
        if !want(&path) {
            continue;
        }
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|e| format!("reading {path} from docker save tar: {e}"))?;
        found.insert(path, bytes);
    }
    Ok(found)
}

/// Returns the uncompressed tar bytes of a layer blob: gzip and zstd are decoded by magic
/// bytes, anything else is taken as a plain tar. A decode failure is an error naming the layer.
fn decompress_layer(layer: &str, bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        flate2::read::MultiGzDecoder::new(bytes)
            .read_to_end(&mut out)
            .map_err(|e| format!("layer {layer}: gzip decompression failed: {e}"))?;
        Ok(out)
    } else if bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut out = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(bytes)
            .map_err(|e| format!("layer {layer}: zstd decoder init failed: {e}"))?
            .read_to_end(&mut out)
            .map_err(|e| format!("layer {layer}: zstd decompression failed: {e}"))?;
        Ok(out)
    } else {
        Ok(bytes.to_vec())
    }
}

/// Walks one (uncompressed) layer tar, pushing the check_elf error of every bad exec file.
fn walk_layer(layer: &[u8], bad: &mut Vec<String>) -> Result<()> {
    let mut archive = tar::Archive::new(layer);
    let entries = archive
        .entries()
        .map_err(|e| format!("reading layer tar: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("reading layer tar: {e}"))?;
        let header = entry.header();
        if !header.entry_type().is_file() {
            continue;
        }
        let mode = header
            .mode()
            .map_err(|e| format!("reading layer tar: {e}"))?;
        if mode & 0o111 == 0 {
            continue;
        }
        let name = entry
            .path()
            .map_err(|e| format!("reading layer tar: {e}"))?
            .display()
            .to_string();
        let mut bytes = Vec::new();
        entry
            .read_to_end(&mut bytes)
            .map_err(|e| format!("reading {name} from layer: {e}"))?;
        if let Err(e) = check_elf(&name, &bytes) {
            bad.push(e);
        }
    }
    Ok(())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn symbol_match(
    syms: &goblin::elf::sym::Symtab<'_>,
    strtab: &goblin::strtab::Strtab<'_>,
) -> Option<&'static str> {
    for sym in syms.iter() {
        if let Some(sym_name) = strtab.get_at(sym.st_name) {
            if let Some(&banned) = FORBIDDEN_SYMBOLS.iter().find(|&&b| sym_name.contains(b)) {
                return Some(banned);
            }
        }
    }
    None
}

/// ELF (goblin); Rust marker (`/rustc/` or `rust_begin_unwind`); no forbidden C library
/// symbols in ELF symbol tables or raw bytes; DT_NEEDED only `libc.so*` / `ld-*`.
/// Err message names the file and the reason.
pub fn check_elf(name: &str, bytes: &[u8]) -> Result<()> {
    let elf = goblin::elf::Elf::parse(bytes)
        .map_err(|_| format!("{name}: not an ELF executable (non-Rust)"))?;
    if !contains(bytes, b"/rustc/") && !contains(bytes, b"rust_begin_unwind") {
        return Err(format!(
            "{name}: no Rust marker (/rustc/ or rust_begin_unwind)"
        ));
    }
    if let Some(banned) =
        symbol_match(&elf.syms, &elf.strtab).or_else(|| symbol_match(&elf.dynsyms, &elf.dynstrtab))
    {
        return Err(format!("{name}: contains forbidden ELF symbol {banned}"));
    }
    for banned in FORBIDDEN_SYMBOLS {
        if contains(bytes, banned.as_bytes()) {
            return Err(format!("{name}: contains forbidden symbol {banned}"));
        }
    }
    let bad_libs: Vec<&str> = elf
        .libraries
        .iter()
        .copied()
        .filter(|l| !(l.starts_with("libc.so") || l.starts_with("ld-")))
        .collect();
    if !bad_libs.is_empty() {
        return Err(format!(
            "{name}: DT_NEEDED outside libc/ld: {}",
            bad_libs.join(", ")
        ));
    }
    Ok(())
}

/// Runs `cargo tree -p vpn-sidecar --edges no-dev --target all --locked` and rejects forbidden crates.
pub fn check_cargo_tree(workspace_root: &Path) -> Result<()> {
    let out = Command::new("cargo")
        .args([
            "tree",
            "-p",
            "vpn-sidecar",
            "--edges",
            "no-dev",
            "--target",
            "all",
            "--locked",
        ])
        .current_dir(workspace_root)
        .output()
        .map_err(|e| format!("cargo tree: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo tree failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    check_cargo_tree_output(&String::from_utf8_lossy(&out.stdout))
}

/// Parses `cargo tree` output and fails if any forbidden active crate is present (no `Cargo.lock` weak-dep false positives).
pub fn check_cargo_tree_output(output: &str) -> Result<()> {
    let mut saw_root = false;
    let mut bad = Vec::new();
    for line in output.lines() {
        let trimmed =
            line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '[');
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some(pkg) = trimmed.split_whitespace().next() else {
            continue;
        };
        if pkg == "vpn-sidecar" {
            saw_root = true;
        }
        if FORBIDDEN_CRATES.contains(&pkg) && !bad.contains(&pkg) {
            bad.push(pkg);
        }
    }
    if !saw_root {
        return Err("cargo tree output missing vpn-sidecar root".to_string());
    }
    if bad.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "cargo tree contains forbidden crate(s): {}",
            bad.join(", ")
        ))
    }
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
    use std::io::Write;

    #[test]
    fn readme_cases() {
        assert!(check_readme("Non-Rust pieces: none. Uses WireGuard in Docker.").is_ok());
        assert!(check_readme("Uses netfilter inside Docker, all Rust.").is_err());
        assert!(check_readme("non-Rust: none. WireGuard only.").is_err());
        assert!(check_readme("non-Rust: none. nftables, no container runtime.").is_err());
    }

    #[test]
    fn layer_walk_flags_exec_script_only() {
        fn tar_with(files: &[(&str, u32, &[u8])]) -> Vec<u8> {
            let mut b = tar::Builder::new(Vec::new());
            for (path, mode, data) in files {
                let mut h = tar::Header::new_gnu();
                h.set_size(data.len() as u64);
                h.set_mode(*mode);
                h.set_entry_type(tar::EntryType::Regular);
                b.append_data(&mut h, path, *data).unwrap();
            }
            b.into_inner().unwrap()
        }
        let layer = tar_with(&[("bin/x", 0o755, b"#!/bin/sh"), ("etc/y", 0o644, b"plain")]);
        let save = tar_with(&[
            ("manifest.json", 0o644, br#"[{"Layers":["blobs/l0"]}]"#),
            ("blobs/l0", 0o644, &layer),
        ]);
        let err = walk_save_tar(&save).unwrap_err();
        assert!(err.contains("bin/x"), "{err}");
        assert!(err.contains("not an ELF"), "{err}");
        assert!(!err.contains("etc/y"), "{err}");
    }

    fn script_save(layer: &[u8]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (path, data) in [
            ("manifest.json", &br#"[{"Layers":["blobs/l0"]}]"#[..]),
            ("blobs/l0", layer),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, path, data).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn layer_walk_flags_gzip_exec_script() {
        let mut b = tar::Builder::new(Vec::new());
        for (path, mode, data) in [
            ("bin/x", 0o755u32, &b"#!/bin/sh"[..]),
            ("etc/y", 0o644, &b"plain"[..]),
        ] {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(mode);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, path, data).unwrap();
        }
        let tar_bytes = b.into_inner().unwrap();
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&tar_bytes).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.starts_with(&[0x1f, 0x8b]));
        let err = walk_save_tar(&script_save(&gz)).unwrap_err();
        assert!(err.contains("bin/x"), "{err}");
        assert!(err.contains("not an ELF"), "{err}");
        assert!(!err.contains("etc/y"), "{err}");
    }

    #[test]
    fn corrupt_gzip_layer_is_error() {
        let err = walk_save_tar(&script_save(&[0x1f, 0x8b, 0x00, 0x00])).unwrap_err();
        assert!(err.contains("blobs/l0"), "{err}");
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

    fn test_elf64(sym_name: &str, extra: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELFCLASS64
        buf[5] = 1; // ELFDATA2LSB
        buf[6] = 1; // EV_CURRENT
        buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        buf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        let shstrtab = b"\0.shstrtab\0.strtab\0.symtab\0";
        let shstrtab_off = buf.len() as u64;
        buf.extend_from_slice(shstrtab);

        let strtab_off = buf.len() as u64;
        buf.push(0);
        buf.extend_from_slice(sym_name.as_bytes());
        buf.push(0);
        let strtab_size = (buf.len() as u64) - strtab_off;

        buf.resize((buf.len() + 7) & !7, 0);
        let symtab_off = buf.len() as u64;
        buf.extend_from_slice(&[0u8; 24]); // STN_UNDEF
        let mut sym = [0u8; 24];
        sym[0..4].copy_from_slice(&1u32.to_le_bytes());
        sym[4] = 0x12; // STB_GLOBAL | STT_FUNC
        buf.extend_from_slice(&sym);

        buf.extend_from_slice(b"/rustc/test\0");
        buf.extend_from_slice(extra);

        buf.resize((buf.len() + 7) & !7, 0);
        let shoff = buf.len() as u64;
        buf[40..48].copy_from_slice(&shoff.to_le_bytes());

        let mut push_shdr =
            |name: u32, ty: u32, off: u64, size: u64, link: u32, info: u32, entsize: u64| {
                let mut sh = [0u8; 64];
                sh[0..4].copy_from_slice(&name.to_le_bytes());
                sh[4..8].copy_from_slice(&ty.to_le_bytes());
                sh[24..32].copy_from_slice(&off.to_le_bytes());
                sh[32..40].copy_from_slice(&size.to_le_bytes());
                sh[40..44].copy_from_slice(&link.to_le_bytes());
                sh[44..48].copy_from_slice(&info.to_le_bytes());
                sh[56..64].copy_from_slice(&entsize.to_le_bytes());
                buf.extend_from_slice(&sh);
            };

        push_shdr(0, 0, 0, 0, 0, 0, 0);
        push_shdr(1, 3, shstrtab_off, shstrtab.len() as u64, 0, 0, 0);
        push_shdr(11, 3, strtab_off, strtab_size, 0, 0, 0);
        push_shdr(19, 2, symtab_off, 48, 2, 1, 24);
        buf
    }

    #[test]
    fn check_elf_accepts_clean_rust_elf_and_rejects_forbidden_symbols_and_bytes() {
        let clean = test_elf64("vpn_sidecar_main", b"");
        check_elf("vpn-sidecar", &clean).unwrap();

        for sym in [
            "nftnl_table_alloc",
            "mnl_socket_open",
            "OPENSSL_init_ssl",
            "BORINGSSL_self_test",
            "aws_lc_sha256",
            "ring_core_aes",
            "GFp_memcmp",
            "libcrypto_foo",
            "libssl_bar",
        ] {
            let bad_sym = test_elf64(sym, b"");
            let err = check_elf("vpn-sidecar", &bad_sym).unwrap_err();
            assert!(err.contains("forbidden"), "{sym}: {err}");

            let bad_raw = test_elf64("benign_sym", sym.as_bytes());
            let err_raw = check_elf("vpn-sidecar", &bad_raw).unwrap_err();
            assert!(err_raw.contains("forbidden"), "raw {sym}: {err_raw}");
        }
    }

    #[test]
    fn cargo_tree_parser_allows_pure_rust_and_rejects_forbidden_crates() {
        let clean = "vpn-sidecar v0.0.0 (/src)\n├── rustls v0.23.46\n│   └── rustls-webpki v0.103.17\n├── subtle v2.6.1\n";
        assert!(check_cargo_tree_output(clean).is_ok());

        // Substring like "ringbuffer" or "cc-helper" must not false-positive.
        let similar = "vpn-sidecar v0.0.0 (/src)\n├── ringbuffer v0.1.0\n├── cc-helper v0.1.0\n";
        assert!(check_cargo_tree_output(similar).is_ok());

        for crate_name in FORBIDDEN_CRATES {
            let tree = format!("vpn-sidecar v0.0.0 (/src)\n│   └── {crate_name} v1.2.3\n");
            let err = check_cargo_tree_output(&tree).unwrap_err();
            assert!(err.contains(crate_name), "{crate_name}: {err}");
        }
        assert!(check_cargo_tree_output("").is_err());
    }
}
