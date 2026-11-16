//! T11: see tests/harness/DESIGN.md section 5.
use crate::boundary;
use crate::docker;
use crate::{log, Result};
use std::path::{Path, PathBuf};

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let image = docker::sidecar_image();
    log(&format!("T11: inspecting image {image}"));
    let mut problems = Vec::new();
    if let Err(e) = boundary::check_image(&image) {
        problems.push(e);
    }
    if let Err(e) = check_readme() {
        problems.push(e);
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

/// The product README must list the non-Rust dependencies (see boundary::check_readme).
fn check_readme() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|e| format!("workspace root: {e}"))?;
    let candidates: [PathBuf; 2] = [root.join("crates/vpn-sidecar/README.md"), root.join("README.md")];
    let path = candidates
        .iter()
        .find(|p| p.is_file())
        .ok_or_else(|| "README.md not found (looked in crates/vpn-sidecar/ and repo root)".to_string())?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    boundary::check_readme(&text)
}
