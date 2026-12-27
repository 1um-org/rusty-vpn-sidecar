//! Publishes the sidecar's network namespace id (`net:[<inode>]`, as
//! `readlink /proc/self/ns/net` shows it) to `netns` next to `PIA_PORT_FILE`.
//!
//! A companion that joins this container's network (`--network container:`)
//! keeps the old namespace when the sidecar restarts: Docker gives the new
//! sidecar a new namespace and never moves the companion. The old one stays
//! drop-all, so nothing leaks, but the companion is offline. Comparing this file
//! with its own `/proc/self/ns/net` lets the companion notice and exit, so its
//! restart policy re-joins the new namespace.

use std::path::{Path, PathBuf};

/// File name of the namespace id, in the same folder as `PIA_PORT_FILE`.
pub const FILE_NAME: &str = "netns";

/// Longest id accepted; `net:[4026531840]` is 16 bytes.
const MAX_ID_LEN: usize = 64;

const WHAT: &str = "netns file";

/// The `netns` path beside `port_file`, or `None` if it has no parent folder.
pub fn path_beside(port_file: &Path) -> Option<PathBuf> {
    port_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(FILE_NAME))
}

/// The `netns` path for the current environment: beside `PIA_PORT_FILE` in PIA
/// mode (port forwarding on or off), `None` for a static config or an invalid
/// environment (startup reports that error).
pub fn path_from_env() -> Option<PathBuf> {
    match crate::env::ResolvedEnv::from_env().ok()?.mode {
        crate::env::VpnMode::Pia(pia) => path_beside(&pia.port_file),
        crate::env::VpnMode::Static { .. } => None,
    }
}

/// This process's network namespace id, for example `net:[4026532771]`.
pub fn current_id() -> Result<String, String> {
    let link = std::fs::read_link("/proc/self/ns/net")
        .map_err(|e| format!("read /proc/self/ns/net: {e}"))?;
    Ok(link.to_string_lossy().into_owned())
}

/// Atomically writes `"{id}\n"` to `dest` (mode `0o644`, no symlinks).
pub fn write(dest: &Path, id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > MAX_ID_LEN || id.chars().any(char::is_control) {
        return Err(format!("invalid network namespace id {id:?}"));
    }
    crate::runfile::write_atomic(dest, format!("{id}\n").as_bytes(), WHAT)
}

/// Writes this process's namespace id to `dest` and returns it.
pub fn publish(dest: &Path) -> Result<String, String> {
    let id = current_id()?;
    write(dest, &id)?;
    Ok(id)
}

/// Removes `dest` if it is a regular file; absent is fine.
pub fn remove(dest: &Path) -> Result<(), String> {
    crate::runfile::remove_regular(dest, WHAT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "vpn-sidecar-netns-test-{}-{seq}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn path_sits_beside_the_port_file() {
        assert_eq!(
            path_beside(Path::new("/run/vpn/forwarded_port")),
            Some(PathBuf::from("/run/vpn/netns"))
        );
        assert_eq!(
            path_beside(Path::new("/forwarded_port")),
            Some(PathBuf::from("/netns"))
        );
        assert_eq!(path_beside(Path::new("forwarded_port")), None);
        assert_eq!(path_beside(Path::new("")), None);
    }

    #[test]
    fn write_replaces_atomically_with_0644_and_remove_is_idempotent() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = temp_dir("write");
        let dest = dir.join(FILE_NAME);
        write(&dest, "net:[4026532771]").unwrap();
        write(&dest, "net:[4026532999]").unwrap();
        assert_eq!(
            std::fs::read_to_string(&dest).unwrap(),
            "net:[4026532999]\n"
        );
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![FILE_NAME]);
        remove(&dest).unwrap();
        remove(&dest).unwrap();
        assert!(!dest.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_rejects_bad_ids_and_symlinks() {
        let dir = temp_dir("reject");
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join(FILE_NAME);
        assert!(write(&dest, "").is_err());
        assert!(write(&dest, "net:[1]\nx").is_err());
        assert!(write(&dest, "net:[1]\rx").is_err());
        assert!(write(&dest, "net:[1]\0x").is_err());
        assert!(write(&dest, "net:[1]\tx").is_err());
        assert!(write(&dest, &"x".repeat(MAX_ID_LEN + 1)).is_err());
        let target = dir.join("target");
        std::fs::write(&target, "untouched\n").unwrap();
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        assert!(write(&dest, "net:[1]").is_err());
        assert!(remove(&dest).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

        let subdir = temp_dir("reject-dir");
        let dest_dir = subdir.join(FILE_NAME);
        std::fs::create_dir_all(&dest_dir).unwrap();
        assert!(write(&dest_dir, "net:[1]").is_err());
        assert!(remove(&dest_dir).is_err());
        assert!(dest_dir.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&subdir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publish_writes_this_process_namespace() {
        let dir = temp_dir("publish");
        let dest = dir.join(FILE_NAME);
        let id = publish(&dest).unwrap();
        assert!(id.starts_with("net:["), "{id}");
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), format!("{id}\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
