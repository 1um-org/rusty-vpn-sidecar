//! Integration tests for the `netns` rejoin and coordinated recreate contract
//! between `rusty-vpn-sidecar` and `rusty-transmission`.
//!
//! Runs without Docker or root privileges (`cargo test --locked --test netns_rejoin`).

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vpn_sidecar::netns;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vpn-sidecar-netns-rejoin-{}-{seq}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn read_netns(path: &Path) -> Option<String> {
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn companion_detects_mismatch(netns_path: &Path, companion_own_netns: &str) -> bool {
    matches!(
        read_netns(netns_path),
        Some(sidecar_netns) if sidecar_netns != companion_own_netns
    )
}

#[test]
fn startup_publish_restart_overwrite_and_companion_mismatch_detection() {
    let dir = TempDir::new("restart-rejoin");
    let port_file = dir.path().join("forwarded_port");
    let netns_path = netns::path_beside(&port_file).expect("port file has parent dir");
    assert_eq!(netns_path, dir.path().join(netns::FILE_NAME));

    // 1. Initial sidecar startup publishes its netns before PIA login.
    let initial_ns = "net:[4026532001]";
    netns::write(&netns_path, initial_ns).unwrap();
    assert_eq!(
        std::fs::read_to_string(&netns_path).unwrap(),
        format!("{initial_ns}\n")
    );
    let mode = std::fs::metadata(&netns_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);

    // Companion in the same netns sees a match (no rejoin).
    assert!(!companion_detects_mismatch(&netns_path, initial_ns));

    // 2. Plain sidecar restart (tunnel failure/crash/reboot) gets a new Docker netns
    //    and overwrites /run/vpn/netns atomically.
    let restarted_ns = "net:[4026532999]";
    netns::write(&netns_path, restarted_ns).unwrap();
    assert_eq!(
        std::fs::read_to_string(&netns_path).unwrap(),
        format!("{restarted_ns}\n")
    );
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec![netns::FILE_NAME]);

    // Companion still pinned to the old netns detects the mismatch (`netns_rejoin`).
    assert!(companion_detects_mismatch(&netns_path, initial_ns));

    // Once companion restarts into the new netns, they match again.
    assert!(!companion_detects_mismatch(&netns_path, restarted_ns));

    // 3. Graceful shutdown removes the netns file cleanly.
    netns::remove(&netns_path).unwrap();
    assert!(!netns_path.exists());
    assert!(!companion_detects_mismatch(&netns_path, restarted_ns));
}

#[test]
fn coordinated_recreate_replaces_stale_netns_before_login() {
    let dir = TempDir::new("stale-recreate");
    let netns_path = dir.path().join(netns::FILE_NAME);

    // Simulate a stale file left on the shared volume after an unclean kill (SIGKILL).
    let stale_ns = "net:[4026531111]";
    netns::write(&netns_path, stale_ns).unwrap();

    // Coordinated recreate / fresh startup overwrites the stale id before PIA login.
    let fresh_ns = "net:[4026533333]";
    netns::write(&netns_path, fresh_ns).unwrap();
    assert_eq!(read_netns(&netns_path).as_deref(), Some(fresh_ns));
    let mode = std::fs::metadata(&netns_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);

    // Startup failure or graceful shutdown removes the file so no stale id lingers.
    netns::remove(&netns_path).unwrap();
    netns::remove(&netns_path).unwrap();
    assert!(!netns_path.exists());
}

#[test]
fn non_regular_and_symlink_safety_on_shared_volume() {
    let dir = TempDir::new("safety");
    let netns_path = dir.path().join(netns::FILE_NAME);

    // Symlink at netns must be refused by both write and remove.
    let target = dir.path().join("target");
    std::fs::write(&target, "untouched\n").unwrap();
    std::os::unix::fs::symlink(&target, &netns_path).unwrap();
    assert!(netns::write(&netns_path, "net:[4026534000]").is_err());
    assert!(netns::remove(&netns_path).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
    std::fs::remove_file(&netns_path).unwrap();

    // Directory at netns must be refused by both write and remove.
    std::fs::create_dir(&netns_path).unwrap();
    assert!(netns::write(&netns_path, "net:[4026534000]").is_err());
    assert!(netns::remove(&netns_path).is_err());
    assert!(netns_path.is_dir());
    std::fs::remove_dir(&netns_path).unwrap();

    // Invalid ids never clobber an existing valid netns file.
    netns::write(&netns_path, "net:[4026534001]").unwrap();
    for bad in ["", "net:[1]\n2", "net:[1]\r", "net:[1]\0", &"x".repeat(65)] {
        assert!(netns::write(&netns_path, bad).is_err());
    }
    assert_eq!(read_netns(&netns_path).as_deref(), Some("net:[4026534001]"));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_publish_writes_and_removes_proc_self_ns_net() {
    let dir = TempDir::new("linux-publish");
    let netns_path = dir.path().join(netns::FILE_NAME);

    let published = netns::publish(&netns_path).unwrap();
    let current = netns::current_id().unwrap();
    assert_eq!(published, current);
    assert!(published.starts_with("net:[") && published.ends_with(']'));
    assert_eq!(read_netns(&netns_path).as_deref(), Some(current.as_str()));

    netns::remove(&netns_path).unwrap();
    assert!(!netns_path.exists());
}
