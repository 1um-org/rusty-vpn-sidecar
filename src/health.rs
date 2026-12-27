//! Tunnel health: fresh when the last WireGuard handshake is recent enough
//! and the in-tunnel data plane is not marked degraded.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Maximum age of the last handshake before the tunnel counts as unhealthy.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(180);

/// Maximum tolerated future clock skew for handshake timestamps.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(5);

/// Sidecar-private marker file written while the in-tunnel data plane is
/// unreachable (e.g. consecutive PIA gateway timeouts despite fresh handshakes).
pub const DATA_PLANE_DEGRADED_PATH: &str = "/var/lib/vpn-sidecar/data-plane-degraded";

/// Best-effort marker update for in-tunnel data-plane degradation.
pub fn set_data_plane_degraded(degraded: bool) {
    update_markers(marker_paths(), degraded);
}

fn update_markers(paths: impl IntoIterator<Item = PathBuf>, degraded: bool) {
    for path in paths {
        if degraded {
            if write_marker(&path) {
                break;
            }
        } else {
            let _ = crate::runfile::remove_regular(&path, "data-plane health marker");
        }
    }
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn write_marker(path: &Path) -> bool {
    path.parent()
        .is_some_and(|p| std::fs::create_dir_all(p).is_ok())
        && crate::telemetry_persist::atomic_private(path, b"1\n").is_ok()
}

#[cfg(not(any(target_os = "linux", all(unix, test))))]
fn write_marker(path: &Path) -> bool {
    crate::runfile::write_atomic(path, b"1\n", "data-plane health marker").is_ok()
}

/// True when the daemon has marked the in-tunnel data plane as degraded.
#[must_use]
pub fn is_data_plane_degraded() -> bool {
    any_marker(marker_paths())
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn marker_paths() -> impl Iterator<Item = PathBuf> {
    crate::telemetry_persist::runtime_dirs().map(|dir| dir.join("data-plane-degraded"))
}

#[cfg(not(any(target_os = "linux", all(unix, test))))]
fn marker_paths() -> impl Iterator<Item = PathBuf> {
    std::iter::once(std::env::var_os("VPN_TELEMETRY_RUNTIME_DIR").map_or_else(
        || DATA_PLANE_DEGRADED_PATH.into(),
        |dir| Path::new(&dir).join("data-plane-degraded"),
    ))
}

fn any_marker(paths: impl IntoIterator<Item = PathBuf>) -> bool {
    paths
        .into_iter()
        .any(|path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()))
}

/// True when `last` is present and no older than `max` relative to `now`.
/// Future timestamps beyond `MAX_CLOCK_SKEW` are rejected as skewed.
pub fn is_fresh(last: Option<SystemTime>, now: SystemTime, max: Duration) -> bool {
    match last {
        None => false,
        Some(t) => match now.duration_since(t) {
            Ok(age) => age <= max,
            Err(e) => e.duration() <= max.min(MAX_CLOCK_SKEW),
        },
    }
}

/// Checks the kernel WireGuard device `wg0` for a fresh handshake.
#[cfg(target_os = "linux")]
pub async fn check() -> Result<(), String> {
    use crate::tunnel::HandshakeStatus;

    match crate::tunnel::KernelTunnel::new("wg0")
        .handshake_status()
        .await
        .map_err(|e| e.to_string())?
    {
        HandshakeStatus::Missing => Err("wg0 interface is missing".to_string()),
        HandshakeStatus::Never => Err("no WireGuard handshake has completed".to_string()),
        HandshakeStatus::At(t) => {
            let now = SystemTime::now();
            if is_fresh(Some(t), now, MAX_HANDSHAKE_AGE) {
                if is_data_plane_degraded() {
                    Err("tunnel data plane degraded".to_string())
                } else {
                    Ok(())
                }
            } else if t > now + MAX_CLOCK_SKEW {
                Err("last WireGuard handshake timestamp is in the future".to_string())
            } else {
                Err("last WireGuard handshake is older than 180 s".to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_handshake_is_not_fresh() {
        assert!(!is_fresh(None, SystemTime::now(), MAX_HANDSHAKE_AGE));
    }

    #[test]
    fn recent_handshake_is_fresh() {
        let now = SystemTime::now();
        let last = now - Duration::from_secs(10);
        assert!(is_fresh(Some(last), now, MAX_HANDSHAKE_AGE));
    }

    #[test]
    fn old_handshake_is_not_fresh() {
        let now = SystemTime::now();
        let last = now - Duration::from_secs(181);
        assert!(!is_fresh(Some(last), now, MAX_HANDSHAKE_AGE));
    }

    #[test]
    fn handshake_exactly_at_limit_is_fresh() {
        let now = SystemTime::now();
        let last = now - MAX_HANDSHAKE_AGE;
        assert!(is_fresh(Some(last), now, MAX_HANDSHAKE_AGE));
    }

    #[test]
    fn future_handshake_within_clock_skew_is_fresh() {
        let now = SystemTime::now();
        let last = now + Duration::from_secs(5);
        assert!(is_fresh(Some(last), now, MAX_HANDSHAKE_AGE));
    }

    #[test]
    fn future_handshake_beyond_clock_skew_is_rejected() {
        let now = SystemTime::now();
        assert!(!is_fresh(
            Some(now + Duration::from_secs(6)),
            now,
            MAX_HANDSHAKE_AGE
        ));
        assert!(!is_fresh(
            Some(now + Duration::from_secs(30)),
            now,
            MAX_HANDSHAKE_AGE
        ));
    }

    #[test]
    fn future_handshake_respects_smaller_max() {
        let now = SystemTime::now();
        assert!(!is_fresh(
            Some(now + Duration::from_secs(2)),
            now,
            Duration::from_secs(1)
        ));
        assert!(!is_fresh(
            Some(now + Duration::from_secs(1)),
            now,
            Duration::ZERO
        ));
    }

    #[test]
    fn data_plane_degraded_marker_roundtrip() {
        let dir =
            std::env::temp_dir().join(format!("vpn-sidecar-health-test-{}", std::process::id()));
        let marker = dir.join("sub").join("data-plane-degraded");
        let paths = || [marker.clone()];
        assert!(!any_marker(paths()));
        update_markers(paths(), true);
        assert!(any_marker(paths()));
        update_markers(paths(), false);
        assert!(!any_marker(paths()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn falls_back_to_private_marker_when_preferred_directory_is_unusable() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "vpn-sidecar-health-fallback-{}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        let blocked = dir.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        let fallback = dir.join("run").join("data-plane-degraded");
        let paths = || [blocked.join("data-plane-degraded"), fallback.clone()];
        update_markers(paths(), true);
        assert!(any_marker(paths()));
        assert_eq!(
            fs::metadata(&fallback).unwrap().permissions().mode() & 0o777,
            0o600
        );
        update_markers(paths(), false);
        assert!(!any_marker(paths()));
        fs::remove_dir_all(dir).unwrap();
    }
}
