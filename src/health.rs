//! Tunnel health: fresh when the last WireGuard handshake is recent enough.

use std::time::{Duration, SystemTime};

/// Maximum age of the last handshake before the tunnel counts as unhealthy.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(180);

/// True when `last` is present and no older than `max` relative to `now`.
/// A handshake time in the future counts as fresh.
pub fn is_fresh(last: Option<SystemTime>, now: SystemTime, max: Duration) -> bool {
    match last {
        None => false,
        Some(t) => match now.duration_since(t) {
            Ok(age) => age <= max,
            Err(_) => true,
        },
    }
}

/// Checks the kernel WireGuard device `wg0` for a fresh handshake.
#[cfg(target_os = "linux")]
pub async fn check() -> Result<(), String> {
    use crate::tunnel::Tunnel as _;

    let last = crate::tunnel::KernelTunnel::new("wg0")
        .last_handshake()
        .await
        .map_err(|e| e.to_string())?;
    if is_fresh(last, SystemTime::now(), MAX_HANDSHAKE_AGE) {
        Ok(())
    } else if last.is_none() {
        Err("no WireGuard handshake has completed".to_string())
    } else {
        Err("last WireGuard handshake is older than 180 s".to_string())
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
    fn future_handshake_is_fresh() {
        let now = SystemTime::now();
        let last = now + Duration::from_secs(30);
        assert!(is_fresh(Some(last), now, MAX_HANDSHAKE_AGE));
    }
}
