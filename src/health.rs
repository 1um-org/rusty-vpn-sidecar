//! Tunnel health: fresh when the last WireGuard handshake is recent enough.

use std::time::{Duration, SystemTime};

/// Maximum age of the last handshake before the tunnel counts as unhealthy.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(180);

/// Maximum tolerated future clock skew for handshake timestamps.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(5);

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
                Ok(())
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
}
