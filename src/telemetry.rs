//! Read-only, local WireGuard health snapshot. Never serialize a device or a peer.
use crate::health::{is_fresh, MAX_CLOCK_SKEW, MAX_HANDSHAKE_AGE};
use crate::tunnel::HandshakeStatus;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[must_use]
pub fn snapshot(status: HandshakeStatus, now: SystemTime) -> Value {
    let (state, age) = match status {
        HandshakeStatus::Missing => ("missing", None),
        HandshakeStatus::Never => ("never", None),
        HandshakeStatus::At(t) if t > now + MAX_CLOCK_SKEW => ("clock_skew", None),
        HandshakeStatus::At(t) => {
            let age = now.duration_since(t).unwrap_or_default().as_secs();
            let state = if is_fresh(Some(t), now, MAX_HANDSHAKE_AGE) {
                "fresh"
            } else {
                "stale"
            };
            (state, Some(age))
        }
    };
    json!({
        "schema_version": 1,
        "captured_unix_s": now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()),
        "handshake_state": state,
        "handshake_age_s": age,
        "healthy": state == "fresh",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn snapshot_is_allowlisted_and_tracks_health_boundaries() {
        let now = UNIX_EPOCH + Duration::from_secs(1000);
        for (status, state, age) in [
            (HandshakeStatus::Missing, "missing", None),
            (HandshakeStatus::Never, "never", None),
            (
                HandshakeStatus::At(now - MAX_HANDSHAKE_AGE),
                "fresh",
                Some(180),
            ),
            (
                HandshakeStatus::At(now - Duration::from_secs(181)),
                "stale",
                Some(181),
            ),
            (
                HandshakeStatus::At(now + Duration::from_secs(6)),
                "clock_skew",
                None,
            ),
        ] {
            assert_eq!(
                snapshot(status, now),
                json!({
                    "schema_version":1, "captured_unix_s":1000,
                    "handshake_state":state, "handshake_age_s":age,
                    "healthy":state=="fresh"
                })
            );
        }
    }
}
