//! Steady-state loop after startup. Every few seconds it checks the WireGuard
//! handshake: once the tunnel is fresh it pins the gateway neighbour entry
//! (so the torrent path cannot be redirected by ARP), and when the handshake
//! goes stale it re-applies the WireGuard device config. This loop only ever
//! touches the WireGuard device and the neighbour entry; it never changes the
//! kill-switch rules, deletes wg0 or deletes routes. Errors are logged, never
//! fatal.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::health::MAX_HANDSHAKE_AGE;

/// How often the loop checks the handshake.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How long a stale handshake is tolerated before the device config is re-applied.
pub const RECONNECT_AFTER: Duration = Duration::from_secs(180);

/// What the loop does on one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Nothing,
    Pin,
    Reestablish,
}

/// Decides the action for one tick. `since_last_reset` is the time since the
/// last re-establish (or since the loop started).
pub fn decide(
    last_handshake: Option<SystemTime>,
    now: SystemTime,
    since_last_reset: Duration,
    pinned: bool,
) -> Action {
    if crate::health::is_fresh(last_handshake, now, MAX_HANDSHAKE_AGE) {
        if pinned {
            Action::Nothing
        } else {
            Action::Pin
        }
    } else if since_last_reset >= RECONNECT_AFTER {
        Action::Reestablish
    } else {
        Action::Nothing
    }
}

/// Pins the gateway neighbour on eth0 once. Opens and closes its own netlink
/// connection so a dropped connection cannot wedge the loop.
#[cfg(target_os = "linux")]
async fn pin_next_hop(gateway: Ipv4Addr) -> Result<bool, String> {
    let (conn, h, _) = rtnetlink::new_connection().map_err(|e| format!("netlink: {e}"))?;
    let task = tokio::spawn(conn);
    let result = crate::net::pin_neighbour(&h, "eth0", gateway)
        .await
        .map_err(|e| e.to_string());
    task.abort();
    result
}

/// Runs the loop until the process exits. `log` receives one line per event.
#[cfg(target_os = "linux")]
pub async fn run(cfg: &crate::config::WgConfig, gateway: Ipv4Addr, log: &mut dyn FnMut(&str)) {
    use crate::tunnel::Tunnel as _;

    let tunnel = crate::tunnel::KernelTunnel::new("wg0");
    let mut pinned = false;
    let mut last_reset = std::time::Instant::now();
    let mut ticker = tokio::time::interval(CHECK_INTERVAL);

    loop {
        ticker.tick().await;

        let last = match tunnel.last_handshake().await {
            Ok(t) => t,
            Err(e) => {
                log(&format!("handshake check failed: {e}"));
                continue;
            }
        };

        match decide(last, SystemTime::now(), last_reset.elapsed(), pinned) {
            Action::Nothing => {}
            Action::Pin => match pin_next_hop(gateway).await {
                Ok(true) => {
                    pinned = true;
                    log(&format!("pinned endpoint next hop {gateway}"));
                }
                // No usable neighbour entry yet; retry on the next tick.
                Ok(false) => {}
                Err(e) => log(&format!("pin next hop failed: {e}")),
            },
            Action::Reestablish => {
                log("handshake stale, re-establishing tunnel");
                if let Err(e) = tunnel.reapply(cfg) {
                    log(&format!("re-establish failed: {e}"));
                }
                last_reset = std::time::Instant::now();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::MAX_HANDSHAKE_AGE;

    fn now() -> SystemTime {
        SystemTime::now()
    }

    #[test]
    fn fresh_and_unpinned_pins() {
        let n = now();
        let last = Some(n - Duration::from_secs(10));
        assert_eq!(decide(last, n, Duration::ZERO, false), Action::Pin);
    }

    #[test]
    fn fresh_and_pinned_does_nothing() {
        let n = now();
        let last = Some(n - Duration::from_secs(10));
        assert_eq!(decide(last, n, Duration::ZERO, true), Action::Nothing);
    }

    #[test]
    fn stale_after_reset_interval_reestablishes() {
        let n = now();
        let last = Some(n - MAX_HANDSHAKE_AGE - Duration::from_secs(1));
        assert_eq!(decide(last, n, RECONNECT_AFTER, true), Action::Reestablish);
        assert_eq!(decide(None, n, RECONNECT_AFTER, false), Action::Reestablish);
    }

    #[test]
    fn stale_before_reset_interval_does_nothing() {
        let n = now();
        let last = Some(n - MAX_HANDSHAKE_AGE - Duration::from_secs(1));
        let just_under = RECONNECT_AFTER - Duration::from_secs(1);
        assert_eq!(decide(last, n, just_under, true), Action::Nothing);
        assert_eq!(decide(None, n, Duration::ZERO, false), Action::Nothing);
    }
}
