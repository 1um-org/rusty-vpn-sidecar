//! Steady-state loop after startup. Every few seconds it checks the WireGuard
//! handshake: while the tunnel is fresh it refreshes the endpoint next hop's
//! neighbour entry on eth0 as NUD_REACHABLE (confirmed, so no ARP probe is
//! sent, yet a gratuitous ARP with a new MAC can still update it), and when the
//! handshake goes stale it re-applies the WireGuard device config. This loop only ever
//! touches the WireGuard device and the neighbour entry; it never changes the
//! kill-switch rules, deletes wg0 or deletes routes. The reply rule and its
//! table do not depend on wg0, so they are left as startup set them. Errors are
//! logged, never fatal.

use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

use crate::health::MAX_HANDSHAKE_AGE;

/// How often the loop checks the handshake.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How long a stale handshake is tolerated before the device config is re-applied.
pub const RECONNECT_AFTER: Duration = Duration::from_secs(180);

/// What the loop does on one tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Nothing,
    Refresh,
    Reestablish,
}

/// Decides the action for one tick. `since_last_reset` is the time since the
/// last re-establish (or since the loop started).
fn decide(
    last_handshake: Option<SystemTime>,
    now: SystemTime,
    since_last_reset: Duration,
) -> Action {
    if crate::health::is_fresh(last_handshake, now, MAX_HANDSHAKE_AGE) {
        Action::Refresh
    } else if since_last_reset >= RECONNECT_AFTER {
        Action::Reestablish
    } else {
        Action::Nothing
    }
}

/// Refreshes the next hop's neighbour entry on eth0 using an open netlink handle.
#[cfg(target_os = "linux")]
async fn refresh_next_hop(nl: &crate::net::Nl, next_hop: Ipv4Addr) -> Result<bool, String> {
    crate::net::refresh_neighbour(nl.handle(), "eth0", next_hop)
        .await
        .map_err(|e| e.to_string())
}

/// Runs the loop until the process exits. `log` receives one line per event.
#[cfg(target_os = "linux")]
pub async fn run(cfg: &crate::config::WgConfig, next_hop: Ipv4Addr, log: &mut dyn FnMut(&str)) {
    let tunnel = crate::tunnel::KernelTunnel::new("wg0");
    let mut nl = match crate::net::Nl::connect() {
        Ok(nl) => Some(nl),
        Err(e) => {
            log(&format!("netlink connect failed: {e}"));
            None
        }
    };
    let mut refreshed_once = false;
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

        match decide(last, SystemTime::now(), last_reset.elapsed()) {
            Action::Nothing => {}
            Action::Refresh => {
                let conn = match nl.as_ref().filter(|n| n.is_alive()) {
                    Some(n) => Ok(n),
                    None => match crate::net::Nl::connect() {
                        Ok(n) => Ok(&*nl.insert(n)),
                        Err(e) => {
                            nl = None;
                            Err(e.to_string())
                        }
                    },
                };
                let res = match conn {
                    Ok(n) => refresh_next_hop(n, next_hop).await,
                    Err(e) => Err(e),
                };
                match res {
                    Ok(true) => {
                        if !refreshed_once {
                            refreshed_once = true;
                            log(&format!(
                                "refreshed endpoint next hop {next_hop} (REACHABLE)"
                            ));
                        }
                    }
                    // No usable neighbour entry this tick; try again on the next one.
                    Ok(false) => {}
                    Err(e) => {
                        nl = None;
                        log(&format!("refresh next hop failed: {e}"));
                    }
                }
            }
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
    fn fresh_handshake_refreshes_every_tick() {
        let n = now();
        let last = Some(n - Duration::from_secs(10));
        assert_eq!(decide(last, n, Duration::ZERO), Action::Refresh);
        assert_eq!(decide(last, n, RECONNECT_AFTER), Action::Refresh);
    }

    #[test]
    fn stale_after_reset_interval_reestablishes() {
        let n = now();
        let last = Some(n - MAX_HANDSHAKE_AGE - Duration::from_secs(1));
        assert_eq!(decide(last, n, RECONNECT_AFTER), Action::Reestablish);
        assert_eq!(decide(None, n, RECONNECT_AFTER), Action::Reestablish);
    }

    #[test]
    fn stale_before_reset_interval_does_nothing() {
        let n = now();
        let last = Some(n - MAX_HANDSHAKE_AGE - Duration::from_secs(1));
        let just_under = RECONNECT_AFTER - Duration::from_secs(1);
        assert_eq!(decide(last, n, just_under), Action::Nothing);
        assert_eq!(decide(None, n, Duration::ZERO), Action::Nothing);
    }
}
