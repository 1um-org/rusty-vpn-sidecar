//! Steady-state loop after startup. Every few seconds it checks the WireGuard
//! handshake and refreshes the endpoint next hop's neighbour entry on the
//! outer interface as NUD_REACHABLE (even during tunnel outages so ARP does
//! not expire). When the handshake goes stale (measured by both wall clock and
//! monotonic progression), it re-establishes the tunnel: re-applies the
//! WireGuard device config, sets `wg0` up, and restores its addresses and
//! routes (all idempotent, so a link someone set down recovers in place). If
//! `wg0` disappears, it recreates it the same way. When recreation fails, or
//! [`MAX_REESTABLISH`] re-establishes in a row bring no fresh handshake, it
//! removes the port file, deletes `wg0`, applies `drop_all` and exits with an
//! error, so a restart policy can start a fresh PIA session.

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::time::Duration;
#[cfg(any(target_os = "linux", test))]
use std::time::{Instant, SystemTime};

#[cfg(any(target_os = "linux", test))]
use crate::health::MAX_HANDSHAKE_AGE;
#[cfg(any(target_os = "linux", test))]
use crate::tunnel::HandshakeStatus;

/// How often the loop checks the handshake.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// How long to wait before re-applying config when no handshake has succeeded
/// yet since startup or `wg0` recreation.
pub const INITIAL_RECONNECT_AFTER: Duration = Duration::from_secs(15);

/// How long a stale handshake is tolerated after at least one handshake succeeded.
pub const RECONNECT_AFTER: Duration = Duration::from_secs(180);

/// Re-establish attempts in a row without a fresh handshake before the loop
/// gives up and exits (about 12 min after the tunnel goes stale; about 1 min
/// when no handshake ever succeeded). PIA mode only: a static config without
/// `PersistentKeepalive` may stay idle, and a restart would not change it.
pub const MAX_REESTABLISH: u32 = 3;

/// What the loop does for the tunnel on one tick.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunnelAction {
    Nothing,
    Reestablish,
    Recreate,
    GiveUp,
}

/// Complete decision for one tick.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TickPlan {
    tunnel: TunnelAction,
    refresh_neighbour: bool,
    recovered: bool,
}

/// Formats the redacted normal-level log line for a next-hop neighbour refresh.
#[cfg(any(target_os = "linux", test))]
fn format_next_hop_refreshed(outer_iface: &str) -> String {
    format!("refreshed endpoint next hop on {outer_iface} (REACHABLE)")
}

/// Returns the redacted normal-level log line for active PIA port forwarding.
#[cfg(any(target_os = "linux", test))]
fn format_pf_active() -> &'static str {
    "PIA port forwarding active"
}

/// Tracks both wall-clock and monotonic handshake progress to avoid NTP clock
/// jump stalls and to enable fast initial reconnects.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone)]
struct Watchdog {
    seen_handshake: bool,
    last_seen_sys: Option<SystemTime>,
    last_progress_at: Option<Instant>,
    last_reset: Instant,
    failed_reestablish: u32,
    give_up: bool,
    in_outage: bool,
}

#[cfg(any(target_os = "linux", test))]
impl Watchdog {
    fn new(now: Instant) -> Self {
        Self {
            seen_handshake: false,
            last_seen_sys: None,
            last_progress_at: None,
            last_reset: now,
            failed_reestablish: 0,
            give_up: true,
            in_outage: false,
        }
    }

    /// Whether [`MAX_REESTABLISH`] failed attempts end the loop (PIA mode).
    fn with_give_up(mut self, give_up: bool) -> Self {
        self.give_up = give_up;
        self
    }

    fn mark_recreated(&mut self, now: Instant) {
        self.seen_handshake = false;
        self.last_seen_sys = None;
        self.last_progress_at = None;
        self.last_reset = now;
        self.failed_reestablish = 0;
    }

    /// Counts one more re-establish; past [`MAX_REESTABLISH`] it is time to give up.
    fn next_reestablish(&mut self, now_mono: Instant) -> TunnelAction {
        self.last_reset = now_mono;
        self.failed_reestablish = self.failed_reestablish.saturating_add(1);
        if self.give_up && self.failed_reestablish > MAX_REESTABLISH {
            TunnelAction::GiveUp
        } else {
            TunnelAction::Reestablish
        }
    }

    fn reconnect_threshold(&self) -> Duration {
        if self.seen_handshake {
            RECONNECT_AFTER
        } else {
            INITIAL_RECONNECT_AFTER
        }
    }

    fn plan(
        &mut self,
        status: HandshakeStatus,
        now_sys: SystemTime,
        now_mono: Instant,
    ) -> TickPlan {
        let mut recovered = false;
        let tunnel = match status {
            HandshakeStatus::Missing => {
                self.in_outage = true;
                TunnelAction::Recreate
            }
            HandshakeStatus::Never => {
                if now_mono.saturating_duration_since(self.last_reset) >= self.reconnect_threshold()
                {
                    self.in_outage = true;
                    self.next_reestablish(now_mono)
                } else {
                    TunnelAction::Nothing
                }
            }
            HandshakeStatus::At(hs_sys) => {
                let sys_fresh = crate::health::is_fresh(Some(hs_sys), now_sys, MAX_HANDSHAKE_AGE);
                if sys_fresh && self.last_seen_sys != Some(hs_sys) {
                    self.seen_handshake = true;
                    self.failed_reestablish = 0;
                    self.last_seen_sys = Some(hs_sys);
                    let initial_age = now_sys.duration_since(hs_sys).unwrap_or(Duration::ZERO);
                    self.last_progress_at =
                        Some(now_mono.checked_sub(initial_age).unwrap_or(now_mono));
                }
                let mono_fresh = self
                    .last_progress_at
                    .is_some_and(|p| now_mono.saturating_duration_since(p) <= MAX_HANDSHAKE_AGE);
                if sys_fresh && mono_fresh {
                    if self.in_outage {
                        self.in_outage = false;
                        recovered = true;
                    }
                    TunnelAction::Nothing
                } else {
                    self.in_outage = true;
                    if now_mono.saturating_duration_since(self.last_reset)
                        >= self.reconnect_threshold()
                    {
                        self.next_reestablish(now_mono)
                    } else {
                        TunnelAction::Nothing
                    }
                }
            }
        };
        TickPlan {
            tunnel,
            refresh_neighbour: true,
            recovered,
        }
    }
}

/// Refreshes the next hop's neighbour entry on `outer_iface` using an open netlink handle.
#[cfg(target_os = "linux")]
async fn refresh_next_hop(
    nl: &crate::net::Nl,
    outer_iface: &str,
    next_hop: Ipv4Addr,
) -> Result<bool, String> {
    crate::net::refresh_neighbour(nl.handle(), outer_iface, next_hop)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(target_os = "linux")]
fn ensure_nl(nl: &mut Option<crate::net::Nl>) -> Result<&crate::net::Nl, String> {
    if !nl.as_ref().is_some_and(|n| n.is_alive()) {
        *nl = None;
        let conn = crate::net::Nl::connect().map_err(|e| e.to_string())?;
        *nl = Some(conn);
    }
    Ok(nl.as_ref().expect("netlink handle just initialized"))
}

#[cfg(target_os = "linux")]
async fn do_refresh(
    nl: &mut Option<crate::net::Nl>,
    outer_iface: &str,
    next_hop: Ipv4Addr,
    refreshed_once: &mut bool,
    log: &mut dyn FnMut(&str),
) {
    let res = match ensure_nl(nl) {
        Ok(conn) => refresh_next_hop(conn, outer_iface, next_hop).await,
        Err(e) => Err(e),
    };
    match res {
        Ok(true) => {
            if !*refreshed_once {
                *refreshed_once = true;
                log(&format_next_hop_refreshed(outer_iface));
            }
        }
        // No usable neighbour entry this tick; try again on the next one.
        Ok(false) => {}
        Err(e) => {
            *nl = None;
            log(&format!("refresh next hop failed: {e}"));
        }
    }
}

/// Brings `wg0` to the configured state: creates it if missing, re-applies the
/// device config, sets it up, and restores addresses and routes. Every step is
/// idempotent, so it also repairs a link that was set down.
#[cfg(target_os = "linux")]
async fn recreate_tunnel(
    tunnel: &mut crate::tunnel::KernelTunnel,
    cfg: &crate::config::WgConfig,
    nl: &mut Option<crate::net::Nl>,
) -> Result<(), String> {
    tunnel.up(cfg).await.map_err(|e| e.to_string())?;
    let conn = ensure_nl(nl)?;
    let h = conn.handle();
    if let Err(e) = crate::net::add_addresses(h, "wg0", &cfg.interface.addresses).await {
        *nl = None;
        return Err(e.to_string());
    }
    if let Err(e) =
        crate::net::apply_tunnel_routing(h, "wg0", crate::tunnel::kernel::WG_FWMARK).await
    {
        *nl = None;
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn emergency_fail_closed(
    tunnel: &mut crate::tunnel::KernelTunnel,
    pf_mgr: Option<&mut crate::pia::pf::PfManager>,
    log: &mut dyn FnMut(&str),
) {
    if let Some(mgr) = pf_mgr {
        if let Err(pe) = mgr.clear_and_remove_port_file() {
            log(&format!("remove PIA port file failed: {pe}"));
        }
    }
    let _ = tunnel.down().await;
    if let Err(fe) = crate::firewall::apply_drop_all() {
        log(&format!("drop-all fallback failed: {fe}"));
    }
}

#[cfg(target_os = "linux")]
async fn step_pf(
    mgr: &mut crate::pia::pf::PfManager,
    tunnel: &mut crate::tunnel::KernelTunnel,
    log: &mut dyn FnMut(&str),
) -> Result<tokio::time::Instant, String> {
    let prev_port = mgr.active_port();
    match mgr.step().await {
        Ok(port) => {
            if port != prev_port && port.is_some() {
                log(format_pf_active());
            }
        }
        Err(failure) => {
            if let Some(fw_err) = failure.fw_err {
                log(&format!(
                    "PIA port forwarding firewall rollback failed ({}): {fw_err}",
                    failure.cause
                ));
                emergency_fail_closed(tunnel, Some(mgr), log).await;
                return Err(format!(
                    "PIA port forwarding firewall rollback failed ({}): {fw_err}",
                    failure.cause
                ));
            }
            if let Some(file_err) = failure.file_err {
                log(&format!(
                    "PIA port forwarding port file removal warning: {file_err}"
                ));
            }
            log(&format!(
                "PIA port forwarding failed (closed): {}",
                failure.cause
            ));
        }
    }
    Ok(tokio::time::Instant::now() + mgr.next_interval())
}

/// Runs the watchdog loop (and optional PIA port-forwarding lifecycle) until
/// tunnel recreation fails closed or the task is cancelled.
#[cfg(target_os = "linux")]
pub async fn run(
    cfg: &crate::config::WgConfig,
    next_hop: Ipv4Addr,
    outer_iface: &str,
    pf: Option<crate::pia::pf::PfConfig>,
    give_up: bool,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let mut tunnel = crate::tunnel::KernelTunnel::new("wg0");
    let mut nl = match crate::net::Nl::connect() {
        Ok(nl) => Some(nl),
        Err(e) => {
            log(&format!("netlink connect failed: {e}"));
            None
        }
    };
    let mut refreshed_once = false;
    let mut watchdog = Watchdog::new(Instant::now()).with_give_up(give_up);
    let mut pf_mgr = pf.map(crate::pia::pf::PfManager::new);
    let mut next_pf_at = match pf_mgr.as_mut() {
        Some(mgr) => Some(step_pf(mgr, &mut tunnel, log).await?),
        None => None,
    };

    let mut ticker = tokio::time::interval(CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let pf_sleep = async {
            match next_pf_at {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        enum Event {
            WatchdogTick,
            PfTick,
        }

        let event = tokio::select! {
            _ = ticker.tick() => Event::WatchdogTick,
            _ = pf_sleep, if pf_mgr.is_some() => Event::PfTick,
        };

        match event {
            Event::PfTick => {
                if let Some(mgr) = pf_mgr.as_mut() {
                    next_pf_at = Some(step_pf(mgr, &mut tunnel, log).await?);
                }
            }
            Event::WatchdogTick => {
                let status = match tunnel.handshake_status().await {
                    Ok(s) => s,
                    Err(e) => {
                        log(&format!("handshake check failed: {e}"));
                        do_refresh(&mut nl, outer_iface, next_hop, &mut refreshed_once, log).await;
                        continue;
                    }
                };

                let plan = watchdog.plan(status, SystemTime::now(), Instant::now());
                if plan.recovered {
                    log("handshake fresh, tunnel recovered");
                }
                match plan.tunnel {
                    TunnelAction::Nothing => {}
                    TunnelAction::Reestablish => {
                        log("handshake stale, re-establishing tunnel");
                        if let Err(e) = recreate_tunnel(&mut tunnel, cfg, &mut nl).await {
                            log(&format!("re-establish failed: {e}"));
                        }
                    }
                    TunnelAction::GiveUp => {
                        let msg = format!(
                            "no WireGuard handshake after {MAX_REESTABLISH} re-establish attempts; \
                             exiting so a restart can start a fresh session"
                        );
                        log(&msg);
                        emergency_fail_closed(&mut tunnel, pf_mgr.as_mut(), log).await;
                        return Err(msg);
                    }
                    TunnelAction::Recreate => {
                        log("wg0 missing, recreating tunnel");
                        if let Err(e) = recreate_tunnel(&mut tunnel, cfg, &mut nl).await {
                            log(&format!("wg0 recreation failed: {e}"));
                            emergency_fail_closed(&mut tunnel, pf_mgr.as_mut(), log).await;
                            return Err(format!("wg0 recreation failed: {e}"));
                        }
                        watchdog.mark_recreated(Instant::now());
                        log("wg0 recreated");
                        if let Some(mgr) = pf_mgr.as_mut() {
                            next_pf_at = Some(step_pf(mgr, &mut tunnel, log).await?);
                        }
                    }
                }

                if plan.refresh_neighbour {
                    do_refresh(&mut nl, outer_iface, next_hop, &mut refreshed_once, log).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initial_never_handshake_triggers_fast_reconnect_at_15s() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        let before = wd.plan(
            HandshakeStatus::Never,
            s0 + Duration::from_secs(10),
            m0 + Duration::from_secs(10),
        );
        assert_eq!(before.tunnel, TunnelAction::Nothing);
        assert!(before.refresh_neighbour);

        let at_limit = wd.plan(
            HandshakeStatus::Never,
            s0 + INITIAL_RECONNECT_AFTER,
            m0 + INITIAL_RECONNECT_AFTER,
        );
        assert_eq!(at_limit.tunnel, TunnelAction::Reestablish);
        assert!(at_limit.refresh_neighbour);

        // Still no handshake after initial re-establish: waits another 15s, not 180s.
        let right_after = wd.plan(
            HandshakeStatus::Never,
            s0 + INITIAL_RECONNECT_AFTER + Duration::from_secs(5),
            m0 + INITIAL_RECONNECT_AFTER + Duration::from_secs(5),
        );
        assert_eq!(right_after.tunnel, TunnelAction::Nothing);

        let second = wd.plan(
            HandshakeStatus::Never,
            s0 + INITIAL_RECONNECT_AFTER * 2,
            m0 + INITIAL_RECONNECT_AFTER * 2,
        );
        assert_eq!(second.tunnel, TunnelAction::Reestablish);
    }

    #[test]
    fn gives_up_after_max_reestablish_when_no_handshake_ever_succeeds() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);
        let mut t = m0;
        for _ in 0..MAX_REESTABLISH {
            t += INITIAL_RECONNECT_AFTER;
            assert_eq!(
                wd.plan(HandshakeStatus::Never, s0, t).tunnel,
                TunnelAction::Reestablish
            );
        }
        t += INITIAL_RECONNECT_AFTER;
        assert_eq!(
            wd.plan(HandshakeStatus::Never, s0, t).tunnel,
            TunnelAction::GiveUp
        );
    }

    #[test]
    fn static_mode_never_gives_up_and_recreate_resets_the_count() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0).with_give_up(false);
        let mut t = m0;
        for _ in 0..=MAX_REESTABLISH * 2 {
            t += INITIAL_RECONNECT_AFTER;
            assert_eq!(
                wd.plan(HandshakeStatus::Never, s0, t).tunnel,
                TunnelAction::Reestablish
            );
        }

        let mut wd = Watchdog::new(m0);
        let mut t = m0;
        for _ in 0..MAX_REESTABLISH {
            t += INITIAL_RECONNECT_AFTER;
            wd.plan(HandshakeStatus::Never, s0, t);
        }
        wd.mark_recreated(t);
        t += INITIAL_RECONNECT_AFTER;
        assert_eq!(
            wd.plan(HandshakeStatus::Never, s0, t).tunnel,
            TunnelAction::Reestablish
        );
    }

    #[test]
    fn fresh_handshake_resets_the_give_up_count() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);
        let mut t = m0;
        for _ in 0..MAX_REESTABLISH {
            t += INITIAL_RECONNECT_AFTER;
            assert_eq!(
                wd.plan(HandshakeStatus::Never, s0, t).tunnel,
                TunnelAction::Reestablish
            );
        }
        let hs = s0 + (t - m0);
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs), hs, t).tunnel,
            TunnelAction::Nothing
        );

        // The tunnel goes stale again: MAX_REESTABLISH more tries before giving up.
        let start = t;
        let at = |mono: Instant| hs + (mono - start);
        let mut now = start + Duration::from_secs(1);
        for _ in 0..MAX_REESTABLISH {
            now += RECONNECT_AFTER;
            assert_eq!(
                wd.plan(HandshakeStatus::At(hs), at(now), now).tunnel,
                TunnelAction::Reestablish
            );
        }
        now += RECONNECT_AFTER;
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs), at(now), now).tunnel,
            TunnelAction::GiveUp
        );
    }

    #[test]
    fn post_handshake_stale_waits_180s_before_reestablish() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        let hs = s0 + Duration::from_secs(5);
        let healthy = wd.plan(HandshakeStatus::At(hs), hs, m0 + Duration::from_secs(5));
        assert_eq!(healthy.tunnel, TunnelAction::Nothing);
        assert!(healthy.refresh_neighbour);

        // Stale at +186s relative to handshake, but < 180s since reset?Wait: m0 + 186s >= 180s!
        // Check 179s since m0 with handshake expired (say handshake was at s0 - 10s?):
        let mut wd2 = Watchdog::new(m0);
        let old_hs = s0;
        assert_eq!(
            wd2.plan(
                HandshakeStatus::At(old_hs),
                s0 + Duration::from_secs(10),
                m0 + Duration::from_secs(10),
            )
            .tunnel,
            TunnelAction::Nothing
        );
        // At m0 + 179s (wall clock s0 + 190s -> stale), still < 180s since m0 reset.
        let wait = wd2.plan(
            HandshakeStatus::At(old_hs),
            s0 + Duration::from_secs(190),
            m0 + Duration::from_secs(179),
        );
        assert_eq!(wait.tunnel, TunnelAction::Nothing);
        assert!(wait.refresh_neighbour);

        // At m0 + 180s, triggers Reestablish.
        let reest = wd2.plan(
            HandshakeStatus::At(old_hs),
            s0 + Duration::from_secs(191),
            m0 + RECONNECT_AFTER,
        );
        assert_eq!(reest.tunnel, TunnelAction::Reestablish);
        assert!(reest.refresh_neighbour);
    }

    #[test]
    fn backward_clock_skew_beyond_5s_is_not_healthy_and_recovers() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        // Handshake completes at s0 + 10s.
        let hs = s0 + Duration::from_secs(10);
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs), hs, m0 + Duration::from_secs(10))
                .tunnel,
            TunnelAction::Nothing
        );

        // Wall clock steps backward 30s (`now_sys = s0 - 20s`, `hs > now_sys + 5s`).
        // Before 180s: wait (still refreshes neighbour).
        let skewed_early = wd.plan(
            HandshakeStatus::At(hs),
            s0 - Duration::from_secs(20),
            m0 + Duration::from_secs(60),
        );
        assert_eq!(skewed_early.tunnel, TunnelAction::Nothing);
        assert!(skewed_early.refresh_neighbour);

        // At 180s monotonic: triggers Reestablish despite hs > now_sys.
        let skewed_reest = wd.plan(
            HandshakeStatus::At(hs),
            s0 - Duration::from_secs(10),
            m0 + RECONNECT_AFTER,
        );
        assert_eq!(skewed_reest.tunnel, TunnelAction::Reestablish);
        assert!(skewed_reest.refresh_neighbour);
    }

    #[test]
    fn monotonic_tracking_catches_stale_handshake_when_wall_clock_stalls_or_creeps_back() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        let hs = s0 + Duration::from_secs(5);
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs), hs, m0 + Duration::from_secs(5))
                .tunnel,
            TunnelAction::Nothing
        );

        // Wall clock stays within 2s of `hs` (e.g. NTP slewing/stepping backward repeatedly),
        // so `is_fresh` alone would return true forever. Monotonic elapsed reaches 181s -> stale!
        let mono_at_limit =
            m0 + Duration::from_secs(5) + MAX_HANDSHAKE_AGE + Duration::from_secs(1);
        let plan = wd.plan(
            HandshakeStatus::At(hs),
            hs + Duration::from_secs(2),
            mono_at_limit,
        );
        assert_eq!(plan.tunnel, TunnelAction::Reestablish);
        assert!(plan.refresh_neighbour);
    }

    #[test]
    fn backward_clock_jump_with_new_handshake_updates_monotonic_progress() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        let hs1 = s0 + Duration::from_secs(100);
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs1), hs1, m0 + Duration::from_secs(10))
                .tunnel,
            TunnelAction::Nothing
        );

        // Clock jumped backward 60s and peer completed a new handshake at `s0 + 45s` (`!= hs1`).
        let hs2 = s0 + Duration::from_secs(45);
        let m2 = m0 + Duration::from_secs(180);
        assert_eq!(
            wd.plan(HandshakeStatus::At(hs2), hs2 + Duration::from_secs(1), m2)
                .tunnel,
            TunnelAction::Nothing
        );

        // Because `hs2` updated `last_progress_at` at `m2 - 1s`, 10s later it is still healthy.
        assert_eq!(
            wd.plan(
                HandshakeStatus::At(hs2),
                hs2 + Duration::from_secs(11),
                m2 + Duration::from_secs(10),
            )
            .tunnel,
            TunnelAction::Nothing
        );
    }

    #[test]
    fn missing_wg0_triggers_recreate_and_resets_initial_reconnect_window() {
        let m0 = Instant::now();
        let s0 = SystemTime::now();
        let mut wd = Watchdog::new(m0);

        // Seen a handshake earlier.
        assert_eq!(
            wd.plan(HandshakeStatus::At(s0), s0, m0 + Duration::from_secs(1))
                .tunnel,
            TunnelAction::Nothing
        );

        // Interface disappears -> immediate Recreate + neighbour refresh.
        let plan = wd.plan(
            HandshakeStatus::Missing,
            s0 + Duration::from_secs(5),
            m0 + Duration::from_secs(5),
        );
        assert_eq!(plan.tunnel, TunnelAction::Recreate);
        assert!(plan.refresh_neighbour);

        // After recreation succeeds, initial handshake failure uses 15s fast reconnect again.
        let m_rec = m0 + Duration::from_secs(6);
        wd.mark_recreated(m_rec);
        let after_rec = wd.plan(
            HandshakeStatus::Never,
            s0 + Duration::from_secs(21),
            m_rec + INITIAL_RECONNECT_AFTER,
        );
        assert_eq!(after_rec.tunnel, TunnelAction::Reestablish);
        assert!(!after_rec.recovered);

        // Fresh handshake closes the outage and emits recovery once.
        let hs_new = s0 + Duration::from_secs(25);
        let rec = wd.plan(
            HandshakeStatus::At(hs_new),
            hs_new,
            m_rec + INITIAL_RECONNECT_AFTER + Duration::from_secs(4),
        );
        assert!(rec.recovered);
        assert!(
            !wd.plan(
                HandshakeStatus::At(hs_new),
                hs_new + Duration::from_secs(5),
                m_rec + INITIAL_RECONNECT_AFTER + Duration::from_secs(9),
            )
            .recovered
        );
    }

    #[test]
    fn runtime_normal_logs_redact_next_hop_ip_and_forwarded_port() {
        let hop_log = format_next_hop_refreshed("eth0");
        assert!(hop_log.contains("refreshed endpoint next hop"));
        assert!(hop_log.contains("(REACHABLE)"));
        assert!(!hop_log.contains("198.51.100.77"));
        assert!(!hop_log.contains("192.0.2.1"));

        let pf_log = format_pf_active();
        assert_eq!(pf_log, "PIA port forwarding active");
        assert!(!pf_log.contains("42424"));
        assert!(!pf_log.chars().any(|c| c.is_ascii_digit()));
    }
}
