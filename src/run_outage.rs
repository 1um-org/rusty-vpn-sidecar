//! Outage transition tracking, PF data-plane watchdog, and RX stall watchdog.

use super::{
    TickPlan, TunnelAction, CHECK_INTERVAL, PF_DEGRADED_FAILURES, PF_GIVE_UP_AFTER,
    PF_GIVE_UP_MIN_FAILURES, RX_STALL_AFTER, RX_STALL_MIN_TX_BYTES,
};
use crate::health::MAX_HANDSHAKE_AGE;
use crate::pia::pf::PfStepFailure;
use crate::tunnel::HandshakeStatus;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutageTrigger {
    StaleHandshake,
    RxStall,
    NeverHandshake,
    MissingWg0,
    PfTransient,
    PfClosed,
}

impl OutageTrigger {
    fn as_str(self) -> &'static str {
        match self {
            Self::StaleHandshake => "stale_handshake",
            Self::RxStall => "rx_stall",
            Self::NeverHandshake => "never_handshake",
            Self::MissingWg0 => "missing_wg0",
            Self::PfTransient => "pf_transient",
            Self::PfClosed => "pf_closed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutageOutcome {
    Recovered,
    GaveUp,
    RecreateFailed,
    PfRollbackFailed,
}

impl OutageOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::GaveUp => "gave_up",
            Self::RecreateFailed => "recreate_failed",
            Self::PfRollbackFailed => "pf_rollback_failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PfLeaseStatus {
    None,
    Kept,
    Lost,
}

impl PfLeaseStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Kept => "kept",
            Self::Lost => "lost",
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct ActiveOutage {
    pub(super) started_unix_s: u64,
    started_mono: Instant,
    trigger: OutageTrigger,
    handshake_fresh: bool,
    detection_delay_s: u64,
    last_rx_age_s: Option<u64>,
    wan_reachable: Option<bool>,
    pub(super) reestablish_failures: u32,
    pf_transient_failures: u32,
    pf_closed_failures: u32,
    reestablishes: u32,
    recreates: u32,
    pf_failures: u32,
    pf_lease: PfLeaseStatus,
    initial_pf_port: Option<u16>,
    pf_closed_logged: bool,
}

/// Emits one structured, redacted `outage_transition` log line per outage,
/// spanning both tunnel-watchdog and port-forwarding disruptions.
#[derive(Debug, Clone)]
pub(super) struct OutageTracker {
    pub(super) server_id: String,
    pub(super) evidence: OutageEvidence,
    pf_enabled: bool,
    tunnel_in_outage: bool,
    pf_in_outage: bool,
    pub(super) active: Option<ActiveOutage>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct OutageEvidence {
    pub(super) handshake_fresh: bool,
    pub(super) rx_stalled: bool,
    pub(super) detection_delay_s: u64,
    pub(super) last_rx_age_s: Option<u64>,
    pub(super) wan_reachable: Option<bool>,
}

impl OutageTracker {
    pub(super) fn new(pf_enabled: bool) -> Self {
        Self {
            server_id: "static".to_owned(),
            evidence: OutageEvidence::default(),
            pf_enabled,
            tunnel_in_outage: false,
            pf_in_outage: false,
            active: None,
        }
    }

    fn ensure_active(
        &mut self,
        trigger: OutageTrigger,
        handshake_fresh: bool,
        active_pf_port: Option<u16>,
        now_sys: SystemTime,
        now_mono: Instant,
    ) -> &mut ActiveOutage {
        let pf_enabled = self.pf_enabled;
        let evidence = self.evidence;
        let detection_delay_s = match trigger {
            OutageTrigger::PfTransient | OutageTrigger::PfClosed => 0,
            _ => evidence.detection_delay_s,
        };
        self.active.get_or_insert_with(|| ActiveOutage {
            started_unix_s: now_sys
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
                .saturating_sub(detection_delay_s),
            started_mono: now_mono,
            trigger,
            handshake_fresh,
            detection_delay_s,
            last_rx_age_s: evidence.last_rx_age_s,
            wan_reachable: evidence.wan_reachable,
            reestablish_failures: 0,
            pf_transient_failures: 0,
            pf_closed_failures: 0,
            reestablishes: 0,
            recreates: 0,
            pf_failures: 0,
            pf_lease: if !pf_enabled {
                PfLeaseStatus::None
            } else if active_pf_port.is_some() {
                PfLeaseStatus::Kept
            } else {
                PfLeaseStatus::Lost
            },
            initial_pf_port: active_pf_port,
            pf_closed_logged: false,
        })
    }

    fn close(&mut self, outcome: OutageOutcome, now_mono: Instant) -> Option<String> {
        let out = self.active.take()?;
        let duration_s = now_mono
            .saturating_duration_since(out.started_mono)
            .as_secs()
            .saturating_add(out.detection_delay_s);
        let line = serde_json::json!({
            "started_unix_s": out.started_unix_s,
            "duration_s": duration_s,
            "trigger": out.trigger.as_str(),
            "server_id": self.server_id,
            "detection_delay_s": out.detection_delay_s,
            "last_rx_age_s": out.last_rx_age_s,
            "wan_reachable": out.wan_reachable,
            "reestablish_failures": out.reestablish_failures,
            "pf_transient_failures": out.pf_transient_failures,
            "pf_closed_failures": out.pf_closed_failures,
            "handshake_fresh": out.handshake_fresh,
            "reestablishes": out.reestablishes,
            "recreates": out.recreates,
            "pf_failures": out.pf_failures,
            "pf_lease": out.pf_lease.as_str(),
            "outcome": outcome.as_str(),
        });
        Some(format!("outage_transition {line}"))
    }

    pub(super) fn on_watchdog_tick(
        &mut self,
        status: HandshakeStatus,
        plan: TickPlan,
        watchdog_in_outage: bool,
        active_pf_port: Option<u16>,
        now_sys: SystemTime,
        now_mono: Instant,
    ) -> Option<String> {
        if watchdog_in_outage {
            self.tunnel_in_outage = true;
            let evidence = self.evidence;
            let trigger = match status {
                _ if evidence.rx_stalled => OutageTrigger::RxStall,
                HandshakeStatus::Missing => OutageTrigger::MissingWg0,
                HandshakeStatus::Never => OutageTrigger::NeverHandshake,
                HandshakeStatus::At(_) => OutageTrigger::StaleHandshake,
            };
            let pf_enabled = self.pf_enabled;
            let handshake_fresh = matches!(status, HandshakeStatus::At(t)
                if crate::health::is_fresh(Some(t), now_sys, MAX_HANDSHAKE_AGE));
            let out =
                self.ensure_active(trigger, handshake_fresh, active_pf_port, now_sys, now_mono);
            out.handshake_fresh &= handshake_fresh;
            match plan.tunnel {
                TunnelAction::Reestablish => {
                    out.reestablishes = out.reestablishes.saturating_add(1);
                }
                TunnelAction::Recreate => {
                    out.recreates = out.recreates.saturating_add(1);
                }
                TunnelAction::GiveUp => {
                    if pf_enabled {
                        out.pf_lease = PfLeaseStatus::Lost;
                    }
                    return self.close(OutageOutcome::GaveUp, now_mono);
                }
                TunnelAction::Nothing => {}
            }
            None
        } else {
            self.tunnel_in_outage = false;
            if self.active.is_some() && !self.pf_in_outage {
                self.close(OutageOutcome::Recovered, now_mono)
            } else {
                None
            }
        }
    }

    pub(super) fn on_recreate_failed(&mut self, now_mono: Instant) -> Option<String> {
        if let Some(out) = self.active.as_mut() {
            if self.pf_enabled {
                out.pf_lease = PfLeaseStatus::Lost;
            }
        }
        self.close(OutageOutcome::RecreateFailed, now_mono)
    }

    pub(super) fn on_pf_give_up(&mut self, now_mono: Instant) -> Option<String> {
        if let Some(out) = self.active.as_mut() {
            if self.pf_enabled {
                out.pf_lease = PfLeaseStatus::Lost;
            }
        }
        self.close(OutageOutcome::GaveUp, now_mono)
    }

    pub(super) fn on_pf_step(
        &mut self,
        prev_port: Option<u16>,
        res: &Result<Option<u16>, PfStepFailure>,
        cur_port: Option<u16>,
        now_sys: SystemTime,
        now_mono: Instant,
    ) -> (bool, Option<String>) {
        match res {
            Ok(port) => {
                self.pf_in_outage = false;
                if let Some(out) = self.active.as_mut() {
                    if self.pf_enabled
                        && (port.is_none()
                            || (out.initial_pf_port.is_some() && *port != out.initial_pf_port))
                    {
                        out.pf_lease = PfLeaseStatus::Lost;
                    }
                }
                if !self.tunnel_in_outage {
                    (false, self.close(OutageOutcome::Recovered, now_mono))
                } else {
                    (false, None)
                }
            }
            Err(failure) => {
                let first_pf_fail = !self.pf_in_outage;
                self.pf_in_outage = true;
                let trigger = if cur_port.is_some() {
                    OutageTrigger::PfTransient
                } else {
                    OutageTrigger::PfClosed
                };
                let handshake_fresh = self.evidence.handshake_fresh;
                let pf_enabled = self.pf_enabled;
                let out =
                    self.ensure_active(trigger, handshake_fresh, prev_port, now_sys, now_mono);
                out.pf_failures = out.pf_failures.saturating_add(1);
                if cur_port.is_some() {
                    out.pf_transient_failures = out.pf_transient_failures.saturating_add(1);
                } else {
                    out.pf_closed_failures = out.pf_closed_failures.saturating_add(1);
                }
                let should_log_closed = cur_port.is_none() && !out.pf_closed_logged;
                if cur_port.is_none() || failure.fw_err.is_some() {
                    if pf_enabled {
                        out.pf_lease = PfLeaseStatus::Lost;
                    }
                    if cur_port.is_none() {
                        out.pf_closed_logged = true;
                    }
                }
                if failure.fw_err.is_some() {
                    return (
                        first_pf_fail || should_log_closed,
                        self.close(OutageOutcome::PfRollbackFailed, now_mono),
                    );
                }
                (first_pf_fail || should_log_closed, None)
            }
        }
    }
}

/// Tracks consecutive in-tunnel PIA PF transport failures so a zombie tunnel
/// (fresh WireGuard handshakes, blackholed data plane) is detected and exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PfHealthAction {
    Ok,
    Degraded,
    GiveUp,
}

#[derive(Debug, Clone)]
pub(super) struct PfWatchdog {
    give_up: bool,
    pub(super) first_failure_at: Option<Instant>,
    pub(super) consecutive_failures: u32,
}

impl PfWatchdog {
    pub(super) fn new(give_up: bool) -> Self {
        Self {
            give_up,
            first_failure_at: None,
            consecutive_failures: 0,
        }
    }

    pub(super) fn on_success(&mut self) -> PfHealthAction {
        self.first_failure_at = None;
        self.consecutive_failures = 0;
        PfHealthAction::Ok
    }

    pub(super) fn on_failure(
        &mut self,
        now_mono: Instant,
        is_data_plane_err: bool,
        handshake_fresh: bool,
    ) -> PfHealthAction {
        if !is_data_plane_err {
            // Receiving an HTTP status from PIA proves the tunnel data plane is alive.
            return self.on_success();
        }
        let first = *self.first_failure_at.get_or_insert(now_mono);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.give_up
            && handshake_fresh
            && self.consecutive_failures >= PF_GIVE_UP_MIN_FAILURES
            && now_mono.saturating_duration_since(first) >= PF_GIVE_UP_AFTER
        {
            PfHealthAction::GiveUp
        } else if self.consecutive_failures >= PF_DEGRADED_FAILURES {
            PfHealthAction::Degraded
        } else {
            PfHealthAction::Ok
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct RxWatchdog {
    pub(super) previous: Option<crate::telemetry::InterfaceCounters>,
    pub(super) last_rx_at: Option<Instant>,
    pub(super) first_tx_at: Option<Instant>,
    pub(super) last_tx_at: Option<Instant>,
    pub(super) tx_since_rx: u64,
    pub(super) stalled: bool,
}

impl RxWatchdog {
    pub(super) fn rearm(&mut self) {
        self.stalled = false;
        self.first_tx_at = None;
        self.tx_since_rx = 0;
        self.last_tx_at = None;
    }

    pub(super) fn observe(
        &mut self,
        sample: Option<crate::telemetry::InterfaceCounters>,
        now: Instant,
        seen_handshake: bool,
    ) {
        let previous = std::mem::replace(&mut self.previous, sample);
        let Some(sample) = sample else {
            self.first_tx_at = None;
            self.tx_since_rx = 0;
            return;
        };
        let Some(prev) = previous else {
            if sample.rx_bytes > 0 {
                self.last_rx_at = Some(now);
                self.stalled = false;
            }
            return;
        };
        if sample.rx_bytes != prev.rx_bytes || sample.tx_bytes < prev.tx_bytes {
            self.first_tx_at = None;
            self.tx_since_rx = 0;
            if sample.rx_bytes > prev.rx_bytes
                || (sample.rx_bytes < prev.rx_bytes && sample.rx_bytes > 0)
            {
                self.last_rx_at = Some(now);
                self.stalled = false;
            }
            return;
        }
        let delta = sample.tx_bytes - prev.tx_bytes;
        if delta == 0 || !(seen_handshake || self.last_rx_at.is_some()) {
            return;
        }
        if self
            .last_tx_at
            .is_some_and(|t| now.saturating_duration_since(t) > 2 * CHECK_INTERVAL)
        {
            self.first_tx_at = None;
            self.tx_since_rx = 0;
        }
        self.last_tx_at = Some(now);
        let first_tx = *self.first_tx_at.get_or_insert(now);
        self.tx_since_rx = self.tx_since_rx.saturating_add(delta);
        self.stalled |= self.tx_since_rx >= RX_STALL_MIN_TX_BYTES
            && now.saturating_duration_since(first_tx) >= RX_STALL_AFTER;
    }
}
