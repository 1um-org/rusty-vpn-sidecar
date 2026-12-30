//! Read-only, local WireGuard health snapshot and state-transition telemetry.

use crate::health::{is_fresh, MAX_CLOCK_SKEW, MAX_HANDSHAKE_AGE};
use crate::tunnel::HandshakeStatus;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{error::Error, fmt};

/// Current telemetry snapshot schema version.
pub const SCHEMA_VERSION: u64 = 3;
pub const WINDOW_S: u64 = 86_400;

/// Classified WireGuard handshake health state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeState {
    Fresh,
    Stale,
    Never,
    Missing,
    ClockSkew,
}

impl HandshakeState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::Never => "never",
            Self::Missing => "missing",
            Self::ClockSkew => "clock_skew",
        }
    }
}

/// Sidecar process resource snapshot (RSS in KiB and open FD count).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessMetrics {
    pub rss_kib: Option<u64>,
    pub fd_count: Option<u64>,
}

/// Where a fatal exit log line originated, for deduplicating paired logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitSource {
    Watchdog,
    TopLevel,
}

/// Telemetry events derived from sidecar logs or live WireGuard probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TelemetryEvent {
    Startup,
    Handshake(HandshakeStatus),
    FreshRecovery,
    StaleLog,
    Reapply,
    Reestablish,
    ReestablishFailed,
    PfTransient,
    PfClosed,
    Outage(OutageEvent),
    HandshakeReadError,
    MissingInterface,
    ExhaustedRetries(ExitSource),
    PfRollbackFailure(ExitSource),
}

/// Aggregated state-transition metrics over a telemetry window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionSummary {
    pub window_start_unix_s: u64,
    pub window_end_unix_s: u64,
    pub log_coverage_start_unix_s: Option<u64>,
    pub log_coverage_secs: u64,
    pub stale_episodes: u64,
    pub fresh_recoveries: u64,
    pub unhealthy_secs_total: u64,
    pub longest_outage_secs: u64,
    pub open_outage: bool,
    pub last_outage_started_unix_s: Option<u64>,
    pub last_outage_ended_unix_s: Option<u64>,
    pub handshake_read_errors: u64,
    pub missing_interface: u64,
    pub exhausted_retries: u64,
    pub pf_rollback_failures: u64,
    pub reestablish_attempts: u64,
    pub reestablish_failures: u64,
    pub pf_transient_failures: u64,
    pub pf_closed_failures: u64,
    pub partial_log_coverage: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Trigger {
    StaleHandshake,
    NeverHandshake,
    MissingWg0,
    RxStall,
    PfTransient,
    PfClosed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Recovered,
    GaveUp,
    RecreateFailed,
    PfRollbackFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct OutageEvent {
    started_unix_s: u64,
    duration_s: u64,
    #[serde(default)]
    detection_delay_s: u64,
    trigger: Trigger,
    outcome: Outcome,
    #[serde(default)]
    reestablishes: u64,
    #[serde(default)]
    recreates: u64,
    #[serde(default)]
    reestablish_failures: u64,
    #[serde(default)]
    pf_failures: u64,
    pf_transient_failures: Option<u64>,
    pf_closed_failures: Option<u64>,
}

impl OutageEvent {
    fn detected(self) -> u64 {
        self.started_unix_s
            .saturating_add(self.detection_delay_s.min(self.duration_s))
    }
}

/// Errors from telemetry validation or atomic snapshot persistence.
#[derive(Debug, PartialEq, Eq)]
pub enum TelemetryError {
    InvalidSnapshot(&'static str),
    Io(String),
}

impl fmt::Display for TelemetryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSnapshot(m) => write!(f, "invalid telemetry snapshot: {m}"),
            Self::Io(m) => write!(f, "telemetry io error: {m}"),
        }
    }
}

impl Error for TelemetryError {}

/// Classifies a handshake status using the shared 180s freshness and 5s skew rules.
#[must_use]
pub fn classify_handshake(
    status: HandshakeStatus,
    now: SystemTime,
) -> (HandshakeState, Option<u64>) {
    match status {
        HandshakeStatus::Missing => (HandshakeState::Missing, None),
        HandshakeStatus::Never => (HandshakeState::Never, None),
        HandshakeStatus::At(t) if t.duration_since(now).is_ok_and(|s| s > MAX_CLOCK_SKEW) => {
            (HandshakeState::ClockSkew, None)
        }
        HandshakeStatus::At(t) => {
            let age = now.duration_since(t).unwrap_or_default().as_secs();
            let fresh = is_fresh(Some(t), now, MAX_HANDSHAKE_AGE);
            (
                if fresh {
                    HandshakeState::Fresh
                } else {
                    HandshakeState::Stale
                },
                Some(age),
            )
        }
    }
}

/// Network interface byte counters read from `/proc/net/dev`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterfaceCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Parses `rx_bytes` and `tx_bytes` for `ifname` from `/proc/net/dev` text.
#[must_use]
pub fn parse_proc_net_dev(text: &str, ifname: &str) -> Option<InterfaceCounters> {
    for line in text.lines() {
        let Some((dev, rest)) = line.trim_start().split_once(':') else {
            continue;
        };
        if dev.trim() != ifname {
            continue;
        }
        let mut cols = rest.split_whitespace();
        let rx_bytes = cols.next()?.parse().ok()?;
        let tx_bytes = cols.nth(7)?.parse().ok()?;
        return Some(InterfaceCounters { rx_bytes, tx_bytes });
    }
    None
}

/// Reads interface byte counters for `ifname` from `/proc/net/dev`.
#[must_use]
pub fn read_interface_counters(ifname: &str) -> Option<InterfaceCounters> {
    let text = fs::read_to_string("/proc/net/dev").ok()?;
    parse_proc_net_dev(&text, ifname)
}

/// Parses `VmRSS` in KiB from `/proc/<pid>/status` content.
#[must_use]
pub fn parse_vm_rss_kib(status_text: &str) -> Option<u64> {
    let rest = status_text.lines().find_map(|l| l.strip_prefix("VmRSS:"))?;
    rest.split_whitespace().next()?.parse().ok()
}

/// Formats `t` as a UTC `YYYY-MM-DD` date string.
#[must_use]
pub fn format_utc_date(t: SystemTime) -> Option<String> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    if m <= 2 {
        y += 1;
    }
    Some(format!("{y:04}-{m:02}-{d:02}"))
}

/// Builds an allowlisted local health snapshot (using explicit or `/proc/self` process metrics).
#[must_use]
pub fn snapshot_with_process(
    status: HandshakeStatus,
    now: SystemTime,
    pm: ProcessMetrics,
) -> Value {
    snapshot_with_health(status, now, pm, !crate::health::is_data_plane_degraded())
}

pub(crate) fn snapshot_with_health(
    status: HandshakeStatus,
    now: SystemTime,
    pm: ProcessMetrics,
    data_plane_healthy: bool,
) -> Value {
    let (state, age) = classify_handshake(status, now);
    let fresh = state == HandshakeState::Fresh;
    json!({
        "schema_version": SCHEMA_VERSION,
        "captured_unix_s": now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()),
        "utc_date": format_utc_date(now),
        "handshake_state": state.as_str(),
        "handshake_age_s": age,
        "healthy": fresh && data_plane_healthy,
        "handshake_fresh": fresh,
        "data_plane_healthy": data_plane_healthy,
        "pf_enabled": null,
        "pf_lease_valid": null,
        "port_file_present": null,
        "daemon_port_match": null,
        "revision": revision(),
        "active_outage_started_unix_s": null,
        "wg_rx_bytes": null,
        "wg_tx_bytes": null,
        "generation": null,
        "cumulative_rx_bytes": null,
        "cumulative_tx_bytes": null,
        "last_rx_bytes": null,
        "last_tx_bytes": null,
        "transitions": TransitionSummary { partial_log_coverage: true, ..TransitionSummary::default() },
        "process_rss_kib": pm.rss_kib,
        "process_fd_count": pm.fd_count,
    })
}

pub fn revision() -> &'static str {
    option_env!("VPN_SIDECAR_REVISION")
        .filter(|s| valid_revision(s))
        .unwrap_or("unknown")
}

fn valid_revision(s: &str) -> bool {
    s == "unknown"
        || (s.len() == 40
            && s.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')))
}

pub fn process_metrics(proc_dir: &Path) -> ProcessMetrics {
    let rss_kib = fs::read_to_string(proc_dir.join("status"))
        .ok()
        .and_then(|s| parse_vm_rss_kib(&s));
    let fd_count = fs::read_dir(proc_dir.join("fd"))
        .ok()
        .map(|d| d.filter(Result::is_ok).count() as u64);
    ProcessMetrics { rss_kib, fd_count }
}

/// Parses a sidecar log line into a state-transition event.
#[must_use]
pub fn parse_log_event(line: &str) -> Option<TelemetryEvent> {
    use TelemetryEvent as E;
    if let Some((_, payload)) = line.split_once("outage_transition ") {
        return serde_json::from_str(payload).ok().map(E::Outage);
    }
    const SIMPLE: [(&str, E); 13] = [
        ("delete stale wg0", E::Startup),
        ("apply drop-all firewall", E::Startup),
        ("startup complete", E::Startup),
        ("handshake fresh, tunnel recovered", E::FreshRecovery),
        ("handshake fresh, tunnel established", E::FreshRecovery),
        ("re-establishing tunnel", E::Reestablish),
        ("handshake stale", E::StaleLog),
        ("re-establish failed", E::ReestablishFailed),
        ("PIA port forwarding transient failure", E::PfTransient),
        ("PIA port forwarding failed (closed)", E::PfClosed),
        ("wg0 recreated", E::Reapply),
        ("handshake check failed", E::HandshakeReadError),
        ("wg0 missing", E::MissingInterface),
    ];
    if let Some((_, ev)) = SIMPLE.iter().find(|(p, _)| line.contains(p)) {
        return Some(*ev);
    }
    let src = if line.contains("vpn-sidecar: error:") || line.trim_start().starts_with("error:") {
        ExitSource::TopLevel
    } else {
        ExitSource::Watchdog
    };
    if (line.contains("no WireGuard handshake after") && line.contains("re-establish attempts"))
        || line.contains("tunnel flapping (")
        || line.contains("tunnel data plane dead")
    {
        Some(E::ExhaustedRetries(src))
    } else if line.contains("PIA port forwarding firewall rollback failed") {
        Some(E::PfRollbackFailure(src))
    } else {
        None
    }
}

/// Stateful transition tracker over a single telemetry window.
#[derive(Clone, Debug, Default)]
pub struct TransitionTracker {
    window_start_s: u64,
    outage_start_s: Option<u64>,
    in_stale_episode: bool,
    exhausted_latched: bool,
    pf_rollback_latched: bool,
    summary: TransitionSummary,
    events: Vec<(u64, TelemetryEvent)>,
    intervals: Vec<(u64, u64)>,
    active_start: Option<u64>,
}

impl TransitionTracker {
    #[must_use]
    pub fn new(window_start_s: u64) -> Self {
        Self {
            window_start_s,
            summary: TransitionSummary {
                window_start_unix_s: window_start_s,
                ..TransitionSummary::default()
            },
            ..Self::default()
        }
    }

    /// Marks partial log coverage if the container or retained logs start after `window_start_s`.
    pub fn evaluate_log_coverage(&mut self, created_s: Option<u64>, earliest_log_s: Option<u64>) {
        if let (Some(c), Some(e)) = (created_s, earliest_log_s) {
            self.summary.log_coverage_start_unix_s = Some(self.window_start_s.max(c).max(e));
        } else {
            self.summary.log_coverage_start_unix_s = None;
        }
        if created_s.is_none_or(|c| c > self.window_start_s)
            || earliest_log_s.is_none_or(|e| e > self.window_start_s)
        {
            self.summary.partial_log_coverage = true;
        }
    }

    /// Supplies the watchdog's current outage start, including detection delay.
    pub fn mark_open(&mut self, started_s: u64) {
        self.active_start = Some(started_s);
    }

    /// Records one timestamped event (seconds since UNIX epoch).
    pub fn record(&mut self, ts_s: u64, event: TelemetryEvent) {
        self.events.push((ts_s, event));
    }

    fn record_ordinary(&mut self, ts_s: u64, event: TelemetryEvent) {
        use TelemetryEvent as E;
        let in_win = ts_s >= self.window_start_s;
        let inc = |n: &mut u64| {
            if in_win {
                *n = n.saturating_add(1);
            }
        };
        let open_stale = |this: &mut Self| {
            if !this.in_stale_episode {
                this.in_stale_episode = true;
                inc(&mut this.summary.stale_episodes);
            }
            this.outage_start_s.get_or_insert(ts_s);
        };
        match event {
            E::Startup => {
                if let Some(start) = self.outage_start_s.take() {
                    self.intervals.push((start, ts_s));
                }
                self.in_stale_episode = false;
                self.exhausted_latched = false;
                self.pf_rollback_latched = false;
            }
            E::Handshake(st) => {
                match classify_handshake(st, UNIX_EPOCH + Duration::from_secs(ts_s)).0 {
                    HandshakeState::Fresh => self.close_outage(ts_s, in_win),
                    HandshakeState::Stale | HandshakeState::ClockSkew => open_stale(self),
                    HandshakeState::Missing => {
                        inc(&mut self.summary.missing_interface);
                        self.outage_start_s.get_or_insert(ts_s);
                    }
                    HandshakeState::Never => {
                        self.outage_start_s.get_or_insert(ts_s);
                    }
                }
            }
            E::FreshRecovery => self.close_outage(ts_s, in_win),
            E::StaleLog => open_stale(self),
            E::Reestablish => {
                open_stale(self);
                inc(&mut self.summary.reestablish_attempts);
            }
            E::ReestablishFailed => inc(&mut self.summary.reestablish_failures),
            E::PfTransient => inc(&mut self.summary.pf_transient_failures),
            E::PfClosed => inc(&mut self.summary.pf_closed_failures),
            E::Reapply | E::Outage(_) => {}
            E::HandshakeReadError => inc(&mut self.summary.handshake_read_errors),
            E::MissingInterface => {
                inc(&mut self.summary.missing_interface);
                self.outage_start_s.get_or_insert(ts_s);
            }
            E::ExhaustedRetries(src) => {
                if src == ExitSource::Watchdog || !self.exhausted_latched {
                    inc(&mut self.summary.exhausted_retries);
                    self.outage_start_s.get_or_insert(ts_s);
                }
                self.exhausted_latched = true;
            }
            E::PfRollbackFailure(src) => {
                if src == ExitSource::Watchdog || !self.pf_rollback_latched {
                    inc(&mut self.summary.pf_rollback_failures);
                }
                self.pf_rollback_latched = true;
            }
        }
    }

    /// Finalizes the summary at `now_s`, counting any still-open outage up to `now_s`.
    #[must_use]
    pub fn finish(&self, now_s: u64) -> TransitionSummary {
        use TelemetryEvent as E;
        let mut structured: Vec<_> = self
            .events
            .iter()
            .filter_map(|&(ts, e)| match e {
                E::Outage(o) if o.detected() <= ts && ts <= now_s => Some((ts, o)),
                _ => None,
            })
            .collect();
        structured.sort_unstable_by_key(|(end, o)| (*end, o.started_unix_s));
        structured.dedup();
        let mut counts = vec![[0_u64; 9]; structured.len()];
        let mut tracker = Self::new(self.window_start_s);
        tracker.summary.partial_log_coverage = self.summary.partial_log_coverage;
        tracker.summary.log_coverage_start_unix_s = self.summary.log_coverage_start_unix_s;
        let mut ordinary = self.events.clone();
        ordinary.sort_by_key(|(ts, _)| *ts);
        for (ts, event) in ordinary.into_iter().filter(|(ts, _)| *ts <= now_s) {
            let slot = match event {
                E::Reestablish => Some(0),
                E::ReestablishFailed => Some(1),
                E::PfTransient => Some(2),
                E::PfClosed => Some(3),
                E::ExhaustedRetries(_) => Some(4),
                E::PfRollbackFailure(_) => Some(5),
                E::StaleLog => Some(6),
                E::FreshRecovery => Some(7),
                E::MissingInterface => Some(8),
                _ => None,
            };
            if let Some(slot) = slot {
                let matching = structured.iter().position(|&(end, o)| {
                    ts >= o.detected().saturating_sub(1)
                        && (ts <= end || (matches!(slot, 4 | 5) && ts <= end.saturating_add(1)))
                        && (slot != 4 || o.outcome == Outcome::GaveUp)
                        && (slot != 5 || o.outcome == Outcome::PfRollbackFailed)
                });
                if let Some(index) = matching {
                    counts[index][slot] += u64::from(ts >= self.window_start_s);
                    if slot == 4 {
                        tracker.exhausted_latched = true;
                    }
                    if slot == 5 {
                        tracker.pf_rollback_latched = true;
                    }
                    continue;
                }
            }
            tracker.record_ordinary(ts, event);
        }
        for ((end, event), counts) in structured.into_iter().zip(counts) {
            if end < self.window_start_s {
                continue;
            }
            let whole = event.detected() >= self.window_start_s;
            let covered_count = |actual: u64, observed: u64| {
                if whole {
                    actual.max(observed)
                } else {
                    observed
                }
            };
            tracker.intervals.push((
                event.started_unix_s,
                end.min(event.started_unix_s.saturating_add(event.duration_s)),
            ));
            let out = &mut tracker.summary;
            out.stale_episodes += u64::from(
                (whole && matches!(event.trigger, Trigger::StaleHandshake | Trigger::RxStall))
                    || counts[0] > 0
                    || counts[6] > 0,
            );
            out.fresh_recoveries += u64::from(event.outcome == Outcome::Recovered || counts[7] > 0);
            out.exhausted_retries += u64::from(event.outcome == Outcome::GaveUp);
            out.pf_rollback_failures += u64::from(event.outcome == Outcome::PfRollbackFailed);
            out.missing_interface = out
                .missing_interface
                .saturating_add(covered_count(event.recreates, counts[8]));
            out.reestablish_attempts = out
                .reestablish_attempts
                .saturating_add(covered_count(event.reestablishes, counts[0]));
            out.reestablish_failures = out
                .reestablish_failures
                .saturating_add(covered_count(event.reestablish_failures, counts[1]));
            let unseen_pf = event.pf_failures.saturating_sub(counts[2] + counts[3]);
            let transient = event.pf_transient_failures.unwrap_or(
                counts[2]
                    + if event.trigger == Trigger::PfTransient {
                        unseen_pf
                    } else {
                        0
                    },
            );
            let closed = event.pf_closed_failures.unwrap_or(
                counts[3]
                    + if event.trigger == Trigger::PfClosed {
                        unseen_pf
                    } else {
                        0
                    },
            );
            out.pf_transient_failures = out
                .pf_transient_failures
                .saturating_add(covered_count(transient, counts[2]));
            out.pf_closed_failures = out
                .pf_closed_failures
                .saturating_add(covered_count(closed, counts[3]));
        }
        let mut out = tracker.summary;
        out.window_start_unix_s = self.window_start_s;
        out.window_end_unix_s = now_s;
        if let Some(cov_start) = out.log_coverage_start_unix_s {
            let clamped = cov_start.min(now_s);
            out.log_coverage_start_unix_s = Some(clamped);
            out.log_coverage_secs = now_s.saturating_sub(clamped);
        } else {
            out.log_coverage_secs = 0;
        }
        let open_start = self
            .active_start
            .or(tracker.outage_start_s)
            .filter(|t| *t <= now_s);
        if let Some(start) = open_start {
            out.open_outage = true;
            tracker.intervals.push((start, now_s));
        }
        tracker.intervals.sort_unstable();
        let (mut merged_start, mut merged_end) = (self.window_start_s, self.window_start_s);
        let mut last_interval: Option<(u64, u64)> = None;
        let mut add_interval = |start: u64, end: u64| {
            let duration = end.saturating_sub(start);
            if duration > 0 {
                out.longest_outage_secs = out.longest_outage_secs.max(duration);
                out.unhealthy_secs_total += duration;
                last_interval = Some((start, end));
            }
        };
        for (start, stop) in tracker.intervals {
            let start = start.max(self.window_start_s);
            let stop = stop.min(now_s);
            if stop <= start {
                continue;
            }
            if start > merged_end {
                add_interval(merged_start, merged_end);
                merged_start = start;
            }
            merged_end = merged_end.max(stop);
        }
        add_interval(merged_start, merged_end);
        if let Some(start) = open_start {
            out.last_outage_started_unix_s = Some(start);
            out.last_outage_ended_unix_s = None;
        } else if let Some((start, end)) = last_interval {
            out.last_outage_started_unix_s = Some(start);
            out.last_outage_ended_unix_s = Some(end);
        }
        out
    }

    fn close_outage(&mut self, ts_s: u64, in_win: bool) {
        if let Some(start) = self.outage_start_s.take() {
            if in_win {
                self.intervals.push((start, ts_s));
                self.summary.fresh_recoveries = self.summary.fresh_recoveries.saturating_add(1);
            }
        }
        self.in_stale_episode = false;
        self.exhausted_latched = false;
        self.pf_rollback_latched = false;
    }
}

/// Validates an allowlisted snapshot JSON object before persisting it to disk.
pub fn validate_snapshot(value: &Value) -> Result<(), TelemetryError> {
    let err = TelemetryError::InvalidSnapshot;
    let obj = value.as_object().ok_or(err("root must be object"))?;
    let template = snapshot_with_process(
        HandshakeStatus::Missing,
        UNIX_EPOCH,
        ProcessMetrics::default(),
    );
    if obj.len() != template.as_object().unwrap().len()
        || !obj.keys().all(|k| template.get(k).is_some())
    {
        return Err(err("unexpected snapshot keys"));
    }
    if obj["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return Err(err("unsupported schema_version"));
    }
    let st = obj["handshake_state"].as_str().ok_or(err("state"))?;
    let healthy = obj["healthy"].as_bool().ok_or(err("healthy"))?;
    let fresh = obj["handshake_fresh"]
        .as_bool()
        .ok_or(err("handshake_fresh"))?;
    let plane = obj["data_plane_healthy"]
        .as_bool()
        .ok_or(err("data_plane_healthy"))?;
    let age = match &obj["handshake_age_s"] {
        Value::Null => None,
        v => Some(v.as_u64().ok_or(err("age"))?),
    };
    let nums_ok = [
        "captured_unix_s",
        "active_outage_started_unix_s",
        "process_rss_kib",
        "process_fd_count",
        "wg_rx_bytes",
        "wg_tx_bytes",
        "generation",
        "cumulative_rx_bytes",
        "cumulative_tx_bytes",
        "last_rx_bytes",
        "last_tx_bytes",
    ]
    .iter()
    .all(|k| obj[*k].is_null() || obj[*k].as_u64().is_some());
    let pf_ok = [
        "pf_enabled",
        "pf_lease_valid",
        "port_file_present",
        "daemon_port_match",
    ]
    .iter()
    .all(|k| obj[*k].is_null() || obj[*k].is_boolean());
    let state_ok = match st {
        "fresh" => fresh && age.is_some_and(|a| a <= MAX_HANDSHAKE_AGE.as_secs()),
        "stale" => !fresh && age.is_some_and(|a| a > MAX_HANDSHAKE_AGE.as_secs()),
        "never" | "missing" | "clock_skew" => !fresh && age.is_none(),
        _ => false,
    };
    let summary: TransitionSummary =
        serde_json::from_value(obj["transitions"].clone()).map_err(|_| err("transitions"))?;
    let pf_ok = pf_ok
        && (obj["pf_enabled"] != false
            || ["pf_lease_valid", "port_file_present", "daemon_port_match"]
                .iter()
                .all(|k| obj[*k].is_null()));
    let counters = [
        "generation",
        "last_rx_bytes",
        "last_tx_bytes",
        "cumulative_rx_bytes",
        "cumulative_tx_bytes",
    ];
    let counters_ok = counters.iter().all(|k| obj[*k].is_null())
        || (counters.iter().all(|k| obj[*k].as_u64().is_some())
            && obj["generation"].as_u64() > Some(0)
            && obj["cumulative_rx_bytes"].as_u64() >= obj["last_rx_bytes"].as_u64()
            && obj["cumulative_tx_bytes"].as_u64() >= obj["last_tx_bytes"].as_u64());
    let utc_ok = match obj["captured_unix_s"].as_u64() {
        Some(cap) => {
            obj["utc_date"].as_str()
                == format_utc_date(UNIX_EPOCH + Duration::from_secs(cap)).as_deref()
        }
        None => obj["utc_date"].is_null(),
    };
    let state_ok = state_ok
        && utc_ok
        && healthy == (fresh && plane)
        && pf_ok
        && counters_ok
        && obj["wg_rx_bytes"].is_null() == obj["wg_tx_bytes"].is_null()
        && obj["active_outage_started_unix_s"]
            .as_u64()
            .is_none_or(|v| obj["captured_unix_s"].as_u64().is_some_and(|now| v <= now))
        && obj["revision"].as_str().is_some_and(valid_revision)
        && summary.window_start_unix_s <= summary.window_end_unix_s
        && summary.log_coverage_secs <= WINDOW_S
        && summary.longest_outage_secs <= summary.unhealthy_secs_total
        && summary.unhealthy_secs_total <= WINDOW_S;
    (nums_ok && state_ok)
        .then_some(())
        .ok_or(err("inconsistent snapshot fields"))
}

/// Validates and atomically writes `value` to `dest` with mode `0600`.
pub fn write_snapshot_atomic(dest: &Path, value: &Value) -> Result<(), TelemetryError> {
    validate_snapshot(value)?;
    let io_err = |e: std::io::Error| TelemetryError::Io(e.to_string());
    if fs::symlink_metadata(dest).is_ok_and(|m| !m.file_type().is_file()) {
        return Err(TelemetryError::Io("destination is not regular file".into()));
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| TelemetryError::Io("destination has no parent".into()))?;
    let body = serde_json::to_string(value).map_err(|e| TelemetryError::Io(e.to_string()))?;
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let tmp = parent.join(format!(
        ".telemetry.{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let res = (|| -> Result<(), TelemetryError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&tmp).map_err(io_err)?;
        f.write_all(body.as_bytes())
            .and_then(|()| f.write_all(b"\n"))
            .and_then(|()| f.sync_all())
            .map_err(io_err)?;
        fs::rename(&tmp, dest).map_err(io_err)
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(s)
    }

    #[test]
    fn snapshot_boundaries_and_rss() {
        let pm = ProcessMetrics {
            rss_kib: Some(4096),
            fd_count: Some(9),
        };
        for (st, name, age) in [
            (HandshakeStatus::Missing, "missing", None),
            (HandshakeStatus::Never, "never", None),
            (HandshakeStatus::At(ts(820)), "fresh", Some(180)),
            (HandshakeStatus::At(ts(819)), "stale", Some(181)),
            (HandshakeStatus::At(ts(1005)), "fresh", Some(0)),
            (HandshakeStatus::At(ts(1006)), "clock_skew", None),
        ] {
            let s = snapshot_with_process(st, ts(1000), pm);
            assert!(validate_snapshot(&s).is_ok());
            assert_eq!(s["handshake_state"], name);
            assert_eq!(s["handshake_age_s"], json!(age));
            assert_eq!(s["healthy"], name == "fresh");
        }
        assert_eq!(parse_vm_rss_kib("VmRSS:\t 5120 kB\n"), Some(5120));
        assert_eq!(parse_vm_rss_kib("Name:\tvpn\n"), None);
    }

    #[test]
    fn transitions_dedup_rotation_and_atomic_validation() {
        let mut tr = TransitionTracker::new(1000);
        tr.evaluate_log_coverage(Some(500), Some(900));
        let hs = |s| TelemetryEvent::Handshake(HandshakeStatus::At(ts(s)));
        let ex = "no WireGuard handshake after 3 re-establish attempts";
        let pf = "PIA port forwarding firewall rollback failed (x): y";
        let pre = [
            (1010, "delete stale wg0"),
            (1012, "startup complete"),
            (1100, "handshake stale, re-establishing tunnel"),
            (1200, "re-establish failed: transient"),
            (1280, "handshake stale, re-establishing tunnel"),
            (1290, "wg0 recreated"),
        ];
        for (t, l) in pre {
            tr.record(t, parse_log_event(l).unwrap());
        }
        tr.record(1300, hs(1306));
        assert!(tr.finish(1300).open_outage && tr.finish(1300).fresh_recoveries == 0);
        tr.record(1400, hs(1220));
        let post = [
            (1450, "handshake check failed: io".to_string()),
            (1500, "wg0 missing, recreating tunnel".to_string()),
            (1550, "handshake fresh, tunnel recovered".to_string()),
            (1600, format!("vpn-sidecar: {ex}")),
            (1601, format!("vpn-sidecar: error: {ex}")),
            (1602, format!("vpn-sidecar: {pf}")),
            (1602, format!("vpn-sidecar: error: {pf}")),
        ];
        for (t, l) in post {
            tr.record(t, parse_log_event(&l).unwrap());
        }
        let s = tr.finish(1700);
        assert_eq!(
            s,
            TransitionSummary {
                window_start_unix_s: 1000,
                window_end_unix_s: 1700,
                log_coverage_start_unix_s: Some(1000),
                log_coverage_secs: 700,
                stale_episodes: 1,
                fresh_recoveries: 2,
                unhealthy_secs_total: 450,
                longest_outage_secs: 300,
                open_outage: true,
                last_outage_started_unix_s: Some(1600),
                last_outage_ended_unix_s: None,
                handshake_read_errors: 1,
                missing_interface: 1,
                exhausted_retries: 1,
                pf_rollback_failures: 1,
                reestablish_attempts: 2,
                reestablish_failures: 1,
                pf_transient_failures: 0,
                pf_closed_failures: 0,
                partial_log_coverage: false,
            }
        );

        let mut rot = TransitionTracker::new(1000);
        rot.evaluate_log_coverage(Some(500), Some(1500));
        let rot_summary = rot.finish(2000);
        assert!(rot_summary.partial_log_coverage);
        assert_eq!(rot_summary.log_coverage_start_unix_s, Some(1500));
        assert_eq!(rot_summary.log_coverage_secs, 500);

        let dir = std::env::temp_dir().join(format!("telemetry-atomic-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("2026-12-21.json");
        let good =
            snapshot_with_process(HandshakeStatus::At(ts(950)), ts(1000), Default::default());
        write_snapshot_atomic(&dest, &good).unwrap();
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&dest).unwrap().permissions())
                & 0o777,
            0o600
        );
        let bad = json!({"schema_version": SCHEMA_VERSION, "handshake_state": "stale", "handshake_age_s": 10, "healthy": true});
        assert!(write_snapshot_atomic(&dest, &bad).is_err());
        let saved: Value = serde_json::from_str(&fs::read_to_string(&dest).unwrap()).unwrap();
        assert_eq!(saved, good);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_proc_net_dev_interface_counters() {
        let sample = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0
  eth0: 1234567     100    0    0    0     0          0         0  7654321     200    0    0    0     0       0          0
   wg0:62783652520  123456    0    0    0     0          0         0 34911249480  123456    0    0    0     0       0          0
";
        assert_eq!(
            parse_proc_net_dev(sample, "wg0"),
            Some(InterfaceCounters {
                rx_bytes: 62_783_652_520,
                tx_bytes: 34_911_249_480,
            })
        );
        assert_eq!(
            parse_proc_net_dev(sample, "eth0"),
            Some(InterfaceCounters {
                rx_bytes: 1_234_567,
                tx_bytes: 7_654_321,
            })
        );
        assert_eq!(parse_proc_net_dev(sample, "wg1"), None);
    }

    #[test]
    fn parses_flapping_and_data_plane_dead_exits_with_dedup() {
        let mut t = TransitionTracker::new(1000);
        for (ts, line) in [
            (
                1100,
                "vpn-sidecar: tunnel flapping (4 stale episodes in 30m); exiting so a restart can start a fresh session",
            ),
            (
                1100,
                "vpn-sidecar: error: tunnel flapping (4 stale episodes in 30m); exiting so a restart can start a fresh session",
            ),
            (1110, "vpn-sidecar: startup complete"),
            (
                1300,
                "vpn-sidecar: PIA port forwarding unreachable for 180s (tunnel data plane dead); exiting so a restart can start a fresh session",
            ),
            (
                1300,
                "vpn-sidecar: error: PIA port forwarding unreachable for 180s (tunnel data plane dead); exiting so a restart can start a fresh session",
            ),
        ] {
            t.record(ts, parse_log_event(line).expect("parsed exit event"));
        }
        let s = t.finish(1310);
        assert_eq!(s.exhausted_retries, 2);
        assert!(s.open_outage);
    }

    #[test]
    fn restart_closes_an_orphaned_outage_at_startup() {
        let mut tracker = TransitionTracker::new(1000);
        tracker.record(1100, TelemetryEvent::Reestablish);
        assert!(tracker.finish(1150).open_outage);
        tracker.record(1200, TelemetryEvent::Startup);
        tracker.record(
            1300,
            TelemetryEvent::Handshake(HandshakeStatus::At(ts(1300))),
        );

        let summary = tracker.finish(2000);
        assert!(!summary.open_outage);
        assert_eq!(summary.unhealthy_secs_total, 100);
        assert_eq!(summary.longest_outage_secs, 100);
        assert_eq!(summary.fresh_recoveries, 0);
    }

    #[test]
    fn outage_json_reconciles_individual_events_and_backfills_rotation() {
        let data = r#"vpn-sidecar: outage_transition {"started_unix_s":1000,"duration_s":70,"detection_delay_s":30,"trigger":"rx_stall","outcome":"recovered","reestablishes":2,"reestablish_failures":1,"pf_failures":3,"pf_transient_failures":2,"pf_closed_failures":1}"#;
        for retained in [false, true] {
            let mut tracker = TransitionTracker::new(990);
            if retained {
                for (ts, line) in [
                    (
                        1030,
                        "wg0 RX stalled while TX active, re-establishing tunnel",
                    ),
                    (1031, "re-establish failed"),
                    (1032, "PIA port forwarding transient failure"),
                    (1045, "PIA port forwarding failed (closed)"),
                    (1060, "handshake stale, re-establishing tunnel"),
                    (1070, "handshake fresh, tunnel recovered"),
                ] {
                    tracker.record(ts, parse_log_event(line).unwrap());
                }
            }
            for _ in 0..2 {
                tracker.record(1070, parse_log_event(data).unwrap());
            }
            let summary = tracker.finish(1080);
            assert_eq!(summary.stale_episodes, 1);
            assert_eq!(summary.fresh_recoveries, 1);
            assert_eq!(summary.unhealthy_secs_total, 70);
            assert_eq!(summary.longest_outage_secs, 70);
            assert_eq!(summary.reestablish_attempts, 2);
            assert_eq!(summary.reestablish_failures, 1);
            assert_eq!(summary.pf_transient_failures, 2);
            assert_eq!(summary.pf_closed_failures, 1);
            assert!(!summary.open_outage);
        }
    }

    #[test]
    fn overlapping_backdated_outages_count_window_seconds_once() {
        let mut tracker = TransitionTracker::new(1040);
        for (end, start) in [(1070, 1000), (1080, 1030)] {
            let line = format!(
                "outage_transition {}",
                json!({
                    "started_unix_s": start, "duration_s": end - start,
                    "trigger": "stale_handshake", "outcome": "recovered",
                })
            );
            tracker.record(end, parse_log_event(&line).unwrap());
        }
        tracker.mark_open(1050);
        let summary = tracker.finish(1090);
        assert_eq!(summary.unhealthy_secs_total, 50);
        assert_eq!(summary.longest_outage_secs, 50);
        assert!(summary.open_outage);
    }

    #[test]
    fn fresh_handshake_can_be_unhealthy_with_independent_pf_checks() {
        let mut snap = snapshot_with_health(
            HandshakeStatus::At(ts(1000)),
            ts(1010),
            ProcessMetrics::default(),
            false,
        );
        assert_eq!(snap["handshake_fresh"], true);
        assert_eq!(snap["data_plane_healthy"], false);
        assert_eq!(snap["healthy"], false);
        snap["pf_enabled"] = true.into();
        snap["pf_lease_valid"] = true.into();
        snap["port_file_present"] = false.into();
        snap["daemon_port_match"] = false.into();
        assert!(validate_snapshot(&snap).is_ok());
        snap["healthy"] = true.into();
        assert!(validate_snapshot(&snap).is_err());
    }

    #[test]
    fn utc_date_and_tunnel_established_recovery() {
        assert_eq!(format_utc_date(ts(0)).as_deref(), Some("1970-01-01"));
        assert_eq!(
            format_utc_date(ts(1_798_675_200)).as_deref(),
            Some("2026-12-31")
        );
        let mut tr = TransitionTracker::new(1000);
        tr.record(1100, parse_log_event("handshake stale").unwrap());
        tr.record(
            1160,
            parse_log_event("handshake fresh, tunnel established").unwrap(),
        );
        let s = tr.finish(1200);
        assert_eq!(s.stale_episodes, 1);
        assert_eq!(s.fresh_recoveries, 1);
        assert!(!s.open_outage);
        assert_eq!(s.last_outage_started_unix_s, Some(1100));
        assert_eq!(s.last_outage_ended_unix_s, Some(1160));
    }
}
