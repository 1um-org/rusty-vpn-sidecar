//! Read-only, local WireGuard health snapshot and state-transition telemetry.

use crate::health::{is_fresh, MAX_CLOCK_SKEW, MAX_HANDSHAKE_AGE};
use crate::tunnel::HandshakeStatus;
use serde::Serialize;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{error::Error, fmt};

/// Current telemetry snapshot schema version.
pub const SCHEMA_VERSION: u64 = 2;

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
    HandshakeReadError,
    MissingInterface,
    ExhaustedRetries(ExitSource),
    PfRollbackFailure(ExitSource),
}

/// Aggregated state-transition metrics over a telemetry window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TransitionSummary {
    pub stale_episodes: u64,
    pub fresh_recoveries: u64,
    pub unhealthy_secs_total: u64,
    pub longest_outage_secs: u64,
    pub open_outage: bool,
    pub handshake_read_errors: u64,
    pub missing_interface: u64,
    pub exhausted_retries: u64,
    pub pf_rollback_failures: u64,
    pub partial_log_coverage: bool,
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

/// Builds an allowlisted local health snapshot (using explicit or `/proc/self` process metrics).
#[must_use]
pub fn snapshot_with_process(
    status: HandshakeStatus,
    now: SystemTime,
    pm: ProcessMetrics,
) -> Value {
    let (state, age) = classify_handshake(status, now);
    json!({
        "schema_version": SCHEMA_VERSION,
        "captured_unix_s": now.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs()),
        "handshake_state": state.as_str(),
        "handshake_age_s": age,
        "healthy": state == HandshakeState::Fresh,
        "process_rss_kib": pm.rss_kib,
        "process_fd_count": pm.fd_count,
    })
}

/// Builds an allowlisted local health snapshot using `/proc/self` process metrics.
#[must_use]
pub fn snapshot(status: HandshakeStatus, now: SystemTime) -> Value {
    let rss_kib = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_vm_rss_kib(&s));
    let fd_count = fs::read_dir("/proc/self/fd")
        .ok()
        .map(|d| d.filter(Result::is_ok).count() as u64);
    snapshot_with_process(status, now, ProcessMetrics { rss_kib, fd_count })
}

/// Parses a sidecar log line into a state-transition event.
#[must_use]
pub fn parse_log_event(line: &str) -> Option<TelemetryEvent> {
    use TelemetryEvent as E;
    const SIMPLE: [(&str, E); 9] = [
        ("delete stale wg0", E::Startup),
        ("apply drop-all firewall", E::Startup),
        ("startup complete", E::Startup),
        ("handshake fresh, tunnel recovered", E::FreshRecovery),
        ("handshake stale", E::StaleLog),
        ("re-establish failed", E::Reapply),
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
}

impl TransitionTracker {
    #[must_use]
    pub fn new(window_start_s: u64) -> Self {
        Self {
            window_start_s,
            ..Self::default()
        }
    }

    /// Marks partial log coverage if the container or retained logs start after `window_start_s`.
    pub fn evaluate_log_coverage(&mut self, created_s: Option<u64>, earliest_log_s: Option<u64>) {
        if created_s.is_none_or(|c| c > self.window_start_s)
            || earliest_log_s.is_none_or(|e| e > self.window_start_s)
        {
            self.summary.partial_log_coverage = true;
        }
    }

    /// Records one timestamped event (seconds since UNIX epoch).
    pub fn record(&mut self, ts_s: u64, event: TelemetryEvent) {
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
            E::Reapply => {}
            E::HandshakeReadError => inc(&mut self.summary.handshake_read_errors),
            E::MissingInterface => {
                inc(&mut self.summary.missing_interface);
                self.outage_start_s.get_or_insert(ts_s);
            }
            E::ExhaustedRetries(src) => {
                if src == ExitSource::Watchdog || !self.exhausted_latched {
                    inc(&mut self.summary.exhausted_retries);
                }
                self.exhausted_latched = true;
                self.outage_start_s.get_or_insert(ts_s);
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
        let mut out = self.summary.clone();
        if let Some(start) = self.outage_start_s {
            out.open_outage = true;
            let dur = now_s.saturating_sub(start.max(self.window_start_s));
            out.unhealthy_secs_total = out.unhealthy_secs_total.saturating_add(dur);
            out.longest_outage_secs = out.longest_outage_secs.max(dur);
        }
        out
    }

    fn close_outage(&mut self, ts_s: u64, in_win: bool) {
        if let Some(start) = self.outage_start_s.take() {
            if in_win {
                let dur = ts_s.saturating_sub(start.max(self.window_start_s));
                self.summary.unhealthy_secs_total =
                    self.summary.unhealthy_secs_total.saturating_add(dur);
                self.summary.longest_outage_secs = self.summary.longest_outage_secs.max(dur);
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
    let keys = [
        "captured_unix_s",
        "handshake_age_s",
        "handshake_state",
        "healthy",
        "process_fd_count",
        "process_rss_kib",
        "schema_version",
    ];
    if obj.len() != keys.len() || !keys.iter().all(|k| obj.contains_key(*k)) {
        return Err(err("unexpected snapshot keys"));
    }
    if obj["schema_version"].as_u64() != Some(SCHEMA_VERSION) {
        return Err(err("unsupported schema_version"));
    }
    let st = obj["handshake_state"].as_str().ok_or(err("state"))?;
    let healthy = obj["healthy"].as_bool().ok_or(err("healthy"))?;
    let age = match &obj["handshake_age_s"] {
        Value::Null => None,
        v => Some(v.as_u64().ok_or(err("age"))?),
    };
    let nums_ok = ["captured_unix_s", "process_rss_kib", "process_fd_count"]
        .iter()
        .all(|k| obj[*k].is_null() || obj[*k].as_u64().is_some());
    let state_ok = match st {
        "fresh" => healthy && age.is_some_and(|a| a <= MAX_HANDSHAKE_AGE.as_secs()),
        "stale" => !healthy && age.is_some_and(|a| a > MAX_HANDSHAKE_AGE.as_secs()),
        "never" | "missing" | "clock_skew" => !healthy && age.is_none(),
        _ => false,
    };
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
                stale_episodes: 1,
                fresh_recoveries: 2,
                unhealthy_secs_total: 450,
                longest_outage_secs: 300,
                open_outage: true,
                handshake_read_errors: 1,
                missing_interface: 1,
                exhausted_retries: 1,
                pf_rollback_failures: 1,
                partial_log_coverage: false,
            }
        );

        let mut rot = TransitionTracker::new(1000);
        rot.evaluate_log_coverage(Some(500), Some(1500));
        assert!(rot.finish(2000).partial_log_coverage);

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
}
