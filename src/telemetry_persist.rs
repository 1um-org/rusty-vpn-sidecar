//! Private supervisor telemetry files and local transport.

use crate::telemetry::{self, InterfaceCounters, TelemetryEvent, TransitionTracker};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const JOURNAL: &str = "telemetry-events.jsonl";
const BACKUP: &str = "telemetry-events.jsonl.1";
const COUNTERS: &str = "wg-counters.json";
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

pub(crate) fn epoch(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn runtime_dir() -> PathBuf {
    std::env::var_os("VPN_TELEMETRY_RUNTIME_DIR").map_or_else(
        || Path::new(crate::health::DATA_PLANE_DEGRADED_PATH).with_file_name(""),
        PathBuf::from,
    )
}

fn port_file() -> PathBuf {
    std::env::var_os("PIA_PORT_FILE").map_or_else(
        || PathBuf::from(crate::pia::config::DEFAULT_PIA_PORT_FILE),
        PathBuf::from,
    )
}

pub(crate) fn runtime_dirs() -> impl Iterator<Item = PathBuf> {
    let preferred = runtime_dir();
    let fallback = if std::env::var_os("VPN_TELEMETRY_RUNTIME_DIR").is_none() {
        port_file()
            .parent()
            .filter(|p| !p.as_os_str().is_empty() && *p != preferred)
            .map(Path::to_path_buf)
    } else {
        None
    };
    std::iter::once(preferred).chain(fallback)
}

#[cfg(target_os = "linux")]
fn state_dirs() -> [PathBuf; 2] {
    let preferred = std::env::var_os("VPN_TELEMETRY_DIR")
        .map(PathBuf::from)
        .or_else(|| port_file().parent().map(Path::to_path_buf))
        .unwrap_or_else(runtime_dir);
    [preferred, runtime_dir()]
}

fn require_regular(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if !m.is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-regular telemetry file",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn open_private(path: &Path, options: &mut OpenOptions) -> io::Result<File> {
    require_regular(path)?;
    let file = options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "non-regular telemetry file",
        ));
    }
    Ok(file)
}

pub(crate) fn atomic_private(dest: &Path, body: &[u8]) -> io::Result<()> {
    atomic_private_with_commit(dest, body, |tmp, dst| fs::rename(tmp, dst))
}

pub(crate) fn atomic_private_with_commit(
    dest: &Path,
    body: &[u8],
    commit: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    require_regular(dest)?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let temp = dest.with_file_name(format!(".state-{}-{seq}", std::process::id()));
    let mut file = open_private(&temp, OpenOptions::new().write(true).create_new(true))?;
    let result = (|| {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(body)?;
        file.sync_all()?;
        commit(&temp, dest)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn read_private(path: &Path, max: u64) -> io::Result<String> {
    let mut body = String::new();
    open_private(path, OpenOptions::new().read(true))?
        .take(max + 1)
        .read_to_string(&mut body)?;
    if body.len() as u64 > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "telemetry file too large",
        ));
    }
    Ok(body)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CounterState {
    pub(crate) generation: u64,
    pub(crate) last_rx_bytes: u64,
    pub(crate) last_tx_bytes: u64,
    pub(crate) cumulative_rx_bytes: u64,
    pub(crate) cumulative_tx_bytes: u64,
}

impl CounterState {
    pub(crate) fn observe(
        previous: Option<Self>,
        sample: InterfaceCounters,
        recreated: bool,
    ) -> Self {
        let InterfaceCounters { rx_bytes, tx_bytes } = sample;
        let (generation, cumulative_rx_bytes, cumulative_tx_bytes) = match previous {
            Some(old) => {
                let reset =
                    recreated || rx_bytes < old.last_rx_bytes || tx_bytes < old.last_tx_bytes;
                let (rx_delta, tx_delta) = if reset {
                    (rx_bytes, tx_bytes)
                } else {
                    (rx_bytes - old.last_rx_bytes, tx_bytes - old.last_tx_bytes)
                };
                (
                    old.generation.saturating_add(u64::from(reset)),
                    old.cumulative_rx_bytes.saturating_add(rx_delta),
                    old.cumulative_tx_bytes.saturating_add(tx_delta),
                )
            }
            None => (1, rx_bytes, tx_bytes),
        };
        Self {
            generation,
            last_rx_bytes: rx_bytes,
            last_tx_bytes: tx_bytes,
            cumulative_rx_bytes,
            cumulative_tx_bytes,
        }
    }

    pub(crate) fn insert(self, snapshot: &mut Value) {
        let fields = serde_json::to_value(self).expect("numeric counter state serializes");
        for (key, val) in fields.as_object().expect("counter state is an object") {
            snapshot[key] = val.clone();
        }
    }

    pub(crate) fn read_file(path: &Path) -> Option<Self> {
        serde_json::from_str(&read_private(path, 4096).ok()?).ok()
    }

    fn read(dir: &Path) -> Option<Self> {
        Self::read_file(&dir.join(COUNTERS))
    }
}

#[derive(Deserialize, Serialize)]
struct JournalRecord {
    ts: u64,
    event: String,
}

pub(crate) struct StateDir(PathBuf);

impl StateDir {
    #[cfg(target_os = "linux")]
    pub(crate) fn open(now: u64) -> Option<Self> {
        let [preferred, fallback] = state_dirs();
        if preferred == fallback {
            let _ = fs::create_dir_all(&fallback);
        }
        for dir in [preferred, fallback.clone()] {
            if dir == fallback && fs::create_dir_all(&dir).is_err() {
                continue;
            }
            let store = Self(dir);
            if store.record(now, "coverage").is_ok() {
                return Some(store);
            }
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn read() -> Option<Self> {
        state_dirs()
            .into_iter()
            .filter_map(|dir| {
                let modified = [JOURNAL, COUNTERS]
                    .into_iter()
                    .filter_map(|file| {
                        fs::symlink_metadata(dir.join(file))
                            .ok()
                            .filter(|m| m.is_file())?
                            .modified()
                            .ok()
                    })
                    .max()?;
                Some((modified, dir))
            })
            .max_by_key(|(modified, _)| *modified)
            .map(|(_, dir)| Self(dir))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn counters_path(&self) -> PathBuf {
        self.0.join(COUNTERS)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn counters(&self) -> Option<CounterState> {
        CounterState::read(&self.0)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn save_counters(&self, counters: CounterState) -> io::Result<()> {
        atomic_private(&self.0.join(COUNTERS), &serde_json::to_vec(&counters)?)
    }

    pub(crate) fn record(&self, ts: u64, line: &str) -> io::Result<()> {
        use TelemetryEvent as E;
        // Persist only fixed messages and outage objects emitted by the supervisor itself.
        let safe = match telemetry::parse_log_event(line) {
            Some(E::Startup) => "startup complete",
            Some(E::FreshRecovery) => "handshake fresh, tunnel recovered",
            Some(E::StaleLog) => "handshake stale",
            Some(E::Reestablish) => "re-establishing tunnel",
            Some(E::ReestablishFailed) => "re-establish failed",
            Some(E::HandshakeReadError) => "handshake check failed",
            Some(E::MissingInterface) => "wg0 missing",
            Some(E::PfTransient) => "PIA port forwarding transient failure",
            Some(E::PfClosed) => "PIA port forwarding failed (closed)",
            Some(E::ExhaustedRetries(_)) => "tunnel flapping (",
            Some(E::PfRollbackFailure(_)) => "PIA port forwarding firewall rollback failed",
            Some(E::Outage(_)) if line.starts_with("outage_transition {") => line,
            _ if line == "coverage" => line,
            _ => return Ok(()),
        };
        let mut row = serde_json::to_vec(&JournalRecord {
            ts,
            event: safe.to_owned(),
        })?;
        row.push(b'\n');
        let path = self.0.join(JOURNAL);
        let mut file = open_private(&path, OpenOptions::new().create(true).append(true))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        if file.metadata()?.len().saturating_add(row.len() as u64) > MAX_JOURNAL_BYTES {
            let backup = self.0.join(BACKUP);
            require_regular(&backup)?;
            drop(file);
            fs::rename(&path, backup)?;
            file = open_private(&path, OpenOptions::new().create_new(true).append(true))?;
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&row)?;
        file.sync_data()
    }

    pub(crate) fn history(&self, now: u64, mut tracker: TransitionTracker) -> TransitionTracker {
        let mut coverage = None;
        let mut latest = 0;
        let mut complete = true;
        for file in [BACKUP, JOURNAL] {
            match read_private(&self.0.join(file), MAX_JOURNAL_BYTES) {
                Ok(body) => {
                    for line in body.lines() {
                        let Ok(row) = serde_json::from_str::<JournalRecord>(line) else {
                            complete = false;
                            continue;
                        };
                        if row.ts > now {
                            continue;
                        }
                        latest = latest.max(row.ts);
                        if row.event == "coverage" {
                            coverage.get_or_insert(row.ts);
                        }
                        if let Some(event) = telemetry::parse_log_event(&row.event) {
                            tracker.record(row.ts, event);
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(_) => complete = false,
            }
        }
        let coverage = coverage.filter(|_| complete && now.saturating_sub(latest) <= 120);
        tracker.evaluate_log_coverage(coverage, coverage);
        tracker
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn insert_pf(
    snapshot: &mut Value,
    path: Option<&Path>,
    daemon_port: Option<Option<u16>>,
) {
    snapshot["pf_enabled"] = path.is_some().into();
    if let Some(path) = path {
        let present = fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
        snapshot["port_file_present"] = present.into();
        if let Some(port) = daemon_port {
            let published = read_private(path, 32)
                .ok()
                .and_then(|v| v.trim().parse::<u16>().ok());
            snapshot["pf_lease_valid"] = port.is_some().into();
            snapshot["daemon_port_match"] = port.map(|active| published == Some(active)).into();
        }
    }
}

/// Reads the running supervisor's snapshot, falling back to same-namespace /proc and kernel data.
#[cfg(target_os = "linux")]
pub async fn snapshot() -> Option<Value> {
    if let Some(snapshot) = ipc::query().await {
        return Some(snapshot);
    }
    let supervisor = ipc::supervisor(Path::new("/proc"))?;
    let stats = fs::read_to_string(supervisor.join("net/dev")).ok()?;
    let sample = telemetry::parse_proc_net_dev(&stats, "wg0")?;
    let status = crate::tunnel::KernelTunnel::new("wg0")
        .handshake_status()
        .await
        .ok()?;
    if status == crate::tunnel::HandshakeStatus::Missing {
        return None;
    }
    let now_sys = SystemTime::now();
    let now = epoch(now_sys);
    let mut snapshot =
        telemetry::snapshot_with_process(status, now_sys, telemetry::process_metrics(&supervisor));
    snapshot["wg_rx_bytes"] = sample.rx_bytes.into();
    snapshot["wg_tx_bytes"] = sample.tx_bytes.into();
    let state = StateDir::read();
    let saved = state.as_ref().and_then(StateDir::counters);
    CounterState::observe(saved, sample, false).insert(&mut snapshot);
    if let Ok(env) = crate::env::ResolvedEnv::from_env_with_default_wg_path(Path::new(
        crate::env::DEFAULT_WG_CONFIG_PATH,
    )) {
        let port = match &env.mode {
            crate::env::VpnMode::Pia(pia) if pia.pf_enabled => Some(pia.port_file.as_path()),
            _ => None,
        };
        insert_pf(&mut snapshot, port, None);
    }
    let mut tracker = TransitionTracker::new(now.saturating_sub(telemetry::WINDOW_S));
    if let Some(store) = state {
        tracker = store.history(now, tracker);
    } else {
        tracker.evaluate_log_coverage(None, None);
    }
    if snapshot["healthy"] == true {
        tracker.record(now, TelemetryEvent::Handshake(status));
    } else {
        tracker.mark_open(now);
    }
    snapshot["transitions"] = serde_json::to_value(tracker.finish(now)).ok()?;
    Some(snapshot)
}

pub(crate) mod ipc {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::time::{timeout, Duration};

    const SOCKET: &str = "telemetry.sock";
    const PID_FILE: &str = "supervisor.pid";

    pub(crate) struct Server {
        task: tokio::task::JoinHandle<()>,
        dir: PathBuf,
        latest: Arc<Mutex<Value>>,
    }

    impl Server {
        #[cfg(target_os = "linux")]
        pub(crate) fn bind(initial: Value) -> io::Result<Self> {
            Self::bind_in(runtime_dirs(), &initial)
        }

        #[cfg(any(target_os = "linux", test))]
        fn bind_in(dirs: impl IntoIterator<Item = PathBuf>, initial: &Value) -> io::Result<Self> {
            let mut result = Err(io::ErrorKind::NotFound.into());
            for dir in dirs {
                result = Self::bind_at(dir, initial);
                if result.is_ok() {
                    break;
                }
            }
            result
        }

        fn bind_at(dir: PathBuf, initial: &Value) -> io::Result<Self> {
            fs::create_dir_all(&dir)?;
            let socket = dir.join(SOCKET);
            let staging = dir.join(format!(".{}", std::process::id()));
            let temp = staging.join(SOCKET);
            if fs::symlink_metadata(&staging).is_ok_and(|m| m.is_dir()) {
                if fs::symlink_metadata(&temp).is_ok_and(|m| m.file_type().is_socket()) {
                    fs::remove_file(&temp)?;
                }
                fs::remove_dir(&staging)?;
            }
            fs::DirBuilder::new().mode(0o700).create(&staging)?;
            let result = (|| {
                let listener = UnixListener::bind(&temp)?;
                fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
                if fs::symlink_metadata(&socket).is_ok_and(|m| !m.file_type().is_socket()) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                fs::rename(&temp, &socket)?;
                if let Err(e) = atomic_private(
                    &dir.join(PID_FILE),
                    std::process::id().to_string().as_bytes(),
                ) {
                    let _ = fs::remove_file(&socket);
                    return Err(e);
                }
                Ok(listener)
            })();
            let _ = fs::remove_file(&temp);
            let _ = fs::remove_dir(&staging);
            let listener = result?;
            let latest = Arc::new(Mutex::new(initial.clone()));
            let current = Arc::clone(&latest);
            let task = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    let mut snapshot = current.lock().expect("telemetry mutex").clone();
                    let pm = telemetry::process_metrics(Path::new("/proc/self"));
                    snapshot["process_rss_kib"] = serde_json::json!(pm.rss_kib);
                    // The accepted stream belongs to the request, not baseline supervisor usage.
                    snapshot["process_fd_count"] =
                        serde_json::json!(pm.fd_count.map(|n| n.saturating_sub(2)));
                    if let Ok(body) = serde_json::to_vec(&snapshot) {
                        let _ = timeout(Duration::from_secs(1), stream.write_all(&body)).await;
                    }
                }
            });
            Ok(Self { task, dir, latest })
        }

        pub(crate) fn publish(&self, snapshot: Value) {
            *self.latest.lock().expect("telemetry mutex") = snapshot;
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
            let _ = fs::remove_file(self.dir.join(SOCKET));
            let _ = fs::remove_file(self.dir.join(PID_FILE));
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn query() -> Option<Value> {
        for dir in runtime_dirs() {
            if let Some(snapshot) = query_at(&dir).await {
                return Some(snapshot);
            }
        }
        None
    }

    async fn query_at(dir: &Path) -> Option<Value> {
        let snapshot = timeout(Duration::from_secs(2), async {
            let stream = UnixStream::connect(dir.join(SOCKET)).await.ok()?;
            let mut body = Vec::new();
            stream.take(64 * 1024).read_to_end(&mut body).await.ok()?;
            serde_json::from_slice(&body).ok()
        })
        .await
        .ok()??;
        telemetry::validate_snapshot(&snapshot).ok()?;
        let captured = snapshot["captured_unix_s"].as_u64()?;
        (epoch(SystemTime::now()).saturating_sub(captured) <= 30).then_some(snapshot)
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn supervisor(proc_root: &Path) -> Option<PathBuf> {
        find_supervisor(proc_root, runtime_dirs().map(|dir| dir.join(PID_FILE)))
    }

    #[cfg(target_os = "linux")]
    fn find_supervisor(
        proc_root: &Path,
        pid_files: impl IntoIterator<Item = PathBuf>,
    ) -> Option<PathBuf> {
        use std::os::unix::ffi::OsStrExt as _;
        let is_supervisor = |pid: u32| {
            let dir = proc_root.join(pid.to_string());
            (pid != std::process::id()
                && fs::read(dir.join("cmdline")).is_ok_and(|v| {
                    let mut args = v.split(|b| *b == 0);
                    let exe = args.next().unwrap_or_default();
                    exe.rsplit(|b| *b == b'/').next() == Some(b"vpn-sidecar".as_slice())
                        && args.all(|arg| arg.is_empty())
                })
                && fs::read_link(dir.join("exe")).is_ok_and(|p| {
                    p.file_name()
                        .is_some_and(|s| s.as_bytes() == b"vpn-sidecar")
                }))
            .then_some(dir)
        };
        for path in pid_files {
            if let Some(dir) = read_private(&path, 32)
                .ok()
                .and_then(|pid| pid.parse().ok())
                .and_then(is_supervisor)
            {
                return Some(dir);
            }
        }
        fs::read_dir(proc_root)
            .ok()?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
            .find_map(is_supervisor)
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stale_pid_file_and_cli_process_are_skipped_when_scanning_proc() {
        let dir = super::tests::scratch("proc");
        let pidfile = dir.join(PID_FILE);
        let self_pid = std::process::id();
        let candidates = [
            (self_pid, b"/bin/vpn-sidecar\0".as_slice()),
            (self_pid + 1, b"/bin/vpn-sidecar\0telemetry\0"),
            (self_pid + 2, b"/bin/vpn-sidecar\0"),
        ];
        for (pid, args) in candidates {
            let proc_dir = dir.join(pid.to_string());
            fs::create_dir(&proc_dir).unwrap();
            fs::write(proc_dir.join("cmdline"), args).unwrap();
            std::os::unix::fs::symlink("/bin/vpn-sidecar", proc_dir.join("exe")).unwrap();
        }
        atomic_private(&pidfile, (self_pid + 1).to_string().as_bytes()).unwrap();
        assert_eq!(
            find_supervisor(&dir, [pidfile.clone()]),
            Some(dir.join((self_pid + 2).to_string()))
        );
        for (pid, _) in candidates {
            let proc_dir = dir.join(pid.to_string());
            fs::remove_file(proc_dir.join("cmdline")).unwrap();
            fs::remove_file(proc_dir.join("exe")).unwrap();
            fs::remove_dir(proc_dir).unwrap();
        }
        assert!(find_supervisor(&dir, [pidfile.clone()]).is_none());
        fs::remove_file(pidfile).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[cfg(test)]
    #[tokio::test]
    async fn private_socket_serves_published_snapshot_and_cleans_up() {
        let dir = super::tests::scratch("ipc");
        let blocked = dir.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        let staging = dir.join(format!(".{}", std::process::id()));
        fs::create_dir(&staging).unwrap();
        drop(UnixListener::bind(staging.join(SOCKET)).unwrap());
        let now = SystemTime::now();
        let first = telemetry::snapshot_with_process(
            crate::tunnel::HandshakeStatus::Never,
            now,
            Default::default(),
        );
        let server = Server::bind_in([blocked.clone(), dir.clone()], &first).unwrap();
        assert!(!staging.exists());
        for path in [dir.join(SOCKET), dir.join(PID_FILE)] {
            assert_eq!(
                fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(query_at(&dir).await.unwrap()["handshake_state"], "never");
        let mut next = telemetry::snapshot_with_process(
            crate::tunnel::HandshakeStatus::At(now),
            now,
            Default::default(),
        );
        next["wg_rx_bytes"] = 4096.into();
        next["wg_tx_bytes"] = 1024.into();
        server.publish(next);
        let snapshot = query_at(&dir).await.unwrap();
        assert_eq!(snapshot["handshake_state"], "fresh");
        assert_eq!(snapshot["wg_rx_bytes"], 4096);
        #[cfg(target_os = "linux")]
        {
            assert!(snapshot["process_rss_kib"].as_u64().unwrap() > 0);
            assert!(snapshot["process_fd_count"].as_u64().unwrap() > 0);
        }
        let mut stale = snapshot;
        let stale_at = now - Duration::from_secs(31);
        stale["captured_unix_s"] = epoch(stale_at).into();
        stale["utc_date"] = telemetry::format_utc_date(stale_at).into();
        server.publish(stale);
        assert!(query_at(&dir).await.is_none());
        drop(server);
        assert!(query_at(&dir).await.is_none());
        assert!(!dir.join(PID_FILE).exists());
        fs::remove_file(blocked).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vst-{}-{name}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn cumulative_counters_survive_reopen_and_either_counter_reset() {
        let dir = scratch("counters");
        let store = StateDir(dir.clone());
        let first = CounterState::observe(
            None,
            InterfaceCounters {
                rx_bytes: 500,
                tx_bytes: 800,
            },
            false,
        );
        store.save_counters(first).unwrap();
        let previous = store.counters();
        let reset = CounterState::observe(
            previous,
            InterfaceCounters {
                rx_bytes: 600,
                tx_bytes: 5,
            },
            false,
        );
        assert_eq!(reset.generation, 2);
        assert_eq!(reset.cumulative_rx_bytes, 1100);
        assert_eq!(reset.cumulative_tx_bytes, 805);
        let larger = CounterState::observe(
            Some(reset),
            InterfaceCounters {
                rx_bytes: 602,
                tx_bytes: 7,
            },
            false,
        );
        assert_eq!(larger.generation, 2);
        assert_eq!(larger.cumulative_rx_bytes, 1102);
        assert_eq!(larger.cumulative_tx_bytes, 807);
        let mut snapshot = serde_json::json!({});
        larger.insert(&mut snapshot);
        assert_eq!(snapshot["generation"], 2);
        assert_eq!(
            fs::metadata(dir.join(COUNTERS))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::remove_file(dir.join(COUNTERS)).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn journal_rotates_and_refuses_symlinks_and_raw_log_payloads() {
        let dir = scratch("journal");
        let store = StateDir(dir.clone());
        let journal = dir.join(JOURNAL);
        let backup = dir.join(BACKUP);
        std::os::unix::fs::symlink("/dev/null", &journal).unwrap();
        assert!(store.record(20, "coverage").is_err());
        fs::remove_file(&journal).unwrap();
        let fill = serde_json::to_vec(&JournalRecord {
            ts: 20,
            event: "x".repeat(MAX_JOURNAL_BYTES as usize - 22),
        })
        .unwrap();
        fs::write(&journal, &fill).unwrap();
        store.record(30, "coverage").unwrap();
        store
            .record(31, "PIA port forwarding transient failure: sample.private")
            .unwrap();
        let retained = fs::read_to_string(&journal).unwrap();
        assert!(!retained.contains("sample.private"));
        assert_eq!(fs::read(&backup).unwrap(), fill);
        assert_eq!(
            fs::metadata(&journal).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let summary = store.history(40, TransitionTracker::new(30)).finish(40);
        assert_eq!(summary.pf_transient_failures, 1);
        assert!(!summary.partial_log_coverage);
        fs::remove_file(journal).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
