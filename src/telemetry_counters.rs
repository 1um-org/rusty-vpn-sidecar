//! Off-thread WireGuard counter persistence with bounded initial load and
//! generation-fenced atomic commits.

use crate::telemetry::InterfaceCounters;
use crate::telemetry_persist::{self, CounterState};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Minimum interval between routine counter persistence writes when no reset occurred.
const COUNTER_PERSIST_INTERVAL: Duration = Duration::from_secs(60);

/// Bounded timeout for background checkpoint load and shutdown/fail-closed persistence.
pub(crate) const COUNTER_IO_TIMEOUT: Duration = Duration::from_millis(250);

fn lock_unpoison<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[derive(Debug, Default)]
pub(crate) struct CheckpointCoord {
    latest_gen: AtomicU64,
    commit_lock: Mutex<u64>,
}

impl CheckpointCoord {
    pub(crate) fn claim_gen(&self) -> u64 {
        self.latest_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn is_stale(&self, generation: u64) -> bool {
        generation < self.latest_gen.load(Ordering::SeqCst)
    }
}

pub(crate) fn checkpoint_coord(path: &Path) -> Arc<CheckpointCoord> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<CheckpointCoord>>>> = OnceLock::new();
    let map = REGISTRY.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = lock_unpoison(map);
    Arc::clone(guard.entry(path.to_path_buf()).or_default())
}

thread_local! {
    static ACTIVE_WRITE_GEN: RefCell<Option<(PathBuf, u64)>> = const { RefCell::new(None) };
}

struct ActiveWriteGenGuard(Option<(PathBuf, u64)>);

impl ActiveWriteGenGuard {
    fn enter(path: PathBuf, generation: u64) -> Self {
        Self(ACTIVE_WRITE_GEN.with(|c| c.borrow_mut().replace((path, generation))))
    }
}

impl Drop for ActiveWriteGenGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        ACTIVE_WRITE_GEN.with(|c| *c.borrow_mut() = prev);
    }
}

/// Loads persisted counter state on a background thread within `timeout`,
/// falling back to `None` if the read stalls or spawning fails.
#[must_use]
pub(crate) fn load_bounded<F>(path: PathBuf, load: F, timeout: Duration) -> Option<CounterState>
where
    F: FnOnce(&Path) -> Option<CounterState> + Send + 'static,
{
    if timeout.is_zero() {
        return None;
    }
    let (tx, rx) = mpsc::sync_channel::<Option<CounterState>>(1);
    let spawned = std::thread::Builder::new()
        .name("wg-counter-load".into())
        .spawn(move || {
            let _ = tx.try_send(load(&path));
        })
        .is_ok();
    if spawned {
        rx.recv_timeout(timeout).ok().flatten()
    } else {
        None
    }
}

/// Saves `state` to `path` with mode `0600` and generation fencing.
pub(crate) fn save_fenced(path: &Path, state: CounterState) {
    let coord = checkpoint_coord(path);
    let generation = ACTIVE_WRITE_GEN
        .with(|c| {
            c.borrow()
                .as_ref()
                .filter(|(p, _)| p == path)
                .map(|(_, g)| *g)
        })
        .unwrap_or_else(|| coord.claim_gen());
    save_with_coord(path, state, &coord, generation);
}

fn save_with_coord(path: &Path, state: CounterState, coord: &CheckpointCoord, generation: u64) {
    if coord.is_stale(generation) {
        return;
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = fs::create_dir_all(parent);
    }
    let Ok(body) = serde_json::to_vec(&state) else {
        return;
    };
    let _ = telemetry_persist::atomic_private_with_commit(path, &body, |tmp, dest| {
        let mut committed = lock_unpoison(&coord.commit_lock);
        if coord.is_stale(generation) || generation <= *committed {
            drop(committed);
            let _ = fs::remove_file(tmp);
            return Ok(());
        }
        let res = fs::rename(tmp, dest);
        if res.is_ok() {
            *committed = generation;
        }
        res
    });
}

#[derive(Debug, Default)]
struct PersisterState {
    completed_seq: u64,
    pending: Option<(u64, u64, CounterState)>,
    closed: bool,
}

struct SeqCompleteGuard<'a>(&'a (Mutex<PersisterState>, Condvar), u64);

impl Drop for SeqCompleteGuard<'_> {
    fn drop(&mut self) {
        lock_unpoison(&self.0 .0).completed_seq = self.1;
        self.0 .1.notify_all();
    }
}

/// Stateful sampler that tracks monotonic `wg0` [`CounterState`] and offloads
/// best-effort persistence to a background thread over a 1-slot mailbox.
#[derive(Debug)]
pub(crate) struct CounterRecorder {
    current: Option<CounterState>,
    last_saved_at: Option<Instant>,
    last_saved: Option<CounterState>,
    coord: Option<Arc<CheckpointCoord>>,
    shared: Arc<(Mutex<PersisterState>, Condvar)>,
    worker_alive: bool,
    next_seq: u64,
    last_enqueued_seq: u64,
}

impl Drop for CounterRecorder {
    fn drop(&mut self) {
        lock_unpoison(&self.shared.0).closed = true;
        self.shared.1.notify_all();
    }
}

impl CounterRecorder {
    /// Creates an in-memory-only recorder when no writable state directory exists.
    #[must_use]
    pub(crate) fn in_memory_only() -> Self {
        Self {
            current: None,
            last_saved_at: None,
            last_saved: None,
            coord: None,
            shared: Arc::new((Mutex::new(PersisterState::default()), Condvar::new())),
            worker_alive: false,
            next_seq: 0,
            last_enqueued_seq: 0,
        }
    }

    /// Opens a recorder for `state` (or in-memory-only if `None`), loading
    /// existing counters with a 250ms bound.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub(crate) fn open_bounded(state: Option<&telemetry_persist::StateDir>) -> Self {
        match state {
            Some(store) => Self::with_path(store.counters_path()),
            None => Self::in_memory_only(),
        }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[must_use]
    pub(crate) fn with_path(path: PathBuf) -> Self {
        Self::with_persister(path, save_fenced)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    #[must_use]
    pub(crate) fn with_persister<F>(path: PathBuf, persist: F) -> Self
    where
        F: FnMut(&Path, CounterState) + Send + 'static,
    {
        Self::with_loader_and_persister(path, CounterState::read_file, persist, COUNTER_IO_TIMEOUT)
    }

    #[must_use]
    pub(crate) fn with_loader_and_persister<L, F>(
        path: PathBuf,
        load: L,
        mut persist: F,
        load_timeout: Duration,
    ) -> Self
    where
        L: FnOnce(&Path) -> Option<CounterState> + Send + 'static,
        F: FnMut(&Path, CounterState) + Send + 'static,
    {
        let current = load_bounded(path.clone(), load, load_timeout);
        let coord = checkpoint_coord(&path);
        let shared = Arc::new((Mutex::new(PersisterState::default()), Condvar::new()));
        let thread_shared = Arc::clone(&shared);
        let worker_alive = std::thread::Builder::new()
            .name("wg-counter-persist".into())
            .spawn(move || {
                loop {
                    let job = {
                        let mut st = lock_unpoison(&thread_shared.0);
                        while st.pending.is_none() && !st.closed {
                            st = thread_shared
                                .1
                                .wait(st)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        match st.pending.take() {
                            Some(job) => job,
                            None => break,
                        }
                    };
                    let (seq, generation, snapshot) = job;
                    let _seq_guard = SeqCompleteGuard(&thread_shared, seq);
                    let _gen_guard = ActiveWriteGenGuard::enter(path.clone(), generation);
                    persist(&path, snapshot);
                }
                lock_unpoison(&thread_shared.0).closed = true;
                thread_shared.1.notify_all();
            })
            .is_ok();
        Self {
            current,
            last_saved_at: None,
            last_saved: current,
            coord: Some(coord),
            shared,
            worker_alive,
            next_seq: 0,
            last_enqueued_seq: 0,
        }
    }

    fn try_enqueue(&mut self, now: Instant) -> bool {
        let (Some(state), Some(coord)) = (self.current, self.coord.as_ref()) else {
            return false;
        };
        if !self.worker_alive {
            return false;
        }
        let mut st = lock_unpoison(&self.shared.0);
        if st.closed {
            self.worker_alive = false;
            return false;
        }
        let seq = self.next_seq.saturating_add(1);
        let generation = coord.claim_gen();
        st.pending = Some((seq, generation, state));
        self.shared.1.notify_one();
        drop(st);
        self.next_seq = seq;
        self.last_enqueued_seq = seq;
        self.last_saved_at = Some(now);
        self.last_saved = Some(state);
        true
    }

    fn wait_for_seq(&self, target_seq: u64, deadline: Instant) {
        let mut st = lock_unpoison(&self.shared.0);
        while st.completed_seq < target_seq && !st.closed {
            let Some(rem) = deadline
                .checked_duration_since(Instant::now())
                .filter(|r| !r.is_zero())
            else {
                break;
            };
            st = self
                .shared
                .1
                .wait_timeout(st, rem)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// Observes a counter sample, updating in-memory state and enqueueing
    /// background persistence immediately on reset/recreate or periodically when
    /// changed without blocking the caller.
    pub(crate) fn observe(
        &mut self,
        sample: InterfaceCounters,
        recreated: bool,
        now: Instant,
    ) -> CounterState {
        let prev = self.current;
        let next = CounterState::observe(prev, sample, recreated);
        self.current = Some(next);
        let reset = recreated || prev.is_some_and(|old| next.generation > old.generation);
        let changed = self.last_saved != Some(next);
        let due = self
            .last_saved_at
            .is_none_or(|t| now.saturating_duration_since(t) >= COUNTER_PERSIST_INTERVAL);
        if reset || (changed && due) {
            self.try_enqueue(now);
        }
        next
    }

    /// Samples `ifname` via `reader` into memory only (no disk I/O or lock).
    pub(crate) fn sample_in_memory_with(
        &mut self,
        ifname: &str,
        recreated: bool,
        reader: impl FnOnce(&str) -> Option<InterfaceCounters>,
    ) {
        if let Some(sample) = reader(ifname) {
            self.current = Some(CounterState::observe(self.current, sample, recreated));
        }
    }

    /// Best-effort persistence of any unsaved totals, waiting at most `timeout`.
    pub(crate) fn persist_unsaved(&mut self, timeout: Duration) {
        if self.current.is_some() && self.last_saved != self.current {
            let _ = self.try_enqueue(Instant::now());
        }
        if !timeout.is_zero() && self.worker_alive && self.last_enqueued_seq > 0 {
            self.wait_for_seq(self.last_enqueued_seq, Instant::now() + timeout);
        }
    }

    #[must_use]
    pub(crate) fn current(&self) -> Option<CounterState> {
        self.current
    }
}

/// Loads persisted counters from `path`, applies `sample`, and saves best-effort
/// on a background thread with generation fencing, waiting at most `timeout`.
pub fn persist_sample_best_effort(path: PathBuf, sample: InterfaceCounters, timeout: Duration) {
    let coord = checkpoint_coord(&path);
    let generation = coord.claim_gen();
    let (tx, rx) = mpsc::sync_channel::<()>(1);
    if std::thread::Builder::new()
        .name("wg-counter-shutdown".into())
        .spawn(move || {
            let prev = CounterState::read_file(&path);
            let next = CounterState::observe(prev, sample, false);
            if prev != Some(next) {
                save_with_coord(&path, next, &coord, generation);
            }
            let _ = tx.try_send(());
        })
        .is_ok()
        && !timeout.is_zero()
    {
        let _ = rx.recv_timeout(timeout);
    }
}

/// Resolves the active `StateDir` counters path and persists `sample` best-effort
/// within `timeout` (used by `shutdown_cleanup` after `apply_drop_all`).
#[cfg(target_os = "linux")]
pub fn persist_sample_best_effort_default(sample: InterfaceCounters, timeout: Duration) {
    if let Some(store) = telemetry_persist::StateDir::read() {
        persist_sample_best_effort(store.counters_path(), sample, timeout);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("vsc-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn initial_load_timeout_falls_back_to_fresh_counters_promptly() {
        let dir = scratch("load-timeout");
        let path = dir.join("wg-counters.json");
        let gate = Arc::new((Mutex::new(true), Condvar::new()));
        let gate_bg = Arc::clone(&gate);

        let start = Instant::now();
        let rec = CounterRecorder::with_loader_and_persister(
            path,
            move |_p| {
                let mut g = lock_unpoison(&gate_bg.0);
                while *g {
                    g = gate_bg
                        .1
                        .wait(g)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                Some(CounterState::observe(
                    None,
                    InterfaceCounters {
                        rx_bytes: 999,
                        tx_bytes: 888,
                    },
                    false,
                ))
            },
            |_p, _c| {},
            Duration::from_millis(50),
        );
        assert!(start.elapsed() < Duration::from_millis(500));
        assert_eq!(rec.current(), None);

        *lock_unpoison(&gate.0) = false;
        gate.1.notify_all();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_writer_is_fenced_and_cannot_overwrite_newer_checkpoint() {
        let dir = scratch("fence");
        let path = dir.join("wg-counters.json");
        let started = Arc::new((Mutex::new(false), Condvar::new()));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let started_bg = Arc::clone(&started);
        let release_bg = Arc::clone(&release);

        let mut rec = CounterRecorder::with_loader_and_persister(
            path.clone(),
            |_| None,
            move |p, state| {
                *lock_unpoison(&started_bg.0) = true;
                started_bg.1.notify_all();
                let mut r = lock_unpoison(&release_bg.0);
                while !*r {
                    r = release_bg
                        .1
                        .wait(r)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                save_fenced(p, state);
            },
            Duration::from_millis(50),
        );

        let now = Instant::now();
        rec.observe(
            InterfaceCounters {
                rx_bytes: 1_000,
                tx_bytes: 200,
            },
            false,
            now,
        );
        {
            let mut s = lock_unpoison(&started.0);
            while !*s {
                s = started
                    .1
                    .wait(s)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
        }

        // Newer shutdown sample claims a higher generation and writes immediately.
        persist_sample_best_effort(
            path.clone(),
            InterfaceCounters {
                rx_bytes: 5_000,
                tx_bytes: 900,
            },
            Duration::from_secs(2),
        );
        let after_shutdown = CounterState::read_file(&path).unwrap();
        assert_eq!(after_shutdown.cumulative_rx_bytes, 5_000);
        assert_eq!(after_shutdown.cumulative_tx_bytes, 900);

        // Now release the stalled earlier writer; fencing must prevent rollback.
        *lock_unpoison(&release.0) = true;
        release.1.notify_all();
        rec.persist_unsaved(Duration::from_secs(2));

        let final_state = CounterState::read_file(&path).unwrap();
        assert_eq!(final_state, after_shutdown);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mailbox_is_non_blocking_and_persists_latest_snapshot() {
        let dir = scratch("mailbox");
        let path = dir.join("wg-counters.json");
        let gate = Arc::new((Mutex::new(true), Condvar::new()));
        let saved = Arc::new(Mutex::new(Vec::<CounterState>::new()));
        let gate_bg = Arc::clone(&gate);
        let saved_bg = Arc::clone(&saved);

        let mut rec = CounterRecorder::with_loader_and_persister(
            path,
            |_| None,
            move |_p, state| {
                let mut g = lock_unpoison(&gate_bg.0);
                while *g {
                    g = gate_bg
                        .1
                        .wait(g)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                lock_unpoison(&saved_bg).push(state);
            },
            Duration::from_millis(50),
        );

        let t0 = Instant::now();
        rec.observe(
            InterfaceCounters {
                rx_bytes: 100,
                tx_bytes: 50,
            },
            false,
            t0,
        );
        // Simulate reset so enqueue is immediate while worker is stalled.
        rec.observe(
            InterfaceCounters {
                rx_bytes: 20,
                tx_bytes: 10,
            },
            false,
            t0,
        );
        rec.observe(
            InterfaceCounters {
                rx_bytes: 30,
                tx_bytes: 15,
            },
            true,
            t0,
        );
        assert!(t0.elapsed() < Duration::from_millis(200));

        *lock_unpoison(&gate.0) = false;
        gate.1.notify_all();
        rec.persist_unsaved(Duration::from_secs(2));

        let last = *lock_unpoison(&saved).last().unwrap();
        assert_eq!(last.generation, 3);
        assert_eq!(last.cumulative_rx_bytes, 150);
        assert_eq!(last.cumulative_tx_bytes, 75);
        let _ = fs::remove_dir_all(&dir);
    }
}
