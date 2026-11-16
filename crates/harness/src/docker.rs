//! Docker / Compose wrapper (shells out to the `docker` CLI). DESIGN.md sections 3-4.
//! Paths are resolved from the workspace root (`env!("CARGO_MANIFEST_DIR")/../..`), not the cwd.
use crate::Result;
use std::path::PathBuf;
use std::time::Duration;

pub const PROJECT: &str = "rmbx-harness";

pub struct Output {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub struct ContainerState {
    pub running: bool,
    pub exit_code: i32,
    pub started_at: String,
    pub restart_count: u64,
}

/// One Compose session for one test, with its own run dir `tests/harness/.run/<test_id>/`.
pub struct Compose {
    pub test_id: String,
    pub run_dir: PathBuf,
}

/// `SIDECAR_IMAGE` or `vpn-sidecar:dev`.
pub fn sidecar_image() -> String {
    unimplemented!()
}
/// `TORRENT_IMAGE` or `lscr.io/linuxserver/transmission:4.0.6`.
pub fn torrent_image() -> String {
    unimplemented!()
}
/// `docker image inspect <name>` succeeds.
pub fn image_exists(_name: &str) -> bool {
    unimplemented!()
}
/// `Err("sidecar image missing: <name>")` when the sidecar image does not exist.
pub fn require_sidecar() -> Result<()> {
    unimplemented!()
}

impl Compose {
    /// Creates the run dir and subdirs pcap, seed, watch, torrents; runs `down` for a clean start.
    pub fn new(_test_id: &str) -> Result<Compose> {
        unimplemented!()
    }
    /// `docker compose -f tests/harness/compose.yaml -p rmbx-harness --profile <profile> <args..>` with env
    /// SIDECAR_IMAGE, TORRENT_IMAGE, HARNESS_RUN_DIR (absolute) set. Does not fail on non-zero exit.
    pub fn compose(&self, _profile: &str, _args: &[&str]) -> Result<Output> {
        unimplemented!()
    }
    /// `up -d --build [services]`; Err on non-zero exit (stderr in message).
    pub fn up(&self, _profile: &str, _services: &[&str]) -> Result<()> {
        unimplemented!()
    }
    /// `down -v --remove-orphans` with both profiles. Best effort, never panics.
    pub fn down(&self) {
        unimplemented!()
    }
    pub fn stop(&self, _svc: &str) -> Result<()> {
        unimplemented!()
    }
    pub fn start(&self, _svc: &str) -> Result<()> {
        unimplemented!()
    }
    /// `rm -sf <svc>`
    pub fn rm(&self, _svc: &str) -> Result<()> {
        unimplemented!()
    }
    /// `docker kill -s <signal> <container id of svc>`
    pub fn kill(&self, _svc: &str, _signal: &str) -> Result<()> {
        unimplemented!()
    }
    /// `exec -T <svc> <args..>`
    pub fn exec(&self, _svc: &str, _args: &[&str]) -> Result<Output> {
        unimplemented!()
    }
    /// `logs --no-color <svc>`, stdout and stderr concatenated.
    pub fn logs(&self, _svc: &str) -> Result<String> {
        unimplemented!()
    }
    /// `ps -aq <svc>` first id.
    pub fn container_id(&self, _svc: &str) -> Result<String> {
        unimplemented!()
    }
    pub fn state(&self, _svc: &str) -> Result<ContainerState> {
        unimplemented!()
    }
    /// Polls `docker inspect` health status until `healthy`; Err with last status and a logs tail on timeout.
    pub fn wait_healthy(&self, _svc: &str, _timeout: Duration) -> Result<()> {
        unimplemented!()
    }
}

/// Polls `f` every second until it returns Ok(true) or the timeout passes (Err names `what`).
pub fn wait_for<F: FnMut() -> Result<bool>>(_what: &str, _timeout: Duration, _f: F) -> Result<()> {
    unimplemented!()
}
