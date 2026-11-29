//! Docker / Compose wrapper (shells out to the `docker` CLI). DESIGN.md sections 3-4.
//! Paths are resolved from the workspace root (`env!("CARGO_MANIFEST_DIR")/../..`), not the cwd.
use crate::{keys, log, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub const PROJECT: &str = "rmbx-harness";

/// Every profile, so that services of both the `vpn` and `novpn` sets can be addressed.
const ALL_PROFILES: &[&str] = &["vpn", "novpn"];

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
    pub override_file: Option<PathBuf>,
    pub extra_env: Vec<(String, String)>,
}

pub(crate) fn workspace_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|e| format!("workspace root: {e}"))
}

/// Runs a program with the given args and extra env; never fails on non-zero exit.
fn run_cmd(program: &str, args: &[String], envs: &[(String, String)]) -> Result<Output> {
    log(&format!("{program} {}", args.join(" ")));
    let mut cmd = Command::new(program);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("cannot run {program}: {e}"))?;
    Ok(Output {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Turns a non-zero exit into an Err that carries stderr.
fn check(out: Output, what: &str) -> Result<Output> {
    if out.code != 0 {
        return Err(format!(
            "{what} failed (exit {}): {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(out)
}

fn to_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// `SIDECAR_IMAGE` or `vpn-sidecar:dev`.
pub fn sidecar_image() -> String {
    std::env::var("SIDECAR_IMAGE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "vpn-sidecar:dev".to_string())
}
const DEFAULT_TORRENT_IMAGE: &str = "lscr.io/linuxserver/transmission:4.0.6@sha256:452310cb020c036d293e879698097acb6cc653db2676610bf8e3b58a3f4d2af5";

/// `TORRENT_IMAGE` or pinned `lscr.io/linuxserver/transmission:4.0.6@sha256:...`.
pub fn torrent_image() -> String {
    std::env::var("TORRENT_IMAGE")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_TORRENT_IMAGE.to_string())
}
/// `docker image inspect <name>` succeeds.
pub fn image_exists(name: &str) -> bool {
    matches!(run_cmd("docker", &to_args(&["image", "inspect", name]), &[]), Ok(o) if o.code == 0)
}
/// `Err("sidecar image missing: <name>")` when the sidecar image does not exist.
pub fn require_sidecar() -> Result<()> {
    let name = sidecar_image();
    if image_exists(&name) {
        Ok(())
    } else {
        Err(format!("sidecar image missing: {name}"))
    }
}

/// Leaves no leecher data from a previous run under `<run_dir>/leech`: removes the dir, or, if
/// that fails (files owned by the container uid on a Linux host), moves it aside to a unique
/// `leech.stale-<nanos>` sibling. A missing dir is fine.
fn clear_leech(run_dir: &Path) -> Result<()> {
    let leech = run_dir.join("leech");
    if !leech.exists() {
        return Ok(());
    }
    if std::fs::remove_dir_all(&leech).is_ok() {
        return Ok(());
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stale = run_dir.join(format!("leech.stale-{nanos}"));
    std::fs::rename(&leech, &stale).map_err(|e| format!("clear {}: {e}", leech.display()))
}

impl Compose {
    /// Lightweight constructor for unit tests without running Docker or touching disk.
    pub fn for_test(test_id: &str, run_dir: PathBuf) -> Compose {
        Compose {
            test_id: test_id.to_string(),
            run_dir,
            override_file: None,
            extra_env: Vec::new(),
        }
    }

    /// Runs `down` for a clean start, empties `leech` (a previous run's download would be
    /// re-verified by the leecher, so the transfer would start near complete), then creates
    /// the run dir and subdirs pcap, seed, watch, torrents, leech.
    pub fn new(test_id: &str) -> Result<Compose> {
        let run_dir = workspace_root()?.join("tests/harness/.run").join(test_id);
        let c = Compose::for_test(test_id, run_dir.clone());
        c.down();
        clear_leech(&run_dir)?;
        for sub in ["pcap", "seed", "watch", "torrents", "leech"] {
            keys::ensure_dir_mode(&run_dir.join(sub), 0o755)?;
        }
        keys::generate(&run_dir.join("keys"))?;
        let resolv_dir = run_dir.join("resolv");
        keys::ensure_dir_mode(&resolv_dir, 0o700)?;
        // 0666 inside a 0700 host dir lets cap_drop:ALL uid-0 vpn write its bind-mounted resolv.conf on non-root Linux CI.
        keys::write_file_checked(&resolv_dir.join("resolv.conf"), "", 0o666)?;
        Ok(c)
    }

    fn run_uid_gid(&self) -> (String, String) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(m) = std::fs::metadata(&self.run_dir) {
                if m.uid() >= 1000 {
                    return (m.uid().to_string(), m.gid().to_string());
                }
            }
        }
        ("1000".to_string(), "1000".to_string())
    }

    fn envs(&self) -> Vec<(String, String)> {
        let (uid, gid) = self.run_uid_gid();
        let mut out = vec![
            ("SIDECAR_IMAGE".to_string(), sidecar_image()),
            (
                "HARNESS_RUN_DIR".to_string(),
                self.run_dir.to_string_lossy().into_owned(),
            ),
            ("HARNESS_UID".to_string(), uid),
            ("HARNESS_GID".to_string(), gid),
        ];
        if let Ok(img) = std::env::var("TORRENT_IMAGE") {
            if !img.is_empty() {
                out.push(("TORRENT_IMAGE".to_string(), img));
            }
        }
        for (k, v) in &self.extra_env {
            out.push((k.clone(), v.clone()));
        }
        out
    }

    fn compose_argv(&self, profiles: &[&str], args: &[&str]) -> Result<Vec<String>> {
        let compose_file = workspace_root()?.join("tests/harness/compose.yaml");
        let mut argv = vec![
            "compose".to_string(),
            "-f".to_string(),
            compose_file.to_string_lossy().into_owned(),
        ];
        if let Some(ref ovr) = self.override_file {
            argv.push("-f".to_string());
            argv.push(ovr.to_string_lossy().into_owned());
        }
        argv.push("-p".to_string());
        argv.push(PROJECT.to_string());
        for p in profiles {
            argv.push("--profile".to_string());
            argv.push(p.to_string());
        }
        argv.extend(to_args(args));
        Ok(argv)
    }

    /// Runs `docker compose -f <file> [-f <override>] -p <project> --profile <p>... <args>` with the harness env.
    fn run_compose(&self, profiles: &[&str], args: &[&str]) -> Result<Output> {
        let argv = self.compose_argv(profiles, args)?;
        run_cmd("docker", &argv, &self.envs())
    }

    /// `docker compose -f tests/harness/compose.yaml -p rmbx-harness --profile <profile> <args..>` with env
    /// SIDECAR_IMAGE, TORRENT_IMAGE, HARNESS_RUN_DIR (absolute) set. Does not fail on non-zero exit.
    pub fn compose(&self, profile: &str, args: &[&str]) -> Result<Output> {
        self.run_compose(&[profile], args)
    }
    /// `up -d --build [services]`; Err on non-zero exit (stderr in message).
    /// Registry rate limits (`error from registry`, `toomanyrequests`, `429 Too Many Requests`) are
    /// a known CI flake while pulling base images: such a failure is retried up to 4 attempts in
    /// total with a linear backoff (10 s * attempt). The final `up` must still succeed, so nothing
    /// is weakened; any other failure, or the last attempt failing, returns the error unchanged.
    pub fn up(&self, profile: &str, services: &[&str]) -> Result<()> {
        const MAX_ATTEMPTS: u32 = 4;
        let mut args = vec!["up", "-d", "--build"];
        args.extend(services);
        let mut attempt = 1;
        loop {
            let out = self.run_compose(&[profile], &args)?;
            let combined = format!("{}{}", out.stdout, out.stderr).to_lowercase();
            let registry_limited = combined.contains("error from registry")
                || combined.contains("toomanyrequests")
                || combined.contains("429 too many requests");
            if out.code != 0 && registry_limited && attempt < MAX_ATTEMPTS {
                log(&format!(
                    "compose up: registry error, retry {attempt}/{}",
                    MAX_ATTEMPTS - 1
                ));
                std::thread::sleep(Duration::from_secs(10 * u64::from(attempt)));
                attempt += 1;
                continue;
            }
            check(out, "compose up")?;
            return Ok(());
        }
    }
    /// `down -v --remove-orphans` with both profiles. Best effort, never panics.
    pub fn down(&self) {
        let _ = self.run_compose(ALL_PROFILES, &["down", "-v", "--remove-orphans", "-t", "2"]);
    }
    pub fn stop(&self, svc: &str) -> Result<()> {
        check(
            self.run_compose(ALL_PROFILES, &["stop", svc])?,
            "compose stop",
        )?;
        Ok(())
    }
    pub fn start(&self, svc: &str) -> Result<()> {
        check(
            self.run_compose(ALL_PROFILES, &["start", svc])?,
            "compose start",
        )?;
        Ok(())
    }
    /// `rm -sf <svc>`
    pub fn rm(&self, svc: &str) -> Result<()> {
        check(
            self.run_compose(ALL_PROFILES, &["rm", "-sf", svc])?,
            "compose rm",
        )?;
        Ok(())
    }
    /// `docker kill -s <signal> <container id of svc>`
    pub fn kill(&self, svc: &str, signal: &str) -> Result<()> {
        let id = self.container_id(svc)?;
        check(
            run_cmd("docker", &to_args(&["kill", "-s", signal, &id]), &[])?,
            "docker kill",
        )?;
        Ok(())
    }
    /// `exec -T <svc> <args..>`
    pub fn exec(&self, svc: &str, args: &[&str]) -> Result<Output> {
        let mut all = vec!["exec", "-T", svc];
        all.extend(args);
        self.run_compose(ALL_PROFILES, &all)
    }
    /// `logs --no-color <svc>`, stdout and stderr concatenated.
    pub fn logs(&self, svc: &str) -> Result<String> {
        let out = self.run_compose(ALL_PROFILES, &["logs", "--no-color", svc])?;
        Ok(format!("{}{}", out.stdout, out.stderr))
    }
    /// `ps -aq <svc>` first id.
    pub fn container_id(&self, svc: &str) -> Result<String> {
        let out = check(
            self.run_compose(ALL_PROFILES, &["ps", "-aq", svc])?,
            "compose ps",
        )?;
        out.stdout
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("no container for service {svc}"))
    }
    pub fn state(&self, svc: &str) -> Result<ContainerState> {
        let id = self.container_id(svc)?;
        let fmt = "{{.State.Running}} {{.State.ExitCode}} {{.State.StartedAt}} {{.RestartCount}}";
        let out = check(
            run_cmd("docker", &to_args(&["inspect", "-f", fmt, &id]), &[])?,
            "docker inspect",
        )?;
        let parts: Vec<&str> = out.stdout.split_whitespace().collect();
        if parts.len() != 4 {
            return Err(format!(
                "unexpected inspect output: {:?}",
                out.stdout.trim()
            ));
        }
        Ok(ContainerState {
            running: parts[0] == "true",
            exit_code: parts[1].parse().map_err(|e| format!("exit code: {e}"))?,
            started_at: parts[2].to_string(),
            restart_count: parts[3]
                .parse()
                .map_err(|e| format!("restart count: {e}"))?,
        })
    }
    /// Polls `docker inspect` health status until `healthy`; Err with last status and a logs tail on timeout.
    pub fn wait_healthy(&self, svc: &str, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let fmt = "{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}";
        let mut last = String::from("no container");
        loop {
            if let Ok(st) = self.state(svc) {
                if !st.running {
                    return Err(format!("{svc} exited (exit code {})", st.exit_code));
                }
            }
            if let Ok(id) = self.container_id(svc) {
                let out = run_cmd("docker", &to_args(&["inspect", "-f", fmt, &id]), &[])?;
                if out.code == 0 {
                    last = out.stdout.trim().to_string();
                    if last == "healthy" {
                        return Ok(());
                    }
                } else {
                    last = out.stderr.trim().to_string();
                }
            }
            if Instant::now() >= deadline {
                let tail: Vec<String> = self
                    .logs(svc)
                    .unwrap_or_default()
                    .lines()
                    .rev()
                    .take(20)
                    .map(str::to_string)
                    .collect();
                let tail: Vec<String> = tail.into_iter().rev().collect();
                return Err(format!(
                    "{svc} not healthy within {timeout:?}: last status {last}; logs tail:\n{}",
                    tail.join("\n")
                ));
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

/// Polls `f` every second until it returns Ok(true) or the timeout passes (Err names `what`).
pub fn wait_for<F: FnMut() -> Result<bool>>(what: &str, timeout: Duration, mut f: F) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let last_err: Option<String> = match f() {
            Ok(true) => return Ok(()),
            Ok(false) => None,
            Err(e) => Some(e),
        };
        if Instant::now() >= deadline {
            let detail = last_err.map(|e| format!(": {e}")).unwrap_or_default();
            return Err(format!(
                "timed out waiting for {what} after {timeout:?}{detail}"
            ));
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_defaults_without_env() {
        // Only checks the fallback shape; env may be set by the caller.
        assert!(!sidecar_image().is_empty());
        assert!(!torrent_image().is_empty());
    }

    #[test]
    fn wait_for_succeeds_immediately() {
        assert!(wait_for("always", Duration::from_secs(1), || Ok(true)).is_ok());
    }

    #[test]
    fn clear_leech_drops_previous_download() {
        let run_dir = std::env::temp_dir().join(format!("rmbx-clear-leech-{}", std::process::id()));
        let complete = run_dir.join("leech").join("complete");
        std::fs::create_dir_all(&complete).unwrap();
        std::fs::write(complete.join("payload.bin"), b"old").unwrap();
        std::fs::write(run_dir.join("keep"), b"x").unwrap();
        clear_leech(&run_dir).unwrap();
        assert!(!run_dir.join("leech").exists());
        assert!(run_dir.join("keep").exists());
        clear_leech(&run_dir).unwrap(); // missing dir is fine
        std::fs::remove_dir_all(&run_dir).unwrap();
    }

    #[test]
    fn compose_supports_override_file_and_extra_env() {
        let mut c = Compose::for_test("t9c", PathBuf::from("/tmp/rmbx-9c-nonexistent"));
        c.override_file = Some(PathBuf::from("/tmp/override.yaml"));
        c.extra_env
            .push(("PIA_USER".to_string(), "p123".to_string()));

        let argv = c.compose_argv(&["vpn"], &["up", "-d"]).unwrap();
        let f_count = argv.iter().filter(|a| *a == "-f").count();
        assert_eq!(f_count, 2);
        assert!(argv.contains(&"/tmp/override.yaml".to_string()));

        let envs = c.envs();
        assert!(envs.contains(&("PIA_USER".to_string(), "p123".to_string())));
        assert!(envs.contains(&("HARNESS_UID".to_string(), "1000".to_string())));
        assert!(envs.contains(&("HARNESS_GID".to_string(), "1000".to_string())));
    }
}
