//! Rust runner for the privileged vpn-sidecar tests (replaces the former shell script).
//!
//! Runs privileged vpn-sidecar integration tests against the harness WireGuard peer.
//! Usage: cargo run -p priv-runner --locked -- <test-target>...

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread::sleep;
use std::time::Duration;

const NET: &str = "sb-priv-net";
const PEER: &str = "sb-priv-peer";
const PEER_IP: &str = "10.241.0.2";
const RUNNER_IP_BASE: u8 = 10;
const KEYS_DIR: &str = "/src/tests/harness/keys";
const HARNESS_IMAGE: &str = "harness-vpn-server";
const RUNNER_IMAGE: &str = "vpn-sidecar-priv-runner";
// Docker's embedded DNS adds a `table ip nat` to containers on user-defined networks,
// and the firewall tests compare the full ruleset, so they run on the default bridge.
const DEFAULT_BRIDGE_TARGETS: &[&str] = &["firewall"];

/// Removes the peer container and network when dropped, on every exit path.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        cleanup();
    }
}

fn cleanup() {
    let mut rm = docker(&["rm", "-f", PEER]);
    let _ = rm.stdout(Stdio::null()).stderr(Stdio::null()).status();
    let mut net_rm = docker(&["network", "rm", NET]);
    let _ = net_rm.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

fn docker(args: &[&str]) -> Command {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    cmd
}

/// Runs a docker command with stdout discarded; true on success.
fn docker_quiet(mut cmd: Command) -> bool {
    cmd.stdout(Stdio::null()).status().map(|s| s.success()).unwrap_or(false)
}

fn main() -> ExitCode {
    let targets: Vec<String> = env::args().skip(1).collect();
    if targets.is_empty() {
        eprintln!("usage: cargo run -p priv-runner --locked -- <test-target>...");
        return ExitCode::from(2);
    }
    match run(&targets) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::from(1)
        }
    }
}

/// Returns Ok(true) if all targets passed, Ok(false) if any failed.
fn run(targets: &[String]) -> Result<bool, String> {
    let repo: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|e| format!("cannot resolve repo root: {e}"))?;
    let repo_s = repo.display().to_string();

    if !docker_quiet(docker(&["build", "-q", "-t", HARNESS_IMAGE, &format!("{repo_s}/tests/harness/vpn-server")])) {
        return Err("docker build of harness-vpn-server failed".into());
    }
    if !docker_quiet(docker(&["build", "-q", "-t", RUNNER_IMAGE, &format!("{repo_s}/crates/priv-runner")])) {
        return Err("docker build of vpn-sidecar-priv-runner failed".into());
    }

    // From here on, the guard guarantees cleanup however this function returns.
    let _guard = Cleanup;
    cleanup();

    if !docker_quiet(docker(&["network", "create", "--subnet", "10.241.0.0/24", NET])) {
        return Err(format!("docker network create {NET} failed"));
    }

    let peer_conf = format!("{repo_s}/tests/harness/keys/server.conf:/etc/wireguard/wg0.conf:ro");
    if !docker_quiet(docker(&[
        "run", "-d", "--name", PEER,
        "--cap-add", "NET_ADMIN",
        "--sysctl", "net.ipv4.ip_forward=1",
        "--network", NET, "--ip", PEER_IP,
        "-v", &peer_conf,
        HARNESS_IMAGE,
    ])) {
        return Err(format!("failed to start peer {PEER}"));
    }

    let mut up = false;
    for _ in 0..60 {
        let mut probe = docker(&["exec", PEER, "wg", "show", "wg0"]);
        probe.stderr(Stdio::null());
        if docker_quiet(probe) {
            up = true;
            break;
        }
        sleep(Duration::from_secs(1));
    }
    if !up {
        eprintln!("peer {PEER} did not come up within 60s");
        let _ = docker(&["logs", PEER]).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status();
        return Ok(false);
    }

    let endpoint = format!("{PEER_IP}:51820");
    let src_mount = format!("{repo_s}:/src:ro");
    let mut failed = false;
    for (idx, name) in targets.iter().enumerate() {
        println!("==> {name}");
        let mut args: Vec<String> = vec!["run".into(), "--rm".into(), "--privileged".into()];
        if DEFAULT_BRIDGE_TARGETS.contains(&name.as_str()) {
            args.extend(["--network", "bridge"].map(String::from));
        } else {
            // Flush peer ARP/neighbour cache and assign a distinct runner IP per target
            // so consecutive containers never collide on stale MAC entries in sb-priv-peer.
            let mut flush = docker(&["exec", PEER, "ip", "neigh", "flush", "all"]);
            flush.stderr(Stdio::null());
            let _ = docker_quiet(flush);
            let host_octet = RUNNER_IP_BASE + u8::try_from(idx % 240).unwrap_or(0);
            let runner_ip = format!("10.241.0.{host_octet}");
            args.extend(["--network".into(), NET.into(), "--ip".into(), runner_ip]);
        }
        args.extend(
            [
                "-v", &src_mount, "-w", "/src",
                "-v", "sb-cargo:/usr/local/cargo/registry",
                "-v", "sb-target:/target", "-e", "CARGO_TARGET_DIR=/target",
                "-e", &format!("SB_PEER_ENDPOINT={endpoint}"),
                "-e", &format!("SB_KEYS_DIR={KEYS_DIR}"),
                RUNNER_IMAGE,
                "cargo", "test", "-p", "vpn-sidecar", "--locked",
                "--test", name, "--", "--include-ignored", "--test-threads=1",
            ]
            .map(String::from),
        );
        let status = Command::new("docker")
            .args(&args)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status();
        if !status.map(|s| s.success()).unwrap_or(false) {
            eprintln!("FAILED: {name}");
            failed = true;
        }
    }
    Ok(!failed)
}
