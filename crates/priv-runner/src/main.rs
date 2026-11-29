//! Rust runner for the privileged vpn-sidecar tests (replaces the former shell script).
//!
//! Runs privileged vpn-sidecar integration tests against the harness WireGuard peer
//! using minimal per-target capabilities and ephemeral per-run WireGuard keys.
//! Usage: cargo run -p priv-runner --locked -- <test-target>...

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::thread::sleep;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const NET: &str = "sb-priv-net";
const PEER: &str = "sb-priv-peer";
const PEER_IP: &str = "10.241.0.2";
const RUNNER_IP_BASE: u8 = 10;
const HARNESS_IMAGE: &str = "harness-vpn-server";
const RUNNER_IMAGE: &str = "vpn-sidecar-priv-runner";
// Docker's embedded DNS adds a `table ip nat` to containers on user-defined networks,
// and the firewall tests compare the full ruleset, so they run on the default bridge.
const DEFAULT_BRIDGE_TARGETS: &[&str] = &["firewall"];

struct EphemeralKeys {
    run_dir: PathBuf,
    keys_dir: PathBuf,
    files: [PathBuf; 5],
}

impl EphemeralKeys {
    fn paths(repo: &Path) -> Self {
        let run_dir = repo
            .join("tests/harness/.run")
            .join(format!("priv-{}", std::process::id()));
        let keys_dir = run_dir.join("keys");
        let files = [
            keys_dir.join("client.key"),
            keys_dir.join("client.pub"),
            keys_dir.join("server.key"),
            keys_dir.join("server.pub"),
            keys_dir.join("server.conf"),
        ];
        Self {
            run_dir,
            keys_dir,
            files,
        }
    }

    fn server_conf(&self) -> &Path {
        &self.files[4]
    }

    fn remove(&self) {
        for path in &self.files {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_dir(&self.keys_dir);
        let _ = fs::remove_dir(&self.run_dir);
    }
}

/// Removes the peer container, network, and ephemeral keys when dropped, on every exit path.
struct Cleanup {
    keys: Option<EphemeralKeys>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        cleanup_docker();
        if let Some(keys) = self.keys.take() {
            keys.remove();
        }
    }
}

fn cleanup_docker() {
    let mut rm = docker(&["rm", "-f", PEER]);
    let _ = rm.stdout(Stdio::null()).stderr(Stdio::null()).status();
    let mut net_rm = docker(&["network", "rm", NET]);
    let _ = net_rm.stdout(Stdio::null()).stderr(Stdio::null()).status();
}

fn generate_x25519_keypair() -> Result<(Zeroizing<String>, String), String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed).map_err(|e| format!("getrandom failed: {e}"))?;
    let secret = StaticSecret::from(*seed);
    let public = PublicKey::from(&secret);
    let priv_bytes = Zeroizing::new(secret.to_bytes());
    if *priv_bytes == [0u8; 32] {
        return Err("generated all-zero X25519 key".into());
    }
    Ok((
        Zeroizing::new(STANDARD.encode(*priv_bytes)),
        STANDARD.encode(public.as_bytes()),
    ))
}

fn create_private_dir(path: &Path) -> Result<(), String> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("create {} failed: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {} failed: {e}", path.display()))?;
    }
    Ok(())
}

fn write_key_file(
    path: &Path,
    content: &str,
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<(), String> {
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {} failed: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {} failed: {e}", path.display()))?;
    }
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {} failed: {e}", path.display()))
}

fn populate_ephemeral_keys(keys: &EphemeralKeys) -> Result<(), String> {
    if let Some(parent) = keys.run_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create {} failed: {e}", parent.display()))?;
    }
    create_private_dir(&keys.run_dir)?;
    create_private_dir(&keys.keys_dir)?;
    let (client_priv, client_pub) = generate_x25519_keypair()?;
    let (server_priv, server_pub) = generate_x25519_keypair()?;
    let client_key = Zeroizing::new(format!("{}\n", client_priv.as_str()));
    let server_key = Zeroizing::new(format!("{}\n", server_priv.as_str()));
    let server_conf = Zeroizing::new(format!(
        "[Interface]\n\
         Address = 10.233.0.1/24\n\
         ListenPort = 51820\n\
         PrivateKey = {}\n\
         PostUp = iptables -t nat -A POSTROUTING -s 10.233.0.0/24 ! -o wg0 -j MASQUERADE\n\
         \n\
         [Peer]\n\
         PublicKey = {client_pub}\n\
         AllowedIPs = 10.233.0.2/32\n",
        server_priv.as_str()
    ));

    write_key_file(&keys.files[0], &client_key, 0o600)?;
    write_key_file(&keys.files[1], &format!("{client_pub}\n"), 0o644)?;
    write_key_file(&keys.files[2], &server_key, 0o600)?;
    write_key_file(&keys.files[3], &format!("{server_pub}\n"), 0o644)?;
    write_key_file(&keys.files[4], &server_conf, 0o600)?;
    Ok(())
}

/// Minimal Linux capabilities required for each test target.
///
/// All test containers drop all capabilities (`--cap-drop ALL`) and forbid
/// gaining new privileges (`--security-opt no-new-privileges:true`).
fn target_caps(name: &str) -> &'static [&'static str] {
    match name {
        // Only checks `geteuid() == 0`; needs no capabilities.
        "priv_smoke" => &[],
        // Netlink WireGuard/dummy/veth link creation, addresses, routes,
        // policy rules, neighbour updates, nftables, and SO_MARK sockets.
        "tunnel" | "net" => &["NET_ADMIN"],
        // nftables ruleset transitions (`vpn_sidecar` table) and SO_MARK sockets need NET_ADMIN;
        // Debian Bookworm `/bin/ping` has `cap_net_raw=ep` file caps so execve fails
        // with EPERM unless NET_RAW is in the container capability bounding set.
        "firewall" => &["NET_ADMIN", "NET_RAW"],
        // NET_ADMIN for veth, WireGuard, routes, rules, nftables, and SO_MARK;
        // SYS_ADMIN for `unshare(CLONE_NEWNET)` and moving veth across netns;
        // NET_BIND_SERVICE for fake-pia TLS listener on port 443 in the new netns.
        "pia" => &["NET_ADMIN", "SYS_ADMIN", "NET_BIND_SERVICE"],
        // Least-privilege fallback for any other target.
        _ => &[],
    }
}

fn docker(args: &[&str]) -> Command {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    cmd
}

/// Runs a docker command with stdout discarded; true on success.
fn docker_quiet(mut cmd: Command) -> bool {
    cmd.stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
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

    if !docker_quiet(docker(&[
        "build",
        "-q",
        "-t",
        HARNESS_IMAGE,
        &format!("{repo_s}/tests/harness/vpn-server"),
    ])) {
        return Err("docker build of harness-vpn-server failed".into());
    }
    if !docker_quiet(docker(&[
        "build",
        "-q",
        "-t",
        RUNNER_IMAGE,
        &format!("{repo_s}/crates/priv-runner"),
    ])) {
        return Err("docker build of vpn-sidecar-priv-runner failed".into());
    }

    // From here on, the guard guarantees cleanup however this function returns.
    let mut guard = Cleanup { keys: None };
    cleanup_docker();

    let keys = EphemeralKeys::paths(&repo);
    let keys_dir_s = keys.keys_dir.display().to_string();
    let server_conf_s = keys.server_conf().display().to_string();
    guard.keys = Some(keys);
    populate_ephemeral_keys(guard.keys.as_ref().expect("keys initialized"))?;

    if !docker_quiet(docker(&[
        "network",
        "create",
        "--subnet",
        "10.241.0.0/24",
        NET,
    ])) {
        return Err(format!("docker network create {NET} failed"));
    }

    let peer_conf = format!("{server_conf_s}:/etc/wireguard/wg0.conf:ro");
    if !docker_quiet(docker(&[
        "run",
        "-d",
        "--name",
        PEER,
        "--cap-add",
        "NET_ADMIN",
        "--sysctl",
        "net.ipv4.ip_forward=1",
        "--network",
        NET,
        "--ip",
        PEER_IP,
        "-v",
        &peer_conf,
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
        let _ = docker(&["logs", PEER])
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status();
        return Ok(false);
    }

    let endpoint = format!("{PEER_IP}:51820");
    let src_mount = format!("{repo_s}:/src:ro");
    let keys_mount = format!("{keys_dir_s}:/keys:ro");
    let mut failed = false;
    for (idx, name) in targets.iter().enumerate() {
        println!("==> {name}");
        let mut args: Vec<String> = vec![
            "run".into(),
            "--rm".into(),
            "--cap-drop".into(),
            "ALL".into(),
            "--security-opt".into(),
            "no-new-privileges:true".into(),
        ];
        for cap in target_caps(name) {
            args.push("--cap-add".into());
            args.push((*cap).into());
        }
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
                "-v",
                &src_mount,
                "-w",
                "/src",
                "-v",
                &keys_mount,
                "-v",
                "sb-cargo:/usr/local/cargo/registry",
                "-v",
                "sb-target:/target",
                "-e",
                "CARGO_TARGET_DIR=/target",
                "-e",
                &format!("SB_PEER_ENDPOINT={endpoint}"),
                "-e",
                "SB_KEYS_DIR=/keys",
                RUNNER_IMAGE,
                "cargo",
                "test",
                "-p",
                "vpn-sidecar",
                "--locked",
                "--test",
                name,
                "--",
                "--include-ignored",
                "--test-threads=1",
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
