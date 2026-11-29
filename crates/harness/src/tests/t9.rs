//! T9: see tests/harness/DESIGN.md section 5.
//! Host-level step: blocks the kernel WireGuard module with modprobe. Needs HARNESS_HOST_MODULE_CONTROL=1.
use crate::docker::{self, Compose};
use crate::scenario::ECHO_URL;
use crate::{log, Result};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

const CONF: &str = "/etc/modprobe.d/harness-t9-wireguard.conf";
const BLOCK: &str = "install wireguard /bin/false\n";

pub fn run() -> crate::Result<()> {
    if std::env::var("HARNESS_HOST_MODULE_CONTROL").ok().as_deref() != Some("1") {
        return Err("host module control not allowed (HARNESS_HOST_MODULE_CONTROL!=1)".to_string());
    }
    docker::require_sidecar()?;
    let compose = Compose::new("t9")?;
    let body = block_and_check(&compose);
    compose.down();
    let restore = restore_module();
    match (body, restore) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(r)) => Err(format!("restore failed: {r}")),
        (Err(e), Err(r)) => Err(format!("{e}; restore failed: {r}")),
    }
}

/// Unloads wireguard, installs the block file, then checks that no container can create a wireguard link
/// and that the sidecar exits with a wireguard error.
fn block_and_check(compose: &Compose) -> Result<()> {
    sudo(&["modprobe", "-r", "wireguard"])?;
    write_block_file()?;
    log("T9: wireguard module blocked, verifying");
    ensure_capture_image(compose)?;
    let probe = Command::new("docker")
        .args([
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-add",
            "NET_ADMIN",
            "--entrypoint",
            "ip",
            "harness-capture",
            "link",
            "add",
            "t9",
            "type",
            "wireguard",
        ])
        .output()
        .map_err(|e| format!("docker run capture: {e}"))?;
    if probe.status.success() {
        return Err(
            "wireguard link could be created in a container with the module blocked".to_string(),
        );
    }
    // DESIGN.md T9: up `vpn` without its dependents (tried in check_dependents_blocked).
    compose.up("vpn", &["vpn"])?;
    docker::wait_for("vpn to exit", Duration::from_secs(60), || {
        Ok(!compose.state("vpn")?.running)
    })?;
    let st = compose.state("vpn")?;
    if st.exit_code == 0 {
        return Err("vpn exited with code 0, expected non-zero".to_string());
    }
    let logs = compose.logs("vpn")?;
    if !logs.to_lowercase().contains("wireguard") {
        return Err(format!(
            "vpn logs do not mention wireguard (exit {})",
            st.exit_code
        ));
    }
    log(&format!(
        "T9: vpn exited {} with a wireguard error, checking dependents",
        st.exit_code
    ));
    check_dependents_blocked(compose)
}

/// capture and transmission-vpn must either fail to start or have no connectivity.
fn check_dependents_blocked(compose: &Compose) -> Result<()> {
    let up = compose.compose("vpn", &["up", "-d", "capture", "transmission-vpn"])?;
    if up.code != 0 {
        return Ok(());
    }
    let probe = compose.exec("capture", &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if probe.code == 0 {
        return Err("capture reached the internet with the wireguard module blocked".to_string());
    }
    Ok(())
}

/// Builds the capture image (its Compose service has `image: harness-capture`) so `docker run` can use it.
fn ensure_capture_image(compose: &Compose) -> Result<()> {
    let out = compose.compose("vpn", &["build", "capture"])?;
    if out.code != 0 {
        return Err(format!("build capture image failed: {}", out.stderr.trim()));
    }
    Ok(())
}

fn write_block_file() -> Result<()> {
    let mut child = Command::new("sudo")
        .args(["tee", CONF])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("sudo tee {CONF}: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin for tee")?
        .write_all(BLOCK.as_bytes())
        .map_err(|e| format!("write {CONF}: {e}"))?;
    let status = child.wait().map_err(|e| format!("sudo tee {CONF}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("write {CONF} failed: exit {status}"))
    }
}

/// Always runs: removes the block file, then reloads wireguard.
fn restore_module() -> Result<()> {
    let mut errs = Vec::new();
    if let Err(e) = sudo(&["rm", "-f", CONF]) {
        errs.push(e);
    }
    if let Err(e) = sudo(&["modprobe", "wireguard"]) {
        errs.push(e);
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

fn sudo(args: &[&str]) -> Result<()> {
    log(&format!("sudo {}", args.join(" ")));
    let out = Command::new("sudo")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run sudo: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "sudo {} failed (exit {:?}): {}",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}
