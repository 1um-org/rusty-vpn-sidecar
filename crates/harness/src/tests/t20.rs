//! T20: container hardening verification (`CapDrop`, `CapAdd`, `ReadonlyRootfs`, `no-new-privileges`, `/proc/1/status`, `/proc/1/mounts`).
use super::window;
use crate::docker::{self, Compose};
use crate::{log, Result};
use serde_json::Value;
use std::time::Duration;

const OVERRIDE: &str = "\
services:
  capture:
    pid: \"service:vpn\"
";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t20")?;
    window::set_override(&mut compose, OVERRIDE)?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    compose.up("vpn", &["vpn", "transmission-vpn", "capture", "vpn-server"])?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    docker::wait_for("transmission-vpn running", Duration::from_secs(60), || {
        Ok(compose.state("transmission-vpn")?.running)
    })?;

    // Check `vpn` container inspect, live /proc/1/status, and /proc/1/mounts via `capture` (pid:service:vpn).
    let vpn_id = compose.container_id("vpn")?;
    let vpn_meta = window::docker_inspect_json(&vpn_id)?;
    check_host_config(&vpn_meta, "vpn", true)?;

    let vpn_status = compose.exec("capture", &["cat", "/proc/1/status"])?;
    if vpn_status.code != 0 {
        return Err(format!(
            "read vpn /proc/1/status failed: {}",
            vpn_status.stderr.trim()
        ));
    }
    check_proc_status(&vpn_status.stdout, "vpn", "vpn-sidecar", "0000000000001000")?;

    let vpn_mounts = compose.exec("capture", &["cat", "/proc/1/mounts"])?;
    if vpn_mounts.code != 0 {
        return Err(format!(
            "read vpn /proc/1/mounts failed: {}",
            vpn_mounts.stderr.trim()
        ));
    }
    check_rootfs_ro(&vpn_mounts.stdout, "vpn")?;

    // Check `transmission-vpn` container inspect, live /proc/1/status, /proc/1/mounts, and readonly rootfs probe.
    let tv_id = compose.container_id("transmission-vpn")?;
    let tv_meta = window::docker_inspect_json(&tv_id)?;
    check_host_config(&tv_meta, "transmission-vpn", false)?;

    let tv_status = compose.exec("transmission-vpn", &["cat", "/proc/1/status"])?;
    if tv_status.code != 0 {
        return Err(format!(
            "read transmission-vpn /proc/1/status failed: {}",
            tv_status.stderr.trim()
        ));
    }
    check_proc_status(
        &tv_status.stdout,
        "transmission-vpn",
        "transmission",
        "0000000000000000",
    )?;

    let tv_mounts = compose.exec("transmission-vpn", &["cat", "/proc/1/mounts"])?;
    if tv_mounts.code != 0 {
        return Err(format!(
            "read transmission-vpn /proc/1/mounts failed: {}",
            tv_mounts.stderr.trim()
        ));
    }
    check_rootfs_ro(&tv_mounts.stdout, "transmission-vpn")?;

    let ro = compose.exec("transmission-vpn", &["touch", "/etc/ro_probe"])?;
    if ro.code == 0 {
        return Err("touch /etc/ro_probe unexpectedly succeeded on transmission-vpn".to_string());
    }
    if !ro.stderr.to_lowercase().contains("read-only file system") {
        return Err(format!(
            "touch /etc/ro_probe failed with unexpected stderr: {}",
            ro.stderr.trim()
        ));
    }

    log("T20: vpn and transmission-vpn hardening verified via docker inspect, /proc/1/status, and /proc/1/mounts");
    Ok(())
}

fn check_host_config(meta: &Value, name: &str, expect_net_admin: bool) -> Result<()> {
    let hc = meta
        .get("HostConfig")
        .ok_or_else(|| format!("{name}: missing HostConfig in docker inspect"))?;

    let cap_drop = str_array(hc.get("CapDrop"));
    if cap_drop != ["ALL"] {
        return Err(format!(
            "{name}: expected CapDrop=[\"ALL\"], got {cap_drop:?}"
        ));
    }

    let cap_add = str_array(hc.get("CapAdd"));
    let cap_ok = if expect_net_admin {
        cap_add == ["NET_ADMIN"] || cap_add == ["CAP_NET_ADMIN"]
    } else {
        cap_add.is_empty()
    };
    if !cap_ok {
        return Err(format!(
            "{name}: unexpected CapAdd={cap_add:?} (expect_net_admin={expect_net_admin})"
        ));
    }

    if hc.get("ReadonlyRootfs").and_then(Value::as_bool) != Some(true) {
        return Err(format!("{name}: ReadonlyRootfs is not true"));
    }

    let sec_opt = str_array(hc.get("SecurityOpt"));
    if !sec_opt.iter().any(|s| s == "no-new-privileges:true") {
        return Err(format!(
            "{name}: SecurityOpt missing no-new-privileges:true: {sec_opt:?}"
        ));
    }
    Ok(())
}

fn str_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn check_proc_status(
    status: &str,
    name: &str,
    expected_comm_substr: &str,
    expected_cap_eff: &str,
) -> Result<()> {
    let proc_name = status
        .lines()
        .find_map(|l| l.strip_prefix("Name:\t"))
        .unwrap_or("<missing>");
    if !proc_name.contains(expected_comm_substr) {
        return Err(format!(
            "{name} /proc/1/status: expected Name containing {expected_comm_substr:?}, got {proc_name:?}"
        ));
    }
    let want_cap = format!("CapEff:\t{expected_cap_eff}");
    if !status.lines().any(|l| l == want_cap) {
        let actual = status
            .lines()
            .find(|l| l.starts_with("CapEff:"))
            .unwrap_or("<missing>");
        return Err(format!(
            "{name} /proc/1/status: expected {want_cap:?}, got {actual:?}"
        ));
    }
    if !status.lines().any(|l| l == "NoNewPrivs:\t1") {
        let actual = status
            .lines()
            .find(|l| l.starts_with("NoNewPrivs:"))
            .unwrap_or("<missing>");
        return Err(format!(
            "{name} /proc/1/status: expected NoNewPrivs:\\t1, got {actual:?}"
        ));
    }
    Ok(())
}

fn check_rootfs_ro(mounts: &str, name: &str) -> Result<()> {
    let root_opts = mounts
        .lines()
        .filter_map(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            (cols.get(1).copied() == Some("/")).then(|| cols.get(3).copied().unwrap_or(""))
        })
        .next()
        .ok_or_else(|| format!("{name} /proc/1/mounts missing `/` entry"))?;
    if !root_opts.split(',').any(|o| o == "ro") {
        return Err(format!(
            "{name} /proc/1/mounts `/` is not mounted ro: {root_opts:?}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_host_config_proc_status_and_mounts() {
        let meta = serde_json::json!({
            "HostConfig": {
                "CapDrop": ["ALL"],
                "CapAdd": ["NET_ADMIN"],
                "ReadonlyRootfs": true,
                "SecurityOpt": ["no-new-privileges:true"]
            }
        });
        assert!(check_host_config(&meta, "vpn", true).is_ok());
        assert!(check_host_config(&meta, "vpn", false).is_err());

        let meta_cap = serde_json::json!({
            "HostConfig": {
                "CapDrop": ["ALL"],
                "CapAdd": ["CAP_NET_ADMIN"],
                "ReadonlyRootfs": true,
                "SecurityOpt": ["no-new-privileges:true"]
            }
        });
        assert!(check_host_config(&meta_cap, "vpn", true).is_ok());

        let proc_ok = "Name:\tvpn-sidecar\nNoNewPrivs:\t1\nCapEff:\t0000000000001000\n";
        assert!(check_proc_status(proc_ok, "vpn", "vpn-sidecar", "0000000000001000").is_ok());
        assert!(check_proc_status(proc_ok, "vpn", "sleep", "0000000000001000").is_err());
        assert!(check_proc_status(proc_ok, "vpn", "vpn-sidecar", "0000000000000000").is_err());

        let mounts_ro = "overlay / overlay ro,relatime,lowerdir=/a 0 0\n";
        assert!(check_rootfs_ro(mounts_ro, "vpn").is_ok());
        let mounts_rw = "overlay / overlay rw,relatime,lowerdir=/a 0 0\n";
        assert!(check_rootfs_ro(mounts_rw, "vpn").is_err());
    }
}
