//! T22: writable rootfs (SEC-04 Unraid variant). Static mode with `vpn`
//! `read_only: false` and no resolv.conf bind mount: the sidecar rewrites
//! Docker's own resolv.conf in place, and `transmission-vpn` (vpn's netns,
//! still read-only) sees the VPN DNS there. Caps and no-new-privileges are
//! unchanged. T20 keeps covering the `--read-only` default.
//!
//! Note on `netns` rejoin vs recreate: `T22` runs in static mode, where
//! `/run/vpn/netns` is not published (`netns` is PIA-mode only). In PIA mode,
//! a plain sidecar restart overwrites `/run/vpn/netns` so `rusty-transmission`
//! detects the mismatch and exits (`netns_rejoin`) to rejoin automatically,
//! whereas a container recreate/image update (new container ID) requires a
//! coordinated companion recreate (`--force-recreate` / Unraid Apply).
use super::window;
use crate::docker::{self, Compose};
use crate::{log, Result};
use serde_json::Value;
use std::time::Duration;

/// `DNS =` of the static wg0.conf (keys.rs).
const VPN_DNS: &str = "10.232.0.10";
/// First line of every resolver file the sidecar writes (`net::resolv`).
pub const MANAGED_HEADER: &str = "# Written by vpn-sidecar.";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t22")?;
    let settings = docker::workspace_root()?.join("tests/harness/transmission/settings.json");
    let leech = compose.run_dir.join("leech");
    let yaml = format!(
        "services:\n\
         \x20 vpn:\n\
         \x20   read_only: false\n\
         \x20   volumes: !override\n\
         \x20     - vpn-config:/config:ro\n\
         \x20 transmission-vpn:\n\
         \x20   volumes: !override\n\
         \x20     - {}:/downloads\n\
         \x20     - {}:/defaults/settings.json:ro\n",
        leech.display(),
        settings.display()
    );
    window::set_override(&mut compose, &yaml)?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    compose.up("vpn", &["vpn", "transmission-vpn", "vpn-server"])?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    docker::wait_for("transmission-vpn running", Duration::from_secs(60), || {
        Ok(compose.state("transmission-vpn")?.running)
    })?;

    let vpn = window::docker_inspect_json(&compose.container_id("vpn")?)?;
    check_host_config(&vpn, "vpn", false, &["NET_ADMIN"])?;
    check_no_resolv_bind(&vpn)?;
    let tv = window::docker_inspect_json(&compose.container_id("transmission-vpn")?)?;
    check_host_config(&tv, "transmission-vpn", true, &[])?;

    let out = compose.exec("transmission-vpn", &["cat", "/etc/resolv.conf"])?;
    if out.code != 0 {
        return Err(format!(
            "read transmission-vpn /etc/resolv.conf failed: {}",
            out.stderr.trim()
        ));
    }
    check_resolv(&out.stdout)?;
    log("T22: writable-rootfs vpn healthy; caps unchanged; transmission-vpn sees the VPN DNS");
    Ok(())
}

fn str_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `CapDrop` ALL, exactly `cap_add` (with or without the `CAP_` prefix),
/// `ReadonlyRootfs == read_only` and `no-new-privileges:true`.
fn check_host_config(meta: &Value, name: &str, read_only: bool, cap_add: &[&str]) -> Result<()> {
    let hc = meta
        .get("HostConfig")
        .ok_or_else(|| format!("{name}: missing HostConfig"))?;
    let drop = str_array(hc.get("CapDrop"));
    if drop != ["ALL"] {
        return Err(format!("{name}: expected CapDrop=[\"ALL\"], got {drop:?}"));
    }
    let add = str_array(hc.get("CapAdd"));
    let add_ok = add.len() == cap_add.len()
        && add
            .iter()
            .zip(cap_add)
            .all(|(got, want)| got.trim_start_matches("CAP_") == *want);
    if !add_ok {
        return Err(format!("{name}: expected CapAdd={cap_add:?}, got {add:?}"));
    }
    let ro = hc
        .get("ReadonlyRootfs")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if ro != read_only {
        return Err(format!(
            "{name}: expected ReadonlyRootfs={read_only}, got {ro}"
        ));
    }
    let sec = str_array(hc.get("SecurityOpt"));
    if !sec.iter().any(|s| s == "no-new-privileges:true") {
        return Err(format!(
            "{name}: SecurityOpt missing no-new-privileges:true: {sec:?}"
        ));
    }
    Ok(())
}

/// No user bind mount on /etc/resolv.conf: Docker's own file is in use.
fn check_no_resolv_bind(meta: &Value) -> Result<()> {
    let mounts = meta.get("Mounts").and_then(Value::as_array);
    let bound = mounts.is_some_and(|m| {
        m.iter()
            .any(|x| x.get("Destination").and_then(Value::as_str) == Some("/etc/resolv.conf"))
    });
    if bound {
        return Err("vpn: /etc/resolv.conf is still a user bind mount".to_string());
    }
    Ok(())
}

/// Only the sidecar's header and `nameserver VPN_DNS` remain. The sidecar
/// never puts outer nameservers in the file it shares with the companion.
fn check_resolv(text: &str) -> Result<()> {
    let want = format!("{MANAGED_HEADER}\nnameserver {VPN_DNS}\n");
    if text != want {
        return Err(format!(
            "transmission-vpn /etc/resolv.conf: want {want:?}, got {text:?}"
        ));
    }
    Ok(())
}

/// Validates the `netns` rejoin contract:
/// - `None` (static mode such as `T22`, or absent file) -> `Ok(false)` (no rejoin).
/// - `Some(id)` -> requires `net:[<inode>]` format and returns `Ok(true)` when
///   `id != companion_netns` (`netns_rejoin` needed after plain sidecar restart).
#[allow(dead_code)]
fn check_netns_alignment(sidecar_netns: Option<&str>, companion_netns: &str) -> Result<bool> {
    let Some(raw) = sidecar_netns else {
        return Ok(false);
    };
    let id = raw.trim();
    if !id.starts_with("net:[") || !id.ends_with(']') || id.len() <= 6 {
        return Err(format!("invalid sidecar netns id: {raw:?}"));
    }
    Ok(id != companion_netns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_config_and_resolv_checks() {
        let meta = serde_json::json!({
            "HostConfig": {
                "CapDrop": ["ALL"],
                "CapAdd": ["CAP_NET_ADMIN"],
                "ReadonlyRootfs": false,
                "SecurityOpt": ["no-new-privileges:true"]
            },
            "Mounts": [{"Destination": "/config"}]
        });
        assert!(check_host_config(&meta, "vpn", false, &["NET_ADMIN"]).is_ok());
        assert!(check_host_config(&meta, "vpn", true, &["NET_ADMIN"]).is_err());
        assert!(check_host_config(&meta, "vpn", false, &[]).is_err());
        assert!(check_no_resolv_bind(&meta).is_ok());
        let bound = serde_json::json!({"Mounts": [{"Destination": "/etc/resolv.conf"}]});
        assert!(check_no_resolv_bind(&bound).is_err());

        let good = format!("{MANAGED_HEADER}\nnameserver 10.232.0.10\n");
        assert!(check_resolv(&good).is_ok());
        assert!(check_resolv("nameserver 10.232.0.10\n").is_err());
        assert!(check_resolv("nameserver 127.0.0.11\n").is_err());
        assert!(check_resolv("nameserver 10.232.0.10\nnameserver 127.0.0.11\n").is_err());
        assert!(check_resolv(&format!("{good}# vpn-sidecar outer-nameserver 1.1.1.1\n")).is_err());
    }

    #[test]
    fn netns_alignment_static_and_pia_modes() {
        // Static mode (T22) does not publish /run/vpn/netns.
        assert_eq!(check_netns_alignment(None, "net:[4026532001]"), Ok(false));
        // PIA mode aligned: no rejoin.
        assert_eq!(
            check_netns_alignment(Some("net:[4026532001]\n"), "net:[4026532001]"),
            Ok(false)
        );
        // PIA mode after plain sidecar restart: mismatch triggers netns_rejoin.
        assert_eq!(
            check_netns_alignment(Some("net:[4026532999]\n"), "net:[4026532001]"),
            Ok(true)
        );
        // Malformed netns id fails closed.
        assert!(check_netns_alignment(Some("bad"), "net:[4026532001]").is_err());
    }
}
