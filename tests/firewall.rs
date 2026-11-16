//! Firewall integration tests. They change the network namespace they run in,
//! so they are `#[ignore]` and must run in a container with NET_ADMIN:
//!
//! cargo run -p priv-runner --locked -- firewall

#![cfg(target_os = "linux")]

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Mutex;

use vpn_sidecar::firewall::{apply, apply_drop_all, expected_drop_all_ruleset, expected_ruleset, TABLE};
use vpn_sidecar::startup::{startup, LinuxSteps};

/// The tests share one kernel firewall table, so they must not run concurrently.
static LOCK: Mutex<()> = Mutex::new(());

/// Test-only: read the live ruleset with the nft binary.
fn listing() -> String {
    let out = Command::new("nft")
        .args(["list", "ruleset"])
        .output()
        .expect("run nft (test-only)");
    assert!(out.status.success(), "nft list ruleset failed");
    String::from_utf8(out.stdout).expect("utf8")
}

fn ep(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn apply_twice_is_ok_and_matches_expected() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let e = ep("10.9.9.9:51820");
    apply(e).expect("first apply");
    apply(e).expect("second apply");
    let out = listing();
    assert!(out.contains(&format!("table inet {TABLE} {{")), "{out}");
    assert_eq!(out, expected_ruleset(e));
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn non_tunnel_traffic_is_dropped() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    apply(ep("10.9.9.9:51820")).expect("apply");
    // Test-only: ping is the probe that must be dropped by the output policy.
    let status = Command::new("ping")
        .args(["-c1", "-W1", "10.9.9.8"])
        .status()
        .expect("run ping (test-only)");
    assert!(!status.success(), "ping to 10.9.9.8 should be dropped");
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn reapply_with_new_endpoint_replaces_rules() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    apply(ep("10.9.9.9:51820")).expect("first endpoint");
    let e2 = ep("10.9.9.7:51999");
    apply(e2).expect("second endpoint");
    let out = listing();
    assert_eq!(out, expected_ruleset(e2));
    assert!(!out.contains("10.9.9.9"), "old endpoint still present: {out}");
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn drop_all_twice_then_apply_replaces_it() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    apply_drop_all().expect("first drop-all");
    apply_drop_all().expect("second drop-all");
    assert_eq!(listing(), expected_drop_all_ruleset());
    let e = ep("10.9.9.9:51820");
    apply(e).expect("apply after drop-all");
    assert_eq!(listing(), expected_ruleset(e));
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn malformed_config_leaves_drop_all_in_place() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let path = std::env::temp_dir().join(format!("vpn-sidecar-bad-{}.conf", std::process::id()));
    std::fs::write(&path, "[Interface]\nnonsense").expect("write malformed config");
    let mut steps = LinuxSteps::new(path.clone());
    let mut log = |_: &str| {};
    let res = rt.block_on(startup(&mut steps, &mut log));
    let _ = std::fs::remove_file(&path);
    assert!(res.is_err(), "malformed config must fail startup");
    assert_eq!(listing(), expected_drop_all_ruleset());
}
