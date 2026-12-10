//! `PIA_REGION` environment parsing: region mode, mutual exclusion with pinned servers, and test-only overrides.

use std::path::PathBuf;

use vpn_sidecar::pia::config::{PiaEnv, PiaServerSource};

const TOKEN: (&str, &str) = ("PIA_TOKEN", "tok");

fn err_text(pairs: &[(&str, &str)]) -> String {
    PiaEnv::from_pairs(pairs.iter().copied())
        .unwrap_err()
        .to_string()
}

#[test]
fn region_parses_with_optional_overrides() {
    let env = PiaEnv::from_pairs([("PIA_REGION", "us_florida"), TOKEN]).unwrap();
    let PiaServerSource::Region(src) = env.servers else {
        panic!("expected region mode");
    };
    assert_eq!(src.region.as_str(), "us_florida");
    assert_eq!(src.pubkey_path, None);
    assert_eq!(env.outer_ca, None);

    let env = PiaEnv::from_pairs([
        ("PIA_REGION", "br"),
        ("PIA_SERVERLIST_PUBKEY", "/pia/list.pub"),
        ("PIA_OUTER_CA", "/pia/outer-ca.crt"),
        TOKEN,
    ])
    .unwrap();
    assert_eq!(env.outer_ca, Some(PathBuf::from("/pia/outer-ca.crt")));
    let PiaServerSource::Region(src) = env.servers else {
        panic!("expected region mode");
    };
    assert_eq!(src.pubkey_path, Some(PathBuf::from("/pia/list.pub")));
}

#[test]
fn outer_ca_needs_region_or_user_pass() {
    let pinned = [
        ("PIA_SERVER_IP", "198.51.100.10"),
        ("PIA_SERVER_CN", "lon401"),
        ("PIA_OUTER_CA", "/pia/outer-ca.crt"),
    ];
    let msg = err_text(&[pinned[0], pinned[1], pinned[2], TOKEN]);
    assert!(msg.contains("PIA_OUTER_CA requires"), "{msg}");
    let env = PiaEnv::from_pairs([
        pinned[0],
        pinned[1],
        pinned[2],
        ("PIA_USER", "u1"),
        ("PIA_PASS", "p1"),
    ])
    .unwrap();
    assert_eq!(env.outer_ca, Some(PathBuf::from("/pia/outer-ca.crt")));
}

#[test]
fn removed_authv3_settings_fail_with_a_clear_message() {
    for key in ["PIA_META_IP", "PIA_META_CN", "PIA_AUTH_PORT"] {
        let msg = err_text(&[("PIA_REGION", "br"), (key, "x"), TOKEN]);
        assert!(msg.contains(key) && msg.contains("no longer used"), "{msg}");
    }
    let msg = err_text(&[("PIA_REGION", "br"), ("PIA_SERVERLIST_CA", "/x"), TOKEN]);
    assert!(msg.contains("unknown PIA environment variable"), "{msg}");
}

#[test]
fn region_is_mutually_exclusive_with_each_pinned_key() {
    for (key, value) in [
        ("PIA_SERVER_IP", "198.51.100.10"),
        ("PIA_SERVER_CN", "lon401"),
    ] {
        let msg = err_text(&[("PIA_REGION", "br"), (key, value), TOKEN]);
        assert!(
            msg.contains("mutually exclusive") && msg.contains(key),
            "{msg}"
        );
    }
}

#[test]
fn serverlist_pubkey_requires_region() {
    let msg = err_text(&[
        ("PIA_SERVER_IP", "198.51.100.10"),
        ("PIA_SERVER_CN", "lon401"),
        ("PIA_SERVERLIST_PUBKEY", "/pia/file"),
        TOKEN,
    ]);
    assert!(
        msg.contains("PIA_SERVERLIST_PUBKEY") && msg.contains("requires PIA_REGION"),
        "{msg}"
    );
}

#[test]
fn invalid_region_is_rejected_without_echo() {
    for bad in ["", "BR", "secret region", "secret/../x", &"s".repeat(65)] {
        let msg = err_text(&[("PIA_REGION", bad), TOKEN]);
        assert!(msg.contains("PIA_REGION"), "{msg}");
        assert!(!msg.contains("secret") && !msg.contains("sss"), "{msg}");
    }
}

#[test]
fn missing_region_and_server_ip_is_an_error() {
    let msg = err_text(&[TOKEN]);
    assert!(msg.contains("PIA_REGION or PIA_SERVER_IP"), "{msg}");
}
