//! Fake-backend startup tests for `PIA_REGION` (server list resolved before the bootstrap firewall).

use std::net::Ipv4Addr;

use super::tests::{pia_token_env, run, Fake};

fn region_env() -> Vec<(&'static str, &'static str)> {
    vec![("PIA_REGION", "br"), ("PIA_USER", "u1"), ("PIA_PASS", "p1")]
}

#[tokio::test]
async fn region_mode_resolves_servers_before_bootstrap_and_uses_them() {
    let mut steps = Fake {
        env_pairs: region_env(),
        ..Fake::good()
    };
    let (res, logs) = run(&mut steps).await;
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(
        steps.calls,
        vec![
            "drop_all",
            "env",
            "validate_net",
            "tunnel_down",
            "clear_tunnel_routing",
            "resolve_region",
            "bootstrap_fw",
            "pia_register",
            "tunnel",
            "net",
            "runtime_fw",
        ]
    );
    assert_eq!(
        steps.bootstrap_targets,
        Some(vec![
            (Ipv4Addr::new(198, 51, 100, 78), 443),
            (Ipv4Addr::new(198, 51, 100, 77), 1337),
        ])
    );
    assert!(logs.iter().any(|l| l == "resolve PIA region"));
    assert!(
        logs.iter().any(|l| l
            == "PIA region br: wg region401 198.51.100.77, meta region401 198.51.100.78"),
        "{logs:?}"
    );
    assert_eq!(logs.last().map(String::as_str), Some("startup complete"));
}

#[tokio::test]
async fn region_resolve_error_rolls_back_to_drop_all() {
    let mut steps = Fake {
        env_pairs: region_env(),
        fail: Some("resolve_region"),
        ..Fake::good()
    };
    let (res, logs) = run(&mut steps).await;
    assert_eq!(res.unwrap_err(), "resolve_region failed");
    assert_eq!(
        steps.calls[5..],
        ["resolve_region", "tunnel_down", "drop_all"]
    );
    assert_eq!(steps.bootstrap_targets, None);
    assert_eq!(steps.pf_enabled, None);
    assert!(!logs.iter().any(|l| l == "startup complete"));
}

#[tokio::test]
async fn pinned_mode_never_resolves_a_region() {
    let mut steps = Fake {
        env_pairs: pia_token_env(),
        ..Fake::good()
    };
    let (res, logs) = run(&mut steps).await;
    assert!(res.is_ok(), "{res:?}");
    assert!(!steps.calls.contains(&"resolve_region"));
    assert!(!logs.iter().any(|l| l == "resolve PIA region"));
}
