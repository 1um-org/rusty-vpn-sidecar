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
            "outer_bootstrap",
            "bootstrap_fw",
            "pia_register",
            "tunnel",
            "net",
            "runtime_fw",
        ]
    );
    assert_eq!(
        steps.bootstrap_targets,
        Some(vec![(Ipv4Addr::new(198, 51, 100, 77), 1337)])
    );
    assert!(logs
        .iter()
        .any(|l| l == "outer bootstrap (PIA server list / token)"));
    assert!(logs.iter().any(|l| l == "PIA token acquired"));
    assert!(
        logs.iter().any(|l| l == "PIA region br: endpoint selected"),
        "{logs:?}"
    );
    assert!(
        !logs
            .iter()
            .any(|l| l.contains("region401") || l.contains("198.51.100.77")),
        "endpoint hostname/IP leaked in logs: {logs:?}"
    );
    assert_eq!(logs.last().map(String::as_str), Some("startup complete"));
}

#[tokio::test]
async fn region_resolve_error_rolls_back_to_drop_all() {
    let mut steps = Fake {
        env_pairs: region_env(),
        fail: Some("outer_bootstrap"),
        ..Fake::good()
    };
    let (res, logs) = run(&mut steps).await;
    assert_eq!(res.unwrap_err(), "outer_bootstrap failed");
    assert_eq!(
        steps.calls[5..],
        ["outer_bootstrap", "tunnel_down", "drop_all"]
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
    assert!(!steps.calls.contains(&"outer_bootstrap"));
    assert!(!logs.iter().any(|l| l.starts_with("outer bootstrap")));
}
