//! Smoke test for the privileged runner: confirms the test process is root.
//! Run with: sh crates/vpn-sidecar/tests/priv/run.sh priv_smoke

#[test]
#[ignore = "needs a privileged Linux container: tests/priv/run.sh"]
fn runs_as_root() {
    #[cfg(target_os = "linux")]
    {
        let uid = unsafe { libc::geteuid() };
        assert_eq!(uid, 0, "expected effective uid 0, got {uid}");
    }
}
