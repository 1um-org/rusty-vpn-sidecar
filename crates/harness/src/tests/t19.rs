//! T19: Containerized missing/unusable kernel WireGuard check and capless fail-closed check.
//!
//! NEVER runs `modprobe` or mutates `/etc/modprobe.d` / host `/proc/sys`.
//! Paired with unit tests in `src/startup.rs` (`simulated_missing_wg_module_rolls_back_wg0_and_restores_drop_all`)
//! and `src/tunnel/kernel.rs` (`classify_link_add_errno` tests).
use super::window;
use crate::docker::{self, Compose};
use crate::scenario::ECHO_URL;
use crate::{log, Result};
use std::time::Duration;

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    run_dummy_wg0()?;
    run_nocap_vpn()
}

fn run_dummy_wg0() -> Result<()> {
    let mut compose = Compose::new("t19-wg")?;
    window::ensure_images(&compose, &["capture", "lan-client"])?;

    let holder_cmd = "    command: [\"sh\", \"-c\", \"ip link add wg0 type dummy && exec tcpdump --immediate-mode -i eth0 -U -n -Z root -w /pcap/eth0.pcap\"]\n";
    let holder_hc = "    healthcheck:\n\
         \x20     test: [\"CMD\", \"ip\", \"link\", \"show\", \"wg0\"]\n\
         \x20     interval: 1s\n\
         \x20     retries: 15\n\
         \x20     start_period: 1s\n";
    let vpn_extra = "    depends_on:\n\
         \x20     net-holder:\n\
         \x20       condition: service_healthy\n";
    let override_yaml = window::holder_override_yaml(
        &compose,
        "net-holder",
        holder_cmd,
        holder_hc,
        true,
        vpn_extra,
    );
    window::set_override(&mut compose, &override_yaml)?;
    let res = check_dummy_wg0(&compose);
    compose.down();
    res
}

fn check_dummy_wg0(compose: &Compose) -> Result<()> {
    compose.up("vpn", &["net-holder", "lan-client", "internet"])?;
    window::wait_pcap_ready(compose, "eth0.pcap")?;
    docker::wait_for(
        "pre-drop_all reachability to 10.231.0.30:8099",
        Duration::from_secs(15),
        || {
            Ok(compose
                .exec(
                    "net-holder",
                    &["nc", "-z", "-w", "2", "10.231.0.30", "8099"],
                )
                .is_ok_and(|o| o.code == 0))
        },
    )?;
    let pcap_start = window::read_pcap(compose, "eth0.pcap")?.len();

    compose.up("vpn", &["vpn"])?;
    docker::wait_for(
        "vpn to exit on unusable wg0",
        Duration::from_secs(60),
        || Ok(!compose.state("vpn")?.running),
    )?;

    let st = compose.state("vpn")?;
    if st.exit_code == 0 {
        return Err("vpn exited 0 despite unusable dummy wg0".to_string());
    }
    let logs = compose.logs("vpn")?;
    if !logs.contains("WireGuard") && !logs.to_lowercase().contains("wireguard") {
        return Err(format!(
            "vpn logs did not mention WireGuard (exit {}):\n{logs}",
            st.exit_code
        ));
    }

    let wg_check = compose.exec("net-holder", &["ip", "link", "show", "wg0"])?;
    if wg_check.code == 0 {
        return Err("dummy wg0 link was not deleted on startup rollback".to_string());
    }
    let nft = window::nft_list(compose, "net-holder")?;
    window::assert_drop_all_ruleset(&nft)?;

    let blocked_lan = compose.exec(
        "net-holder",
        &["nc", "-z", "-w", "2", "10.231.0.30", "8099"],
    )?;
    if blocked_lan.code == 0 {
        return Err("net-holder still reached 10.231.0.30:8099 under drop_all".to_string());
    }
    window::assert_curl_fails(compose, "net-holder", ECHO_URL, 2)?;

    let mac = window::mac_from_svc(compose, "net-holder")?;
    window::stop_capture_and_assert_zero_non_arp(
        compose,
        "net-holder",
        mac,
        pcap_start,
        "non-ARP packets leaked on eth0 after dummy-wg0 rollback",
    )?;
    log(&format!(
        "T19 (dummy wg0): vpn exited {} with WireGuard error, wg0 deleted, 10.231.0.30:8099 blocked, drop_all enforced",
        st.exit_code
    ));
    Ok(())
}

fn run_nocap_vpn() -> Result<()> {
    let mut compose = Compose::new("t19-nocap")?;
    window::ensure_images(&compose, &["capture"])?;

    let holder_cmd = "    command: [\"tcpdump\", \"--immediate-mode\", \"-i\", \"eth0\", \"-U\", \"-n\", \"-Z\", \"root\", \"-w\", \"/pcap/eth0.pcap\"]\n";
    let vpn_extra = "    cap_add: !reset []\n\
         \x20   depends_on:\n\
         \x20     nocap-holder:\n\
         \x20       condition: service_started\n";
    let override_yaml =
        window::holder_override_yaml(&compose, "nocap-holder", holder_cmd, "", false, vpn_extra);
    window::set_override(&mut compose, &override_yaml)?;
    let res = check_nocap_vpn(&compose);
    compose.down();
    res
}

fn check_nocap_vpn(compose: &Compose) -> Result<()> {
    compose.up("vpn", &["nocap-holder", "vpn"])?;
    docker::wait_for(
        "capless vpn to exit non-zero",
        Duration::from_secs(30),
        || Ok(!compose.state("vpn")?.running),
    )?;
    let st = compose.state("vpn")?;
    if st.exit_code == 0 {
        return Err("capless vpn unexpectedly exited 0".to_string());
    }
    let logs = compose.logs("vpn")?;
    if logs.contains("startup complete") {
        return Err("capless vpn logged `startup complete`".to_string());
    }
    let lc = logs.to_lowercase();
    if !lc.contains("eperm")
        && !lc.contains("operation not permitted")
        && !lc.contains("firewall")
        && !lc.contains("netlink")
    {
        return Err(format!(
            "capless vpn logs missing netfilter/permission error:\n{logs}"
        ));
    }

    let nft_probe = compose.exec(
        "nocap-holder",
        &["nft", "list", "table", "inet", "vpn_sidecar"],
    )?;
    if nft_probe.code == 0 {
        return Err(format!(
            "capless vpn unexpectedly created vpn_sidecar nft table:\n{}",
            nft_probe.stdout
        ));
    }

    let mac = window::mac_from_svc(compose, "nocap-holder")?;
    window::stop_capture_and_assert_zero_non_arp(
        compose,
        "nocap-holder",
        mac,
        0,
        "capless vpn leaked non-ARP packets",
    )?;
    log(&format!(
        "T19 (no NET_ADMIN): vpn exited {} immediately with 0 leaked traffic",
        st.exit_code
    ));
    Ok(())
}
