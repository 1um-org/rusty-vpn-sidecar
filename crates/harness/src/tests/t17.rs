//! T17: partial-startup errors (bad env, bad `wg0.conf`) fail closed and keep the exact `drop_all` ruleset.
use super::window;
use crate::docker::{self, Compose};
use crate::keys;
use crate::scenario::ECHO_URL;
use crate::{log, Result};
use std::time::Duration;

const HOLDER_CMD: &str =
    "    command: [\"tcpdump\", \"--immediate-mode\", \"-i\", \"eth0\", \"-U\", \"-n\", \"-Z\", \"root\", \"-w\", \"/pcap/eth0.pcap\"]\n";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    run_case("t17-env", true)?;
    run_case("t17-cfg", false)
}

fn run_case(test_id: &str, bad_env: bool) -> Result<()> {
    let mut compose = Compose::new(test_id)?;
    window::ensure_images(&compose, &["capture", "lan-client"])?;

    let vpn_extra = if bad_env {
        "    environment:\n\
         \x20     - RPC_ALLOW_CIDR=not-a-cidr\n\
         \x20   depends_on:\n\
         \x20     net-holder:\n\
         \x20       condition: service_started\n"
    } else {
        "    depends_on:\n\
         \x20     net-holder:\n\
         \x20       condition: service_started\n"
    };
    let override_yaml =
        window::holder_override_yaml(&compose, "net-holder", HOLDER_CMD, "", true, vpn_extra);
    window::set_override(&mut compose, &override_yaml)?;
    if !bad_env {
        keys::write_file_checked(
            &compose.run_dir.join("keys").join("wg0.conf"),
            "[Interface]\nPrivateKey = bad\n",
            0o600,
        )?;
    }
    let res = check(&compose, bad_env);
    compose.down();
    res
}

fn check(compose: &Compose, bad_env: bool) -> Result<()> {
    // Bring up net-holder + lan-client (10.231.0.30:8099) + internet first so we prove
    // same-subnet reachability BEFORE vpn applies `drop_all`.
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
    docker::wait_for("vpn to exit non-zero", Duration::from_secs(30), || {
        Ok(!compose.state("vpn")?.running)
    })?;

    let st = compose.state("vpn")?;
    if st.exit_code == 0 {
        return Err(format!("vpn unexpectedly exited 0 (bad_env={bad_env})"));
    }
    let logs = compose.logs("vpn")?;
    if logs.contains("startup complete") {
        return Err("vpn logged `startup complete` despite invalid startup config".to_string());
    }
    if !compose.state("net-holder")?.running {
        return Err("net-holder container exited when vpn failed startup".to_string());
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
        "non-ARP packets leaked on eth0 after partial-startup failure",
    )?;
    log(&format!(
        "T17 ({}): drop_all enforced, 10.231.0.30:8099 blocked, exit_code={}, 0 non-ARP leaks",
        compose.test_id, st.exit_code
    ));
    Ok(())
}
