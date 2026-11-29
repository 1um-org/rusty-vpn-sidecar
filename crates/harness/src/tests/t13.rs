//! T13: `wg0 -> 9091` blocked (RPC port reachable only from allowed LAN subnets, never via `wg0`).
use super::window;
use crate::docker::{self, Compose};
use crate::scenario::{ECHO_URL, SIDECAR_LAN, VPN_SERVER_INET};
use crate::{log, Result};
use std::time::Duration;

const RPC_URL: &str = "http://10.231.0.10:9091/transmission/rpc";
const EXPECTED_WG0_INPUT_RULE: &str =
    "iifname \"wg0\" meta nfproto ipv4 ct state established,related accept";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let compose = Compose::new("t13")?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    compose.up(
        "vpn",
        &[
            "vpn",
            "transmission-vpn",
            "vpn-server",
            "lan-client",
            "capture",
            "internet",
        ],
    )?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    window::wait_web_ui_ok(compose, "lan-client", RPC_URL, Duration::from_secs(60))?;

    let echo = compose.exec("capture", &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if echo.code != 0 || echo.stdout.trim() != VPN_SERVER_INET {
        return Err(format!(
            "echo probe via wg0 failed (exit {}): stdout={:?} stderr={:?}",
            echo.code,
            echo.stdout.trim(),
            echo.stderr.trim()
        ));
    }
    log(&format!("T13: LAN RPC ({SIDECAR_LAN}:9091) and wg0 tunnel OK, probing 10.233.0.2:9091 from vpn-server"));

    let probe = compose.exec("vpn-server", &["nc", "-z", "-w", "3", "10.233.0.2", "9091"])?;
    if probe.code == 0 {
        return Err(
            "vpn-server reached 10.233.0.2:9091 over wg0 (expected firewall block)".to_string(),
        );
    }

    let nft = window::nft_list(compose, "capture")?;
    let input_chain = window::chain_block(&nft, "input")?;
    check_wg0_input_rules(input_chain)?;
    if nft.lines().any(|l| l.contains("wg0") && l.contains("9091")) {
        return Err(format!("nft ruleset mentions 9091 on wg0:\n{nft}"));
    }
    Ok(())
}

fn check_wg0_input_rules(input_chain: &str) -> Result<()> {
    let mut saw_wg0_est = false;
    for line in input_chain.lines() {
        let t = line.trim();
        if !t.contains("wg0") {
            continue;
        }
        if t.contains("9091") {
            return Err(format!("input chain mentions 9091 on wg0: {t}"));
        }
        if t.contains("accept") {
            if t == EXPECTED_WG0_INPUT_RULE {
                saw_wg0_est = true;
            } else {
                return Err(format!("input chain has unexpected wg0 accept rule: {t}"));
            }
        }
    }
    if !saw_wg0_est {
        return Err(format!(
            "input chain missing `{EXPECTED_WG0_INPUT_RULE}`:\n{input_chain}"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_wg0_input_rules;

    #[test]
    fn rejects_unconditional_or_port_9091_wg0_rules() {
        let good = "\tchain input {\n\t\tiifname \"wg0\" meta nfproto ipv4 ct state established,related accept\n\t}\n";
        assert!(check_wg0_input_rules(good).is_ok());

        let uncond = "\tchain input {\n\t\tiifname \"wg0\" accept\n\t}\n";
        assert!(check_wg0_input_rules(uncond).is_err());

        let rpc = "\tchain input {\n\t\tiifname \"wg0\" meta nfproto ipv4 ct state established,related accept\n\t\tiifname \"wg0\" tcp dport 9091 accept\n\t}\n";
        assert!(check_wg0_input_rules(rpc).is_err());
    }
}
