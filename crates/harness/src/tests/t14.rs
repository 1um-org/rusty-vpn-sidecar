//! T14: disallowed source subnet -> 9091 blocked (`RPC_ALLOW_CIDR` restricts LAN RPC access).
use super::window;
use crate::docker::{self, Compose};
use crate::{log, Result};
use std::time::Duration;

const RPC_URL: &str = "http://10.231.0.10:9091/transmission/rpc";

const OVERRIDE: &str = "\
services:
  vpn:
    environment:
      - RPC_ALLOW_CIDR=10.234.0.0/24
";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t14")?;
    window::set_override(&mut compose, OVERRIDE)?;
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
            "router",
            "lan2-client",
            "capture",
        ],
    )?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;

    window::wait_web_ui_ok(compose, "lan2-client", RPC_URL, Duration::from_secs(60))?;
    log(
        "T14: lan2-client (10.234.0.30) allowed on 9091; checking lan-client (10.231.0.30) blocked",
    );

    window::assert_curl_fails(compose, "lan-client", RPC_URL, 3)?;

    let nft = window::nft_list(compose, "capture")?;
    let input_chain = window::chain_block(&nft, "input")?;
    if !input_chain.contains("ip saddr 10.234.0.0/24 tcp dport 9091 accept") {
        return Err(format!(
            "input chain missing 10.234.0.0/24 allow rule:\n{input_chain}"
        ));
    }
    if nft.contains("10.0.0.0/8") || nft.contains("10.231.0.0/24") {
        return Err(format!(
            "nft ruleset unexpectedly allows default/LAN subnet:\n{nft}"
        ));
    }
    Ok(())
}
