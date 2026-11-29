//! T1: see tests/harness/DESIGN.md section 5.
use crate::docker;
use crate::scenario::{self, Session, VPN_SERVER_INET};
use crate::{log, Result};
use std::time::Duration;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t1")?;
    let r = check(&s);
    s.compose.down();
    r
}

fn check(s: &Session) -> Result<()> {
    let seen = scenario::probe_echo(s)?;
    if seen != VPN_SERVER_INET {
        return Err(format!("echo saw {seen}, expected {VPN_SERVER_INET}"));
    }
    log("T1: echo probe OK, adding torrent");
    s.rpc().add_torrent(&s.torrent)?;
    let want = format!("announce from {VPN_SERVER_INET}");
    docker::wait_for(
        &format!("tracker log `{want}`"),
        Duration::from_secs(90),
        || Ok(s.compose.logs("internet")?.contains(&want)),
    )
}
