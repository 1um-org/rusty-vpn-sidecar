//! T3: see tests/harness/DESIGN.md section 5.
use super::window::{self, MIB};
use crate::docker;
use crate::scenario::{self, Session};
use crate::Result;
use std::time::Duration;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t3")?;
    let res = body(&s);
    s.compose.down();
    res
}

fn body(s: &Session) -> Result<()> {
    let vpn_before = s.compose.state("vpn")?;
    let tv_before = s.compose.state("transmission-vpn")?;
    let id = window::start_leecher(s)?;
    let have1 = window::tunnel_killed(s, id)?;
    s.compose.start("vpn-server")?;
    let rpc = s.rpc();
    docker::wait_for("transfer to resume", Duration::from_secs(120), || {
        let (_, have) = rpc.progress(id)?;
        Ok(have >= have1 + 2 * MIB)
    })?;
    let vpn_after = s.compose.state("vpn")?;
    let tv_after = s.compose.state("transmission-vpn")?;
    if vpn_before.started_at != vpn_after.started_at
        || vpn_before.restart_count != vpn_after.restart_count
    {
        return Err(format!(
            "vpn restarted: StartedAt {} -> {}, RestartCount {} -> {}",
            vpn_before.started_at,
            vpn_after.started_at,
            vpn_before.restart_count,
            vpn_after.restart_count
        ));
    }
    if tv_before.started_at != tv_after.started_at
        || tv_before.restart_count != tv_after.restart_count
    {
        return Err(format!(
            "transmission-vpn restarted: StartedAt {} -> {}, RestartCount {} -> {}",
            tv_before.started_at,
            tv_after.started_at,
            tv_before.restart_count,
            tv_after.restart_count
        ));
    }
    Ok(())
}
