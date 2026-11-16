//! T5: sidecar container removed. DESIGN.md section 5.
use crate::docker;
use crate::scenario::{self, Session, ECHO_URL};
use crate::{log, Result};
use std::time::Duration;

/// SPEC 6.5 names the torrent container; capture's tcpdump exits when eth0 disappears.
const TORRENT: &str = "transmission-vpn";
/// Rate limit keeps the transfer running when the sidecar is removed.
const RATE_KIB: u32 = 256;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t5")?;
    let r = check(&s);
    s.compose.down();
    r
}

fn check(s: &Session) -> Result<()> {
    start_transfer(s)?;
    log("T5: transfer running, removing vpn container");
    s.compose.rm("vpn")?;

    match s.compose.exec(TORRENT, &["curl", "-s", "--max-time", "5", ECHO_URL]) {
        Ok(out) if out.code == 0 => {
            return Err(format!("probe reached echo after compose rm: {}", out.stdout.trim()));
        }
        Ok(_) => {}
        Err(e) => log(&format!("T5: probe exec failed, counted as failed probe: {e}")),
    }

    let ifs = s.compose.exec(TORRENT, &["ls", "/sys/class/net"])?;
    if ifs.code != 0 {
        return Err(format!("list interfaces: exit {}: {}", ifs.code, ifs.stderr.trim()));
    }
    let names: Vec<&str> = ifs.stdout.split_whitespace().collect();
    if names != ["lo"] {
        return Err(format!("expected only lo in capture namespace, found: {}", names.join(" ")));
    }
    Ok(())
}

/// Rate-limited torrent added and at least 1 MiB in, not finished.
fn start_transfer(s: &Session) -> Result<i64> {
    let rpc = s.rpc();
    rpc.limit_down(Some(RATE_KIB))?;
    let id = rpc.add_torrent(&s.torrent)?;
    docker::wait_for("transfer in progress", Duration::from_secs(90), || {
        let (pct, have) = rpc.progress(id)?;
        Ok(have >= 1 << 20 && pct < 1.0)
    })?;
    Ok(id)
}
