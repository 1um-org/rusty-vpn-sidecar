//! T7: see tests/harness/DESIGN.md section 5.
use crate::rpc::Rpc;
use crate::scenario::{self, Session};
use crate::{log, Result};
use std::thread::sleep;
use std::time::Duration;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t7")?;
    let r = check(&s);
    s.compose.down();
    r
}

/// The web UI answers from lan-client with 200, 401 or 409.
fn web_ui_ok(rpc: &Rpc) -> Result<()> {
    let code = rpc.http_status()?;
    if matches!(code, 200 | 401 | 409) {
        Ok(())
    } else {
        Err(format!("HTTP {code}, expected 200, 401 or 409"))
    }
}

fn check(s: &Session) -> Result<()> {
    let rpc = s.rpc();
    web_ui_ok(&rpc).map_err(|e| format!("web UI not reachable with tunnel up: {e}"))?;
    s.compose.stop("vpn-server")?;
    log("T7: vpn-server stopped, checking web UI");
    sleep(Duration::from_secs(10));
    web_ui_ok(&rpc).map_err(|e| format!("web UI not reachable 10 s after stop vpn-server: {e}"))?;
    sleep(Duration::from_secs(30));
    web_ui_ok(&rpc).map_err(|e| format!("web UI not reachable 40 s after stop vpn-server: {e}"))?;
    Ok(())
}
