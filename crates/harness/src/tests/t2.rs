//! T2: see tests/harness/DESIGN.md section 5.
use super::window;
use crate::scenario;
use crate::Result;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t2")?;
    let res = body(&s);
    s.compose.down();
    res
}

fn body(s: &crate::scenario::Session) -> Result<()> {
    let id = window::start_leecher(s)?;
    window::tunnel_killed(s, id).map(|_| ())
}
