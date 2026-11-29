//! T8: see tests/harness/DESIGN.md section 5.
use crate::docker;
use crate::scenario::{self, Session};
use crate::{log, Result};
use std::time::{Duration, Instant};

pub fn run() -> Result<()> {
    let s = scenario::setup_novpn("t8")?;
    let r = download(&s);
    s.compose.down();
    r
}

fn download(s: &Session) -> Result<()> {
    let rpc = s.rpc();
    rpc.limit_down(None)?;
    let id = rpc.add_torrent(&s.torrent)?;
    let mut last_log = Instant::now();
    docker::wait_for("percentDone 1.0", Duration::from_secs(300), || {
        let (pct, have) = rpc.progress(id)?;
        if pct >= 1.0 {
            return Ok(true);
        }
        if last_log.elapsed() >= Duration::from_secs(10) {
            log(&format!(
                "T8: {:.1}% done ({have} bytes valid)",
                pct * 100.0
            ));
            last_log = Instant::now();
        }
        Ok(false)
    })
}
