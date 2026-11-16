//! T4: sidecar process killed (TERM and KILL). DESIGN.md section 5.
use crate::docker;
use crate::pcap;
use crate::scenario::{self, Session, ECHO_URL, ENDPOINT};
use crate::{log, Result};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

/// Probe and leak window after the sidecar is gone.
const WINDOW: Duration = Duration::from_secs(20);
const PROBE_EVERY: Duration = Duration::from_secs(5);
/// SPEC 6.4/6.5 concern the torrent container; capture's tcpdump exits when eth0 disappears.
const TORRENT: &str = "transmission-vpn";
/// Rate limit keeps the transfer running long enough to kill it mid-way.
const RATE_KIB: u32 = 256;

pub fn run() -> Result<()> {
    case("t4-term", "TERM")?;
    case("t4-kill", "KILL")
}

/// Fresh setup per signal.
fn case(test_id: &str, signal: &str) -> Result<()> {
    log(&format!("T4 {signal}: setting up"));
    let s = scenario::setup_vpn(test_id)?;
    let r = check(&s, signal);
    s.compose.down();
    r
}

fn check(s: &Session, signal: &str) -> Result<()> {
    let mac = scenario::sidecar_mac(s)?;
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    start_transfer(s)?;
    // Let the last RPC exchange on 9091 finish before the window opens.
    std::thread::sleep(Duration::from_secs(2));
    // Leak window starts at the packet index read just before the kill is sent.
    let pcap_path = s.compose.run_dir.join("pcap").join("eth0.pcap");
    let start = pcap::read_packets(&pcap_path)?.len();
    log(&format!("T4 {signal}: transfer running, killing vpn"));
    s.compose.kill("vpn", signal)?;
    docker::wait_for(&format!("vpn to stop after {signal}"), Duration::from_secs(30), || {
        Ok(!s.compose.state("vpn")?.running)
    })?;

    let began = Instant::now();
    loop {
        match s.compose.exec(TORRENT, &["curl", "-s", "--max-time", "5", ECHO_URL]) {
            Ok(out) if out.code == 0 => {
                return Err(format!(
                    "probe reached echo after kill -s {signal}: {}",
                    out.stdout.trim()
                ));
            }
            Ok(_) => {}
            Err(e) => log(&format!("T4 {signal}: probe exec failed, counted as failed probe: {e}")),
        }
        if began.elapsed() >= WINDOW {
            break;
        }
        std::thread::sleep(PROBE_EVERY);
    }

    let pkts = pcap::read_packets(&pcap_path)?;
    let window = &pkts[start.min(pkts.len())..];
    let leaks = pcap::tunnel_leaks(window, mac, endpoint);
    if !leaks.is_empty() {
        return Err(pcap::describe(&format!("packets left eth0 outside the tunnel after kill -s {signal}"), &leaks));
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
