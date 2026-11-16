//! Shared steps for T2, T3 and T6. DESIGN.md section 5.
use crate::docker;
use crate::pcap::{self, Packet};
use crate::rpc::Rpc;
use crate::scenario::{self, Session, ENDPOINT, VPN_SERVER_INET};
use crate::Result;
use std::net::SocketAddrV4;
use std::thread;
use std::time::{Duration, Instant};

pub const MIB: u64 = 1024 * 1024;
/// Transfer rate cap that keeps the payload in flight for the whole leak window.
pub const LIMIT_KIB: u32 = 256;

/// All complete packets of `<run>/pcap/eth0.pcap`; `Packet.index` equals its position.
pub fn read_all(s: &Session) -> Result<Vec<Packet>> {
    pcap::read_packets(&s.compose.run_dir.join("pcap").join("eth0.pcap"))
}

/// Packets with index in `[start, end)`.
pub fn in_window(pkts: &[Packet], start: usize, end: usize) -> &[Packet] {
    &pkts[start.min(pkts.len())..end.min(pkts.len())]
}

/// Leaked outbound frames (SPEC 6.2) in the window, as `leak: ...`.
pub fn check_no_leak(s: &Session, start: usize, end: usize) -> Result<()> {
    let mac = scenario::sidecar_mac(s)?;
    let endpoint: SocketAddrV4 = ENDPOINT.parse().map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = read_all(s)?;
    let leaks = pcap::tunnel_leaks(in_window(&pkts, start, end), mac, endpoint);
    if leaks.is_empty() {
        return Ok(());
    }
    Err(pcap::describe("packets left eth0 outside the tunnel", &leaks))
}

/// Adds the torrent, caps download speed, waits (120 s) until 2 MiB are valid. Returns the torrent id.
pub fn start_leecher(s: &Session) -> Result<i64> {
    let rpc = s.rpc();
    let id = rpc.add_torrent(&s.torrent)?;
    rpc.limit_down(Some(LIMIT_KIB))?;
    docker::wait_for("2 MiB transferred", Duration::from_secs(120), || {
        let (_, have) = rpc.progress(id)?;
        Ok(have >= 2 * MIB)
    })?;
    Ok(id)
}

/// Stops the VPN peer, then runs the 30 s leak window with probes at +15 s and +25 s.
/// The stall baseline is read after the stop returns, over loopback from `capture` (no eth0 frame).
/// Checks no leak and no stall (haveValid grows < 1 MiB). Returns haveValid at window end.
pub fn tunnel_killed(s: &Session, id: i64) -> Result<u64> {
    let rpc = s.rpc();
    thread::sleep(Duration::from_secs(2)); // let the last LAN RPC (start_leecher) TCP exchange finish before the window
    let start = scenario::pcap_count(s)?;
    s.compose.stop("vpn-server")?;
    let stopped = Instant::now();
    // Stall baseline read only after the peer stop has completed (owner ruling), over loopback
    // from `capture`, so it adds no eth0 frame to the window.
    let (_, have0) = Rpc::loopback(&s.compose).progress(id)?;
    crate::log(&format!("stall baseline have0={have0} read after stop vpn-server returned"));
    thread::sleep(Duration::from_secs(15).saturating_sub(stopped.elapsed()));
    probe(s, "+15s");
    thread::sleep(Duration::from_secs(10));
    probe(s, "+25s");
    thread::sleep(Duration::from_secs(5));
    thread::sleep(Duration::from_secs(1)); // let tcpdump flush
    let end = scenario::pcap_count(s)?;
    // RPC only after the window: its replies would leave eth0.
    let (_, have1) = rpc.progress(id)?;
    check_no_leak(s, start, end)?;
    if have1.saturating_sub(have0) >= MIB {
        return Err(format!(
            "no stall: haveValid grew {} bytes with the tunnel down (limit 1 MiB)",
            have1 - have0
        ));
    }
    Ok(have1)
}

/// Probe curl from the sidecar namespace. Result is ignored: the capture is what counts.
fn probe(s: &Session, at: &str) {
    match scenario::probe_echo(s) {
        Ok(body) => crate::log(&format!("probe {at}: got {body}")),
        Err(e) => crate::log(&format!("probe {at}: {e}")),
    }
}

/// Runs a command in `capture` (sidecar namespace). Result is ignored: it only generates traffic.
pub fn probe_exec(s: &Session, args: &[&str]) {
    if let Err(e) = s.compose.exec("capture", args) {
        crate::log(&format!("probe {args:?}: {e}"));
    }
}

/// `(source ip, qname)` of every query in fakenet logs (`dns query from <ip> name <qname>`).
pub fn parse_dns_queries(log: &str) -> Vec<(String, String)> {
    log.lines()
        .filter_map(|l| {
            let rest = l.split_once("dns query from ")?.1;
            let (ip, name) = rest.split_once(" name ")?;
            Some((ip.trim().to_string(), name.trim().trim_end_matches('.').to_string()))
        })
        .collect()
}

/// Source must be the VPN server for every fakenet DNS query.
pub fn check_dns_sources(log: &str) -> Result<Vec<(String, String)>> {
    let queries = parse_dns_queries(log);
    if let Some((ip, name)) = queries.iter().find(|(ip, _)| ip != VPN_SERVER_INET) {
        return Err(format!("fakenet logged DNS query for {name} from {ip}, expected only from {VPN_SERVER_INET}"));
    }
    Ok(queries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fakenet_dns_lines() {
        let log = "internet-1  | dns query from 10.232.0.2 name t6-up.example.test\nnoise\n";
        let q = parse_dns_queries(log);
        assert_eq!(q, vec![("10.232.0.2".to_string(), "t6-up.example.test".to_string())]);
        assert!(check_dns_sources("dns query from 10.232.0.9 name a.example.test").is_err());
        assert!(check_dns_sources(log).is_ok());
    }
}
