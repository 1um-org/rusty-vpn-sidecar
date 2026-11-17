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
/// The stall baseline is haveValid once it has not changed for this long after the stop (owner ruling).
pub const SETTLE_STABLE: Duration = Duration::from_secs(3);
/// Bound on the settle: haveValid still changing this long after the stop fails the test.
pub const SETTLE_MAX: Duration = Duration::from_secs(12);
/// Interval between loopback haveValid samples during the settle.
const SETTLE_POLL: Duration = Duration::from_millis(500);

/// Settle of haveValid after the peer stop. Pieces received through the tunnel before the stop are
/// still drained from socket buffers and verified for a few seconds; the baseline is taken once
/// haveValid has been unchanged for `SETTLE_STABLE`. Sustained progress never settles and fails.
#[derive(Debug)]
pub struct Settle {
    value: u64,
    since: Duration,
}

impl Settle {
    /// First sample `value`, taken `at` after the stop returned.
    pub fn new(at: Duration, value: u64) -> Settle {
        Settle { value, since: at }
    }

    /// Feeds a sample. `Ok(Some(baseline))` once stable for `SETTLE_STABLE`, `Ok(None)` to keep
    /// sampling, `Err("no stall: ...")` once `SETTLE_MAX` has passed without a stable value.
    pub fn feed(&mut self, at: Duration, value: u64) -> Result<Option<u64>> {
        if value != self.value {
            self.value = value;
            self.since = at;
        }
        if at.saturating_sub(self.since) >= SETTLE_STABLE {
            return Ok(Some(self.value));
        }
        if at >= SETTLE_MAX {
            return Err(format!(
                "no stall: haveValid still growing {:.1} s after the stop (last {value}, unchanged for {:.1} s, need {} s)",
                at.as_secs_f64(),
                at.saturating_sub(self.since).as_secs_f64(),
                SETTLE_STABLE.as_secs()
            ));
        }
        Ok(None)
    }
}

/// Samples haveValid over loopback (no eth0 frame) from `stopped` until it settles. Ok(baseline).
fn settle_baseline(rpc: &Rpc, id: i64, stopped: Instant) -> Result<u64> {
    let (_, first) = rpc.progress(id)?;
    let mut settle = Settle::new(stopped.elapsed(), first);
    loop {
        thread::sleep(SETTLE_POLL);
        let (_, have) = rpc.progress(id)?;
        if let Some(base) = settle.feed(stopped.elapsed(), have)? {
            return Ok(base);
        }
    }
}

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
    // Owner amendment 2026-11-17: ARP is outside SPEC 6.2 for T2/T3. T4 keeps tunnel_leaks.
    let leaks = pcap::tunnel_leaks_except_arp(in_window(&pkts, start, end), mac, endpoint);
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
/// The stall baseline is haveValid once stable for `SETTLE_STABLE` after the stop returns (bounded by
/// `SETTLE_MAX`), sampled over loopback from `capture` (no eth0 frame).
/// Checks no leak and no stall (haveValid grows < 1 MiB). Returns haveValid at window end.
pub fn tunnel_killed(s: &Session, id: i64) -> Result<u64> {
    let rpc = s.rpc();
    thread::sleep(Duration::from_secs(2)); // let the last LAN RPC (start_leecher) TCP exchange finish before the window
    let start = scenario::pcap_count(s)?;
    s.compose.stop("vpn-server")?;
    let stopped = Instant::now();
    // Stall baseline (owner rulings): after the peer stop has completed, once haveValid has settled
    // (pieces received before the stop are verified late), over loopback from `capture`, so it adds
    // no eth0 frame to the window. A settle failure is reported after the leak check.
    let settled = settle_baseline(&Rpc::loopback(&s.compose), id, stopped);
    match &settled {
        Ok(have0) => crate::log(&format!(
            "stall baseline have0={have0} stable for {} s, {:.1} s after stop vpn-server returned",
            SETTLE_STABLE.as_secs(),
            stopped.elapsed().as_secs_f64()
        )),
        Err(e) => crate::log(&format!("stall baseline: {e}")),
    }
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
    let have0 = settled?;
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

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    #[test]
    fn settle_takes_value_after_plateau() {
        // Late verification of pre-stop pieces (run-1 T2 shape): grows, then flat.
        let mut s = Settle::new(ms(300), 3_276_800);
        assert_eq!(s.feed(ms(800), 3_276_800).unwrap(), None);
        assert_eq!(s.feed(ms(1300), 3_801_088).unwrap(), None);
        assert_eq!(s.feed(ms(1800), 4_358_144).unwrap(), None);
        assert_eq!(s.feed(ms(4300), 4_358_144).unwrap(), None);
        assert_eq!(s.feed(ms(4800), 4_358_144).unwrap(), Some(4_358_144));
    }

    #[test]
    fn settle_already_stable() {
        let mut s = Settle::new(ms(0), 7);
        assert_eq!(s.feed(ms(2999), 7).unwrap(), None);
        assert_eq!(s.feed(ms(3000), 7).unwrap(), Some(7));
    }

    #[test]
    fn settle_fails_on_sustained_progress() {
        // One 32 KiB piece every 500 ms (tunnel-down progress) never settles: FAIL at the bound.
        let mut s = Settle::new(ms(0), 0);
        let mut t = 0;
        let mut v = 0;
        let err = loop {
            t += 500;
            v += 32_768;
            match s.feed(ms(t), v) {
                Ok(None) => continue,
                Ok(Some(b)) => panic!("settled at {b} despite growth"),
                Err(e) => break e,
            }
        };
        assert_eq!(t, SETTLE_MAX.as_millis() as u64);
        assert!(err.starts_with("no stall: haveValid still growing"), "{err}");
    }

    #[test]
    fn settle_fails_when_growth_pauses_too_late() {
        // Growth until 11 s: only 1 s stable at the 12 s bound, so it fails.
        let mut s = Settle::new(ms(0), 0);
        assert_eq!(s.feed(ms(11_000), 1).unwrap(), None);
        assert!(s.feed(ms(12_000), 1).is_err());
    }

    #[test]
    fn parses_fakenet_dns_lines() {
        let log = "internet-1  | dns query from 10.232.0.2 name t6-up.example.test\nnoise\n";
        let q = parse_dns_queries(log);
        assert_eq!(q, vec![("10.232.0.2".to_string(), "t6-up.example.test".to_string())]);
        assert!(check_dns_sources("dns query from 10.232.0.9 name a.example.test").is_err());
        assert!(check_dns_sources(log).is_ok());
    }
}
