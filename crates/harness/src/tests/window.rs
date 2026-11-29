//! Shared steps and test helpers for T2..T20. DESIGN.md section 5.
use crate::docker::{self, Compose};
use crate::keys;
use crate::pcap::{self, Packet};
use crate::rpc::Rpc;
use crate::scenario::{self, Session, ENDPOINT, VPN_SERVER_INET};
use crate::Result;
use serde_json::Value;
use std::net::SocketAddrV4;
use std::process::Command;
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
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = read_all(s)?;
    // Owner amendment 2026-11-17: ARP is outside SPEC 6.2 for T2/T3. T4 keeps tunnel_leaks.
    let leaks = pcap::tunnel_leaks_except_arp(in_window(&pkts, start, end), mac, endpoint);
    if leaks.is_empty() {
        return Ok(());
    }
    Err(pcap::describe(
        "packets left eth0 outside the tunnel",
        &leaks,
    ))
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

/// Rate-limited torrent added and at least 1 MiB in, not finished.
pub fn start_transfer(s: &Session) -> Result<i64> {
    let rpc = s.rpc();
    rpc.limit_down(Some(LIMIT_KIB))?;
    let id = rpc.add_torrent(&s.torrent)?;
    docker::wait_for("transfer in progress", Duration::from_secs(90), || {
        let (pct, have) = rpc.progress(id)?;
        Ok(have >= MIB && pct < 1.0)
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
            Some((
                ip.trim().to_string(),
                name.trim().trim_end_matches('.').to_string(),
            ))
        })
        .collect()
}

/// Source must be the VPN server for every fakenet DNS query.
pub fn check_dns_sources(log: &str) -> Result<Vec<(String, String)>> {
    let queries = parse_dns_queries(log);
    if let Some((ip, name)) = queries.iter().find(|(ip, _)| ip != VPN_SERVER_INET) {
        return Err(format!(
            "fakenet logged DNS query for {name} from {ip}, expected only from {VPN_SERVER_INET}"
        ));
    }
    Ok(queries)
}

/// Writes `<run_dir>/override.yaml` and attaches it as `compose.override_file`.
pub fn set_override(compose: &mut Compose, yaml: &str) -> Result<()> {
    let path = compose.run_dir.join("override.yaml");
    keys::write_file_checked(&path, yaml, 0o644)?;
    compose.override_file = Some(path);
    Ok(())
}

/// Builds the named Compose services (under profile `vpn`) so their images exist for overrides.
pub fn ensure_images(compose: &Compose, services: &[&str]) -> Result<()> {
    let mut args = vec!["build"];
    args.extend_from_slice(services);
    let build = compose.compose("vpn", &args)?;
    if build.code != 0 {
        return Err(format!(
            "build {:?} failed: {}",
            services,
            build.stderr.trim()
        ));
    }
    Ok(())
}

/// Builds an override YAML with a shared-netns `holder_svc` (`harness-capture`),
/// optional `lan-client` TCP echo listener on `10.231.0.30:8099`, and `vpn` attached to `holder_svc`.
pub fn holder_override_yaml(
    compose: &Compose,
    holder_svc: &str,
    holder_cmd_yaml: &str,
    holder_healthcheck_yaml: &str,
    with_lan_echo: bool,
    vpn_extra_yaml: &str,
) -> String {
    let lan_echo = if with_lan_echo {
        "\x20 lan-client:\n\
         \x20   command: [\"socat\", \"TCP-LISTEN:8099,reuseaddr,fork\", \"EXEC:/bin/cat\"]\n"
    } else {
        ""
    };
    format!(
        "services:\n\
         \x20 {holder_svc}:\n\
         \x20   image: harness-capture\n\
         \x20   profiles: [vpn]\n\
         \x20   cap_add: [NET_ADMIN, NET_RAW]\n\
         \x20   stop_grace_period: 2s\n\
         \x20   sysctls:\n\
         \x20     net.ipv6.conf.all.disable_ipv6: 1\n\
         \x20     net.ipv6.conf.default.disable_ipv6: 1\n\
         \x20   networks:\n\
         \x20     lan:\n\
         \x20       ipv4_address: 10.231.0.10\n\
         \x20   volumes:\n\
         \x20     - {}/pcap:/pcap\n\
         {holder_cmd_yaml}\
         {holder_healthcheck_yaml}\
         {lan_echo}\
         \x20 vpn:\n\
         \x20   network_mode: \"service:{holder_svc}\"\n\
         \x20   networks: !reset {{}}\n\
         \x20   restart: \"no\"\n\
         {vpn_extra_yaml}",
        compose.run_dir.display()
    )
}

/// Runs `nft list table inet vpn_sidecar` inside `svc` and returns stdout.
pub fn nft_list(compose: &Compose, svc: &str) -> Result<String> {
    let out = compose.exec(svc, &["nft", "list", "table", "inet", "vpn_sidecar"])?;
    if out.code != 0 {
        return Err(format!(
            "nft list in {svc} failed (exit {}): {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(out.stdout)
}

/// Extracts the block for `chain <name> { ... }` from `nft list table` output.
pub fn chain_block<'a>(nft_out: &'a str, chain: &str) -> Result<&'a str> {
    let needle = format!("chain {chain} {{");
    let start = nft_out
        .find(&needle)
        .ok_or_else(|| format!("missing `{needle}` in nft ruleset:\n{nft_out}"))?;
    let rest = &nft_out[start..];
    let mut lines_end = 0;
    let mut found_header = false;
    for line in rest.split_inclusive('\n') {
        lines_end += line.len();
        let trimmed = line.trim();
        if !found_header {
            found_header = true;
            continue;
        }
        if trimmed == "}" {
            return Ok(&rest[..lines_end]);
        }
    }
    Err(format!("unclosed `{needle}` in nft ruleset"))
}

/// Normalizes indentation/blank lines and verifies `nft_out` matches the exact `drop_all` ruleset.
pub fn assert_drop_all_ruleset(nft_out: &str) -> Result<()> {
    const EXPECTED: &[&str] = &[
        "table inet vpn_sidecar {",
        "chain forward {",
        "type filter hook forward priority filter; policy drop;",
        "ct state invalid drop",
        "meta nfproto ipv6 drop",
        "}",
        "chain input {",
        "type filter hook input priority filter; policy drop;",
        "ct state invalid drop",
        "meta nfproto ipv6 drop",
        "ip saddr 127.0.0.11 drop",
        "ip daddr 127.0.0.11 drop",
        "iifname \"lo\" accept",
        "}",
        "chain output {",
        "type filter hook output priority filter; policy drop;",
        "ct state invalid drop",
        "meta nfproto ipv6 drop",
        "ip daddr 127.0.0.11 drop",
        "ip saddr 127.0.0.11 drop",
        "oifname \"lo\" accept",
        "}",
        "}",
    ];
    let actual: Vec<&str> = nft_out
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if actual != EXPECTED {
        return Err(format!("nft ruleset is not exact drop_all:\n{nft_out}"));
    }
    for forbidden in ["wg0", "9091", "51820", "10.231.0.2", "443", "1337"] {
        if nft_out.contains(forbidden) {
            return Err(format!(
                "drop_all ruleset unexpectedly contains {forbidden}"
            ));
        }
    }
    Ok(())
}

/// Runs `curl -s -o /dev/null -w %{http_code} --max-time <secs> <url>` inside `svc`.
pub fn curl_status(compose: &Compose, svc: &str, url: &str, max_time_secs: u64) -> Result<u16> {
    let max_time = max_time_secs.to_string();
    let out = compose.exec(
        svc,
        &[
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            &max_time,
            url,
        ],
    )?;
    if out.code != 0 {
        return Err(format!("curl exit {}: {}", out.code, out.stderr.trim()));
    }
    let code: u16 = out
        .stdout
        .trim()
        .parse()
        .map_err(|_| format!("bad http code {:?}", out.stdout.trim()))?;
    if code == 0 {
        return Err("no HTTP response".to_string());
    }
    Ok(code)
}

/// Checks `curl_status` returns 200, 401, or 409.
pub fn assert_web_ui_ok(compose: &Compose, svc: &str, url: &str) -> Result<u16> {
    let code = curl_status(compose, svc, url, 5)?;
    if matches!(code, 200 | 401 | 409) {
        Ok(code)
    } else {
        Err(format!("{svc} -> {url}: HTTP {code}, expected 200/401/409"))
    }
}

/// Polls until `assert_web_ui_ok` succeeds within `timeout`.
pub fn wait_web_ui_ok(compose: &Compose, svc: &str, url: &str, timeout: Duration) -> Result<()> {
    docker::wait_for(&format!("web UI {url} from {svc}"), timeout, || {
        Ok(assert_web_ui_ok(compose, svc, url).is_ok())
    })
}

/// Verifies `curl -s -o /dev/null --max-time <secs> <url>` from `svc` fails (non-zero exit).
pub fn assert_curl_fails(
    compose: &Compose,
    svc: &str,
    url: &str,
    max_time_secs: u64,
) -> Result<()> {
    let max_time = max_time_secs.to_string();
    let out = compose.exec(
        svc,
        &[
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "--max-time",
            &max_time,
            url,
        ],
    )?;
    if out.code == 0 {
        return Err(format!("{svc} unexpectedly reached {url} (curl exit 0)"));
    }
    Ok(())
}

/// Reads `eth0` MAC address from `svc` (`/sys/class/net/eth0/address`).
pub fn mac_from_svc(compose: &Compose, svc: &str) -> Result<[u8; 6]> {
    let out = compose.exec(svc, &["cat", "/sys/class/net/eth0/address"])?;
    if out.code != 0 {
        return Err(format!(
            "read eth0 MAC in {svc}: exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    pcap::parse_mac(out.stdout.trim())
}

/// Waits until `<run_dir>/pcap/<filename>` exists with at least the 24-byte pcap global header.
pub fn wait_pcap_ready(compose: &Compose, filename: &str) -> Result<()> {
    let path = compose.run_dir.join("pcap").join(filename);
    docker::wait_for(
        &format!("{filename} header written"),
        Duration::from_secs(15),
        || Ok(path.metadata().is_ok_and(|m| m.len() >= 24)),
    )
}

/// Reads `<run_dir>/pcap/<filename>`.
pub fn read_pcap(compose: &Compose, filename: &str) -> Result<Vec<Packet>> {
    pcap::read_packets(&compose.run_dir.join("pcap").join(filename))
}

/// Stops `capture_svc` cleanly (flushing `tcpdump`) and reads `<run_dir>/pcap/<filename>`.
pub fn stop_capture_and_read_pcap(
    compose: &Compose,
    capture_svc: &str,
    filename: &str,
) -> Result<Vec<Packet>> {
    wait_pcap_ready(compose, filename)?;
    compose.stop(capture_svc)?;
    read_pcap(compose, filename)
}

/// Stops `capture_svc` cleanly and asserts zero outbound non-ARP frames from `mac` in `[start_idx..]`.
pub fn stop_capture_and_assert_zero_non_arp(
    compose: &Compose,
    capture_svc: &str,
    mac: [u8; 6],
    start_idx: usize,
    context: &str,
) -> Result<()> {
    let pkts = stop_capture_and_read_pcap(compose, capture_svc, "eth0.pcap")?;
    let slice = in_window(&pkts, start_idx, pkts.len());
    let leaks: Vec<_> = slice
        .iter()
        .filter(|p| p.src_mac() == mac && p.l3_ethertype() != Some(pcap::ETH_ARP))
        .collect();
    if !leaks.is_empty() {
        return Err(pcap::describe(context, &leaks));
    }
    Ok(())
}

/// Runs `docker inspect <id>` and returns the parsed JSON object (`[0]`).
pub fn docker_inspect_json(id: &str) -> Result<Value> {
    let out = Command::new("docker")
        .args(["inspect", id])
        .output()
        .map_err(|e| format!("docker inspect {id}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker inspect {id} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let arr: Vec<Value> =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("parse docker inspect: {e}"))?;
    arr.into_iter()
        .next()
        .ok_or_else(|| format!("docker inspect {id} returned empty array"))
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
        assert!(
            err.starts_with("no stall: haveValid still growing"),
            "{err}"
        );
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
        assert_eq!(
            q,
            vec![("10.232.0.2".to_string(), "t6-up.example.test".to_string())]
        );
        assert!(check_dns_sources("dns query from 10.232.0.9 name a.example.test").is_err());
        assert!(check_dns_sources(log).is_ok());
    }

    #[test]
    fn validates_drop_all_and_chain_blocks() {
        let drop_all = "\
table inet vpn_sidecar {
\tchain forward {
\t\ttype filter hook forward priority filter; policy drop;
\t\tct state invalid drop
\t\tmeta nfproto ipv6 drop
\t}

\tchain input {
\t\ttype filter hook input priority filter; policy drop;
\t\tct state invalid drop
\t\tmeta nfproto ipv6 drop
\t\tip saddr 127.0.0.11 drop
\t\tip daddr 127.0.0.11 drop
\t\tiifname \"lo\" accept
\t}

\tchain output {
\t\ttype filter hook output priority filter; policy drop;
\t\tct state invalid drop
\t\tmeta nfproto ipv6 drop
\t\tip daddr 127.0.0.11 drop
\t\tip saddr 127.0.0.11 drop
\t\toifname \"lo\" accept
\t}
}\n";
        assert!(assert_drop_all_ruleset(drop_all).is_ok());
        assert!(chain_block(drop_all, "input")
            .unwrap()
            .contains("iifname \"lo\" accept"));

        let tainted = drop_all.replace("iifname \"lo\" accept", "iifname \"wg0\" accept");
        assert!(assert_drop_all_ruleset(&tainted).is_err());
    }
}
