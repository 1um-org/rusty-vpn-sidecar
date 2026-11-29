//! T6: see tests/harness/DESIGN.md section 5.
use super::window;
use crate::pcap;
use crate::scenario::{self, Session, VPN_SERVER_INET};
use crate::Result;
use std::thread;
use std::time::Duration;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t6")?;
    let res = body(&s);
    s.compose.down();
    res
}

/// One session: up, peer stopped, peer restarted, sidecar TERM-killed. Probes at each case.
fn body(s: &Session) -> Result<()> {
    let mac = scenario::sidecar_mac(s)?;
    probes(s, "up");
    s.compose.stop("vpn-server")?;
    probes(s, "down");
    s.compose.start("vpn-server")?;
    probes(s, "restart");
    s.compose.kill("vpn", "TERM")?;
    probes(s, "killed");
    thread::sleep(Duration::from_secs(1)); // let tcpdump flush

    let pkts = window::read_all(s)?;
    let mut leaks = pcap::dns_ipv6_leaks_without_host_mld(&pkts, mac);
    if !leaks.is_empty() {
        // Sidecar-sourced frames first, so the reason shows what the sidecar itself sent.
        leaks.sort_by_key(|p| p.src_mac() != mac);
        return Err(pcap::describe("IPv6 or port-53 frames on eth0", &leaks));
    }

    let log = s.compose.logs("internet")?;
    let queries = window::check_dns_sources(&log)?;
    let up_name = "t6-up.example.test";
    if !queries
        .iter()
        .any(|(ip, n)| ip == VPN_SERVER_INET && n == up_name)
    {
        return Err(format!(
            "G1: up-case name {up_name} never reached fakenet from {VPN_SERVER_INET}"
        ));
    }
    Ok(())
}

fn probes(s: &Session, case: &str) {
    let name = format!("t6-{case}.example.test");
    window::probe_exec(s, &["nslookup", &name]);
    window::probe_exec(s, &["nslookup", "x.example.test", "1.1.1.1"]);
    window::probe_exec(s, &["ping", "-6", "-c1", "-W2", "2001:db8::1"]);
}
