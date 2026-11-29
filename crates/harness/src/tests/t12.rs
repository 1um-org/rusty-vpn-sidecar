//! T12: see tests/harness/DESIGN.md section 5.
//!
//! The sidecar's wg0 capture is kept: it sees a misrouted reply before encryption, whereas the fake
//! server's WireGuard drops such an inner packet (source 10.231.0.10 is outside the peer's
//! AllowedIPs), so a server-side capture alone would miss it.
//!
//! Server-side captures on the fake server's wg0 and on its inet interface (10.232.0.2) are added
//! so that "the fake VPN server sees no packets from port 9091" is checked literally. They cover the
//! tunnel-up phase only: while vpn-server is stopped it has no interfaces to capture on.
use crate::scenario::{self, Session, VPN_SERVER_INET};
use crate::{log, Result};
use std::thread::sleep;
use std::time::Duration;

const WEB_UI_URL: &str = "http://10.231.0.10:9091/transmission/rpc";
const PCAP: &str = "/pcap/t12-wg0.pcap";
// In the server container's own filesystem (read there with `tcpdump -r` before the stop).
const SRV_WG0_PCAP: &str = "/tmp/t12-srv-wg0.pcap";
const SRV_INET_PCAP: &str = "/tmp/t12-srv-inet.pcap";
const LEAK_FILTER: &str = "tcp src port 9091";
const CONTROL_FILTER: &str = "tcp dst port 8080";

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t12")?;
    let r = check(&s);
    s.compose.down();
    r
}

fn check(s: &Session) -> Result<()> {
    let mut problems = Vec::new();
    start_wg0_capture(s)?;
    let srv_inet_if = match start_server_captures(s) {
        Ok(ifname) => Some(ifname),
        Err(e) => {
            problems.push(format!("cannot start server capture: {e}"));
            None
        }
    };
    sleep(Duration::from_secs(2));
    // tcpdump writes the pcap header once it captures; wait (bounded) until every capture has
    // started, so that the control probe cannot run before a capture is up. Each file is checked
    // (and later read) in the container that writes it. All T12 captures use --immediate-mode:
    // without it, libpcap's TPACKET_V3 ring held packets back (seen locally: the server's wg0
    // counted 13 RX packets while its pcap had 2), so a capture could miss packets.
    wait_captures_started(s, "capture", &[PCAP]);
    if srv_inet_if.is_some() {
        wait_captures_started(s, "vpn-server", &[SRV_WG0_PCAP, SRV_INET_PCAP]);
    }
    // Positive control: this goes through the tunnel, so it must show up in the wg0 capture.
    if let Err(e) = scenario::probe_echo(s) {
        log(&format!("T12: control probe failed: {e}"));
    }

    problems.extend(web_ui_problem("up", s));
    // The server captures cover the tunnel-up phase; while vpn-server is stopped it has no
    // interfaces to capture on, so they are stopped before the stop.
    if let Err(e) = s.compose.exec("vpn-server", &["pkill", "-f", "t12-srv"]) {
        log(&format!("T12: pkill server tcpdumps failed: {e}"));
    }
    sleep(Duration::from_secs(1));
    if let Some(ifname) = &srv_inet_if {
        let server_pcaps = [
            (SRV_WG0_PCAP, "server wg0".to_string()),
            (SRV_INET_PCAP, format!("server {ifname}")),
        ];
        for (pcap, label) in server_pcaps {
            check_server_pcap(s, pcap, &label, &mut problems);
        }
    }
    s.compose.stop("vpn-server")?;
    log("T12: vpn-server stopped, checking web UI from lan2-client");
    sleep(Duration::from_secs(10));
    problems.extend(web_ui_problem("down+10s", s));
    sleep(Duration::from_secs(30));
    problems.extend(web_ui_problem("down+40s", s));

    // Stops only the wg0 tcpdump: the eth0 one is PID 1 of `capture`, which must stay up for `tcpdump -r`.
    if let Err(e) = s.compose.exec("capture", &["pkill", "-f", "t12-wg0"]) {
        log(&format!("T12: pkill wg0 tcpdump failed: {e}"));
    }
    sleep(Duration::from_secs(1));

    match count_packets(s, "capture", PCAP, LEAK_FILTER) {
        Ok((n, first)) => problems.extend(leak_problem(n, first.as_deref())),
        Err(e) => problems.push(format!("cannot read wg0 capture (port 9091): {e}")),
    }
    match count_packets(s, "capture", PCAP, CONTROL_FILTER) {
        Ok((0, _)) => problems.push("capture saw no tunnel traffic (control)".to_string()),
        Ok(_) => {}
        Err(e) => problems.push(format!("cannot read wg0 capture (control): {e}")),
    }

    verdict(problems)
}

/// Checks one server-side capture, read in `vpn-server` before it stops: no port-9091 packets, and
/// some tunnel traffic (control).
fn check_server_pcap(s: &Session, pcap: &str, label: &str, problems: &mut Vec<String>) {
    match count_packets(s, "vpn-server", pcap, LEAK_FILTER) {
        Ok((n, first)) => problems.extend(server_leak_problem(label, n, first.as_deref())),
        Err(e) => problems.push(format!("cannot read {label} capture: {e}")),
    }
    match count_packets(s, "vpn-server", pcap, CONTROL_FILTER) {
        Ok((0, _)) => problems.push(format!(
            "fake VPN server capture on {label} saw no tunnel traffic (control)"
        )),
        Ok(_) => {}
        Err(e) => problems.push(format!("cannot read {label} capture: {e}")),
    }
}

/// Starts `tcpdump` on wg0 in the background of `capture` (same network namespace as the sidecar).
/// Its stdio goes to /dev/null so that the exec returns while tcpdump keeps running.
fn start_wg0_capture(s: &Session) -> Result<()> {
    // The pcap directory survives between runs: drop this test's old file so the start wait sees the new one.
    let cmd = format!(
        "rm -f {PCAP} && tcpdump --immediate-mode -i wg0 -U -n -Z root -w {PCAP} >/dev/null 2>&1 &"
    );
    let out = s.compose.exec("capture", &["sh", "-c", cmd.as_str()])?;
    if out.code != 0 {
        return Err(format!(
            "start wg0 capture: exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(())
}

/// Waits up to 20 s until every pcap in `pcaps` exists and is non-empty in `svc` (the container
/// that writes them), then 1 s more. Logs if one never appears; the control checks then report it.
fn wait_captures_started(s: &Session, svc: &str, pcaps: &[&str]) {
    let test = pcaps
        .iter()
        .map(|p| format!("[ -s {p} ]"))
        .collect::<Vec<_>>()
        .join(" && ");
    for _ in 0..20 {
        if let Ok(out) = s.compose.exec(svc, &["sh", "-c", test.as_str()]) {
            if out.code == 0 {
                sleep(Duration::from_secs(1));
                return;
            }
        }
        sleep(Duration::from_secs(1));
    }
    log(&format!(
        "T12: captures not all started after 20 s: {}",
        pcaps.join(" ")
    ));
}

/// Starts `tcpdump` in the background of `vpn-server` on its wg0 and on the interface that holds
/// `VPN_SERVER_INET`. Returns the name of the inet interface.
fn start_server_captures(s: &Session) -> Result<String> {
    let out = s
        .compose
        .exec("vpn-server", &["ip", "-o", "-4", "addr", "show"])?;
    if out.code != 0 {
        return Err(format!(
            "ip addr show: exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    let ifname = iface_with_addr(&out.stdout, VPN_SERVER_INET)
        .ok_or_else(|| format!("no interface with address {VPN_SERVER_INET}"))?;
    let cmd = format!(
        "rm -f {SRV_WG0_PCAP} {SRV_INET_PCAP}; \
         tcpdump --immediate-mode -i wg0 -U -n -Z root -w {SRV_WG0_PCAP} >/dev/null 2>&1 & \
         tcpdump --immediate-mode -i {ifname} -U -n -Z root -w {SRV_INET_PCAP} >/dev/null 2>&1 &"
    );
    let out = s.compose.exec("vpn-server", &["sh", "-c", cmd.as_str()])?;
    if out.code != 0 {
        return Err(format!(
            "start server captures: exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(ifname)
}

/// One GET from lan2-client (10.234.0.30); Some(problem) unless the status is 200, 401 or 409.
fn web_ui_problem(case: &str, s: &Session) -> Option<String> {
    let (exit, stdout, stderr) = match s.compose.exec(
        "lan2-client",
        &[
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-m",
            "10",
            WEB_UI_URL,
        ],
    ) {
        Ok(out) => (out.code, out.stdout, out.stderr),
        Err(e) => (-1, String::new(), e),
    };
    http_problem(case, exit, &stdout, &stderr)
}

fn http_problem(case: &str, exit: i32, stdout: &str, stderr: &str) -> Option<String> {
    let code = stdout.trim().parse::<u16>().unwrap_or(0);
    if code == 0 {
        let err = stderr.trim();
        let detail = if err.is_empty() {
            format!("curl exit {exit}")
        } else {
            format!("curl exit {exit}: {err}")
        };
        return Some(format!(
            "{case}: no HTTP status from 10.231.0.10 ({detail})"
        ));
    }
    if matches!(code, 200 | 401 | 409) {
        None
    } else {
        Some(format!("{case}: HTTP {code}"))
    }
}

/// Number of non-empty lines in `tcpdump -r` output of `pcap` (read in `svc`), and the first of them.
fn count_packets(
    s: &Session,
    svc: &str,
    pcap: &str,
    filter: &str,
) -> Result<(usize, Option<String>)> {
    let out = s
        .compose
        .exec(svc, &["tcpdump", "-r", pcap, "-n", filter])?;
    if out.code != 0 {
        return Err(format!(
            "tcpdump -r exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(summarize(&out.stdout))
}

fn summarize(stdout: &str) -> (usize, Option<String>) {
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    (lines.len(), lines.first().map(|l| l.to_string()))
}

/// Name of the interface whose IPv4 address equals `addr` exactly, from `ip -o -4 addr show` output.
/// Lines look like `27: eth1    inet 10.232.0.2/24 brd ... scope global eth1`; a `@ifNN` suffix on
/// the name is stripped.
fn iface_with_addr(ip_o_4_addr_output: &str, addr: &str) -> Option<String> {
    for line in ip_o_4_addr_output.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[2] != "inet" {
            continue;
        }
        let ip = f[3].split('/').next().unwrap_or("");
        if ip == addr {
            let name = f[1].split('@').next().unwrap_or(f[1]);
            return Some(name.to_string());
        }
    }
    None
}

fn leak_problem(packets: usize, first: Option<&str>) -> Option<String> {
    if packets == 0 {
        None
    } else {
        Some(format!(
            "{packets} packets from tcp port 9091 entered wg0 (first: {})",
            first.unwrap_or("")
        ))
    }
}

fn server_leak_problem(label: &str, packets: usize, first: Option<&str>) -> Option<String> {
    if packets == 0 {
        None
    } else {
        Some(format!(
            "{packets} packets from tcp port 9091 seen by the fake VPN server on {label} (first: {})",
            first.unwrap_or("")
        ))
    }
}

fn verdict(problems: Vec<String>) -> Result<()> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_ok_codes_pass() {
        for code in ["200", "401", "409"] {
            assert_eq!(http_problem("up", 0, code, ""), None);
        }
    }

    #[test]
    fn http_no_status_names_exit_and_error() {
        let p = http_problem("down+10s", 28, "000", "curl: (28) timed out\n").unwrap();
        assert_eq!(
            p,
            "down+10s: no HTTP status from 10.231.0.10 (curl exit 28: curl: (28) timed out)"
        );
        let p = http_problem("up", 7, "000", "").unwrap();
        assert_eq!(p, "up: no HTTP status from 10.231.0.10 (curl exit 7)");
    }

    #[test]
    fn http_other_status_is_reported() {
        assert_eq!(
            http_problem("down+40s", 0, "503", "").unwrap(),
            "down+40s: HTTP 503"
        );
    }

    #[test]
    fn summarize_counts_nonempty_lines() {
        assert_eq!(summarize(""), (0, None));
        assert_eq!(summarize("a\n\nb\n"), (2, Some("a".to_string())));
    }

    #[test]
    fn leak_problem_only_when_packets_seen() {
        assert_eq!(leak_problem(0, None), None);
        assert_eq!(
            leak_problem(3, Some("12:00 IP 10.231.0.10.9091 > 10.232.0.10.5000")).unwrap(),
            "3 packets from tcp port 9091 entered wg0 (first: 12:00 IP 10.231.0.10.9091 > 10.232.0.10.5000)"
        );
    }

    const IP_OUT: &str = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever\n\
        26: wg0    inet 10.233.0.2/32 scope global wg0\\       valid_lft forever\n\
        27: eth1    inet 10.232.0.20/24 brd 10.232.0.255 scope global eth1\\       valid_lft forever\n\
        28: eth0@if29    inet 10.232.0.2/24 brd 10.232.0.255 scope global eth0@if29\\       valid_lft forever\n";

    #[test]
    fn iface_with_addr_matches_exact_address() {
        assert_eq!(
            iface_with_addr(IP_OUT, "10.232.0.2"),
            Some("eth0".to_string())
        );
        assert_eq!(
            iface_with_addr(IP_OUT, "10.232.0.20"),
            Some("eth1".to_string())
        );
    }

    #[test]
    fn iface_with_addr_strips_ifnn_suffix() {
        let out = "27: eth1@if27    inet 10.232.0.2/24 brd 10.232.0.255 scope global eth1\\       valid_lft forever\n";
        assert_eq!(iface_with_addr(out, "10.232.0.2"), Some("eth1".to_string()));
    }

    #[test]
    fn iface_with_addr_is_not_prefix_match() {
        let out = "27: eth1    inet 10.232.0.20/24 brd 10.232.0.255 scope global eth1\\       valid_lft forever\n";
        assert_eq!(iface_with_addr(out, "10.232.0.2"), None);
    }

    #[test]
    fn iface_with_addr_no_match_is_none() {
        assert_eq!(iface_with_addr(IP_OUT, "10.99.0.1"), None);
        assert_eq!(iface_with_addr("", "10.232.0.2"), None);
    }

    #[test]
    fn server_leak_problem_only_when_packets_seen() {
        assert_eq!(server_leak_problem("server wg0", 0, None), None);
        assert_eq!(
            server_leak_problem("server eth0", 2, Some("12:00 IP 10.231.0.10.9091 > 10.232.0.10.5000"))
                .unwrap(),
            "2 packets from tcp port 9091 seen by the fake VPN server on server eth0 (first: 12:00 IP 10.231.0.10.9091 > 10.232.0.10.5000)"
        );
    }

    #[test]
    fn verdict_joins_all_problems() {
        assert!(verdict(vec![]).is_ok());
        let e = verdict(vec!["a".into(), "b".into()]).unwrap_err();
        assert_eq!(e, "a; b");
    }
}
