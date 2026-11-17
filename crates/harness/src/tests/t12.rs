//! T12: see tests/harness/DESIGN.md section 5.
//!
//! The capture is on the sidecar's wg0, not on the server side: the fake server's WireGuard drops
//! inner packets whose source (10.231.0.10) is outside the peer's AllowedIPs, so a server-side
//! capture would miss a reply routed into the tunnel.
use crate::scenario::{self, Session};
use crate::{log, Result};
use std::thread::sleep;
use std::time::Duration;

const WEB_UI_URL: &str = "http://10.231.0.10:9091/transmission/rpc";
const PCAP: &str = "/pcap/t12-wg0.pcap";
const LEAK_FILTER: &str = "tcp src port 9091";
const CONTROL_FILTER: &str = "tcp dst port 8080";

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t12")?;
    let r = check(&s);
    s.compose.down();
    r
}

fn check(s: &Session) -> Result<()> {
    start_wg0_capture(s)?;
    sleep(Duration::from_secs(2));
    // Positive control: this goes through the tunnel, so it must show up in the wg0 capture.
    if let Err(e) = scenario::probe_echo(s) {
        log(&format!("T12: control probe failed: {e}"));
    }

    let mut problems = Vec::new();
    problems.extend(web_ui_problem("up", s));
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

    match count_packets(s, LEAK_FILTER) {
        Ok((n, first)) => problems.extend(leak_problem(n, first.as_deref())),
        Err(e) => problems.push(format!("cannot read wg0 capture (port 9091): {e}")),
    }
    match count_packets(s, CONTROL_FILTER) {
        Ok((0, _)) => problems.push("capture saw no tunnel traffic (control)".to_string()),
        Ok(_) => {}
        Err(e) => problems.push(format!("cannot read wg0 capture (control): {e}")),
    }
    verdict(problems)
}

/// Starts `tcpdump` on wg0 in the background of `capture` (same network namespace as the sidecar).
/// Its stdio goes to /dev/null so that the exec returns while tcpdump keeps running.
fn start_wg0_capture(s: &Session) -> Result<()> {
    let cmd = format!("tcpdump -i wg0 -U -n -Z root -w {PCAP} >/dev/null 2>&1 &");
    let out = s.compose.exec("capture", &["sh", "-c", cmd.as_str()])?;
    if out.code != 0 {
        return Err(format!("start wg0 capture: exit {}: {}", out.code, out.stderr.trim()));
    }
    Ok(())
}

/// One GET from lan2-client (10.234.0.30); Some(problem) unless the status is 200, 401 or 409.
fn web_ui_problem(case: &str, s: &Session) -> Option<String> {
    let (exit, stdout, stderr) = match s.compose.exec(
        "lan2-client",
        &["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", WEB_UI_URL],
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
        return Some(format!("{case}: no HTTP status from 10.234.0.30 ({detail})"));
    }
    if matches!(code, 200 | 401 | 409) {
        None
    } else {
        Some(format!("{case}: HTTP {code}"))
    }
}

/// Number of non-empty lines in `tcpdump -r` output, and the first of them.
fn count_packets(s: &Session, filter: &str) -> Result<(usize, Option<String>)> {
    let out = s.compose.exec("capture", &["tcpdump", "-r", PCAP, "-n", filter])?;
    if out.code != 0 {
        return Err(format!("tcpdump -r exit {}: {}", out.code, out.stderr.trim()));
    }
    Ok(summarize(&out.stdout))
}

fn summarize(stdout: &str) -> (usize, Option<String>) {
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    (lines.len(), lines.first().map(|l| l.to_string()))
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
            "down+10s: no HTTP status from 10.234.0.30 (curl exit 28: curl: (28) timed out)"
        );
        let p = http_problem("up", 7, "000", "").unwrap();
        assert_eq!(p, "up: no HTTP status from 10.234.0.30 (curl exit 7)");
    }

    #[test]
    fn http_other_status_is_reported() {
        assert_eq!(http_problem("down+40s", 0, "503", "").unwrap(), "down+40s: HTTP 503");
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

    #[test]
    fn verdict_joins_all_problems() {
        assert!(verdict(vec![]).is_ok());
        let e = verdict(vec!["a".into(), "b".into()]).unwrap_err();
        assert_eq!(e, "a; b");
    }
}
