//! T10: see tests/harness/DESIGN.md section 5.
use crate::scenario::{self, Session};
use crate::{log, Result};
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

const BUDGET_BYTES: f64 = 15.0 * 1024.0 * 1024.0;

pub fn run() -> Result<()> {
    let s = scenario::setup_vpn("t10")?;
    let r = measure(&s);
    s.compose.down();
    r
}

fn measure(s: &Session) -> Result<()> {
    sleep(Duration::from_secs(30));
    let id = s.compose.container_id("vpn")?;
    let out = Command::new("docker")
        .args(["stats", "--no-stream", "--format", "{{.MemUsage}}", &id])
        .output()
        .map_err(|e| format!("docker stats: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker stats failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let bytes = parse_usage(&raw)?;
    let line = format!("vpn idle memory: {raw} ({bytes:.0} bytes)\n");
    write_footprint(&s.compose.run_dir.join("footprint.txt"), &line)?;
    eprint!("[harness] {line}");
    if bytes > BUDGET_BYTES {
        eprintln!("[harness] WARN: vpn idle memory {raw} is above the 15 MiB budget");
    }
    log("T10: footprint recorded");
    Ok(())
}

fn write_footprint(path: &Path, line: &str) -> Result<()> {
    std::fs::write(path, line).map_err(|e| format!("write {}: {e}", path.display()))
}

/// Parses the `MemUsage` field of `docker stats`, e.g. `3.2MiB / 1.9GiB`, into bytes.
fn parse_usage(raw: &str) -> Result<f64> {
    let used = raw.split('/').next().unwrap_or("").trim();
    let split = used
        .find(|c: char| c.is_ascii_alphabetic())
        .ok_or_else(|| format!("unparseable memory usage: {raw:?}"))?;
    let (num, unit) = used.split_at(split);
    let value: f64 = num
        .trim()
        .parse()
        .map_err(|_| format!("unparseable memory usage: {raw:?}"))?;
    let factor = match unit.trim() {
        "B" => 1.0,
        "kB" | "KB" => 1e3,
        "KiB" => 1024.0,
        "MB" => 1e6,
        "MiB" => 1024.0 * 1024.0,
        "GB" => 1e9,
        "GiB" => 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("unknown memory unit {other:?} in {raw:?}")),
    };
    Ok(value * factor)
}

#[cfg(test)]
mod tests {
    use super::parse_usage;

    #[test]
    fn parses_docker_stats_units() {
        assert_eq!(parse_usage("1KiB / 2GiB").unwrap(), 1024.0);
        assert_eq!(
            parse_usage("3.5MiB / 1.9GiB").unwrap(),
            3.5 * 1024.0 * 1024.0
        );
        assert!(parse_usage("garbage").is_err());
    }
}
