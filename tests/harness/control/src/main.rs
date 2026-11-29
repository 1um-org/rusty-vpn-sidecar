// Leaky control for the harness: brings WireGuard up with iproute2/wireguard-tools
// and, when the tunnel dies, falls back to the plain default route on eth0 on purpose.
// Test-only. Never used in the product image.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONF_PATH: &str = "/config/wg0.conf";
const WG_TMP_PATH: &str = "/run/vpn/wg.conf";
const RESOLV_PATH: &str = "/etc/resolv.conf";
const IFACE: &str = "wg0";

struct Conf {
    private_key: String,
    address: String,
    dns: String,
    public_key: String,
    endpoint: String,
    allowed_ips: String,
    keepalive: Option<String>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("health") {
        std::process::exit(if health() { 0 } else { 1 });
    }

    let conf = match load_conf() {
        Ok(c) => c,
        Err(e) => {
            println!("[control] config error: {e}");
            std::process::exit(1);
        }
    };
    let gw = match default_gateway() {
        Ok(g) => g,
        Err(e) => {
            println!("[control] cannot find default gateway: {e}");
            std::process::exit(1);
        }
    };
    println!("[control] captured default gateway {gw}");

    bring_up_until_ok(&conf, &gw);

    let dns_ip = first_nameserver(&conf.dns);
    let mut failures = 0u32;
    loop {
        sleep(Duration::from_secs(2));
        if sh("ping", &["-c1", "-W1", &dns_ip]).is_ok() {
            failures = 0;
            continue;
        }
        failures += 1;
        println!("[control] ping {dns_ip} failed ({failures}/3)");
        if failures < 3 {
            continue;
        }
        let _ = step("ip link del wg0", "ip", &["link", "del", IFACE]);
        let _ = step(
            "ip route replace default via <gw>",
            "ip",
            &["route", "replace", "default", "via", &gw],
        );
        println!("LEAKY: tunnel down, default route back on eth0");
        sleep(Duration::from_secs(10));
        bring_up_until_ok(&conf, &gw);
        failures = 0;
    }
}

fn bring_up_until_ok(conf: &Conf, gw: &str) {
    loop {
        match bring_up(conf, gw) {
            Ok(()) => return,
            Err(e) => {
                println!("[control] bring-up failed: {e}; retrying in 10s");
                sleep(Duration::from_secs(10));
            }
        }
    }
}

fn bring_up(conf: &Conf, gw: &str) -> Result<(), String> {
    // Best-effort cleanup of a wg0 left over from a previous attempt.
    let _ = sh("ip", &["link", "del", IFACE]);
    step(
        "ip link add wg0 type wireguard",
        "ip",
        &["link", "add", IFACE, "type", "wireguard"],
    )?;
    write_wg_conf(conf)?;
    println!("[control] wrote {WG_TMP_PATH}");
    let setconf = step(
        "wg setconf wg0 /run/vpn/wg.conf",
        "wg",
        &["setconf", IFACE, WG_TMP_PATH],
    );
    let _ = std::fs::remove_file(WG_TMP_PATH);
    setconf?;
    step(
        "ip address add <Address> dev wg0",
        "ip",
        &["address", "add", &conf.address, "dev", IFACE],
    )?;
    step("ip link set wg0 up", "ip", &["link", "set", IFACE, "up"])?;
    let ep_route = format!("{}/32", endpoint_ip(&conf.endpoint));
    step(
        "ip route replace <endpoint>/32 via <gw>",
        "ip",
        &["route", "replace", &ep_route, "via", gw],
    )?;
    step(
        "ip route replace default dev wg0",
        "ip",
        &["route", "replace", "default", "dev", IFACE],
    )?;
    write_resolv(&conf.dns)?;
    println!("[control] wrote {RESOLV_PATH} with nameserver {}", conf.dns);
    println!("[control] tunnel up");
    Ok(())
}

/// Runs a command, logs the step as ok or FAILED, and returns the result.
fn step(desc: &str, prog: &str, args: &[&str]) -> Result<String, String> {
    let r = sh(prog, args);
    match &r {
        Ok(_) => println!("[control] ok: {desc}"),
        Err(e) => println!("[control] FAILED: {desc}: {e}"),
    }
    r
}

fn sh(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{prog} {} exited {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn write_wg_conf(conf: &Conf) -> Result<(), String> {
    let mut s = String::new();
    s.push_str("[Interface]\n");
    s.push_str(&format!("PrivateKey = {}\n", conf.private_key));
    s.push_str("\n[Peer]\n");
    s.push_str(&format!("PublicKey = {}\n", conf.public_key));
    s.push_str(&format!("Endpoint = {}\n", conf.endpoint));
    s.push_str(&format!("AllowedIPs = {}\n", conf.allowed_ips));
    if let Some(k) = &conf.keepalive {
        s.push_str(&format!("PersistentKeepalive = {k}\n"));
    }
    if let Some(parent) = Path::new(WG_TMP_PATH).parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true).mode(0o600);
    let mut f = opts
        .open(WG_TMP_PATH)
        .map_err(|e| format!("open {WG_TMP_PATH}: {e}"))?;
    std::fs::set_permissions(WG_TMP_PATH, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod {WG_TMP_PATH}: {e}"))?;
    f.write_all(s.as_bytes())
        .map_err(|e| format!("write {WG_TMP_PATH}: {e}"))
}

fn write_resolv(dns: &str) -> Result<(), String> {
    // Open with truncate, no rename: resolv.conf may be a bind mount.
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(RESOLV_PATH)
        .map_err(|e| format!("open {RESOLV_PATH}: {e}"))?;
    let mut body = String::new();
    for ns in dns.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        body.push_str(&format!("nameserver {ns}\n"));
    }
    f.write_all(body.as_bytes())
        .map_err(|e| format!("write {RESOLV_PATH}: {e}"))
}

fn first_nameserver(dns: &str) -> String {
    dns.split(',').next().unwrap_or("").trim().to_string()
}

fn endpoint_ip(endpoint: &str) -> String {
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("").to_string();
    }
    match endpoint.rsplit_once(':') {
        Some((host, _port)) => host.to_string(),
        None => endpoint.to_string(),
    }
}

fn default_gateway() -> Result<String, String> {
    let out = sh("ip", &["route", "show", "default"])?;
    let line = out.lines().next().ok_or("no default route")?;
    let mut it = line.split_whitespace();
    while let Some(tok) = it.next() {
        if tok == "via" {
            return it
                .next()
                .map(str::to_string)
                .ok_or_else(|| "via without address".to_string());
        }
    }
    Err(format!("no 'via' in default route: {line}"))
}

fn load_conf() -> Result<Conf, String> {
    let text = std::fs::read_to_string(CONF_PATH).map_err(|e| format!("read {CONF_PATH}: {e}"))?;
    let mut section = String::new();
    let mut kv: Vec<(String, String, String)> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            kv.push((
                section.clone(),
                k.trim().to_ascii_lowercase(),
                v.trim().to_string(),
            ));
        }
    }
    let get = |sec: &str, key: &str| -> Option<String> {
        kv.iter()
            .find(|(s, k, _)| s == sec && k == key)
            .map(|(_, _, v)| v.clone())
    };
    let req = |sec: &str, key: &str| get(sec, key).ok_or(format!("missing {sec}.{key}"));
    Ok(Conf {
        private_key: req("interface", "privatekey")?,
        address: req("interface", "address")?,
        dns: req("interface", "dns")?,
        public_key: req("peer", "publickey")?,
        endpoint: req("peer", "endpoint")?,
        allowed_ips: req("peer", "allowedips")?,
        keepalive: get("peer", "persistentkeepalive"),
    })
}

/// Exit-0 condition: a WireGuard handshake exists and is under 180 s old.
fn health() -> bool {
    let out = match sh("wg", &["show", IFACE, "latest-handshakes"]) {
        Ok(o) => o,
        Err(_) => return false,
    };
    let now = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs(),
        Err(_) => return false,
    };
    out.lines().any(|line| {
        line.split_whitespace()
            .last()
            .and_then(|ts| ts.parse::<u64>().ok())
            .map(|ts| ts > 0 && now.saturating_sub(ts) < 180)
            .unwrap_or(false)
    })
}
