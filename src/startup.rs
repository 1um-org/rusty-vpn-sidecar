//! Startup sequence: apply a drop-all kill-switch first, then read and parse
//! the config, validate environment and outer networking before replacing the
//! drop-all firewall, then apply endpoint rules, bring up the tunnel, and set
//! addresses, routes, the reply rule and DNS. Any failure after replacing
//! `drop_all` deletes any partial `wg0` and atomically restores `drop_all`.

use std::io::Read as _;
use std::path::Path;

use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", test))]
use crate::config::{parse, WgConfig};
#[cfg(any(target_os = "linux", test))]
use crate::env::SidecarEnv;

/// Maximum permitted size of `wg0.conf` (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 65_536;

/// Reads a WireGuard configuration file safely into a zeroized buffer.
/// Rejects symlinks, non-regular files (directories, FIFOs, sockets, devices),
/// and files larger than [`MAX_CONFIG_BYTES`].
pub fn read_config(path: &Path) -> Result<Zeroizing<String>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "read {}: config must be a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts
        .open(path)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    let f_meta = f
        .metadata()
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if !f_meta.file_type().is_file() {
        return Err(format!(
            "read {}: config must be a regular file",
            path.display()
        ));
    }
    if f_meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES as usize + 1));
    f.take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() > MAX_CONFIG_BYTES as usize {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            MAX_CONFIG_BYTES
        ));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|e| format!("read {}: invalid UTF-8: {e}", path.display()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

#[cfg(any(target_os = "linux", test))]
enum Backend<'a> {
    #[cfg(target_os = "linux")]
    Real(&'a mut LinuxSteps),
    #[cfg(test)]
    Fake(&'a mut tests::Fake),
}

#[cfg(any(target_os = "linux", test))]
impl Backend<'_> {
    async fn drop_all(&mut self) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.drop_all().await,
            #[cfg(test)]
            Backend::Fake(s) => s.step("drop_all"),
        }
    }

    async fn read_config(&mut self) -> Result<Zeroizing<String>, String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.read_config().await,
            #[cfg(test)]
            Backend::Fake(s) => {
                s.step("read")?;
                Ok(Zeroizing::new(s.text.clone()))
            }
        }
    }

    fn read_env(&mut self) -> Result<SidecarEnv, String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.read_env(),
            #[cfg(test)]
            Backend::Fake(s) => {
                s.step("env")?;
                SidecarEnv::from_lookup(|k| {
                    s.env_pairs
                        .iter()
                        .find(|(ek, _)| *ek == k)
                        .map(|(_, v)| (*v).to_string())
                })
                .map_err(|e| e.to_string())
            }
        }
    }

    async fn validate_net(&mut self, cfg: &WgConfig, env: &SidecarEnv) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.validate_net(cfg, env).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = cfg;
                s.validate_env = Some(env.clone());
                s.step("validate_net")
            }
        }
    }

    async fn firewall(&mut self, cfg: &WgConfig, env: &SidecarEnv) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.firewall(cfg, env).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = cfg;
                s.firewall_env = Some(env.clone());
                s.step("firewall")
            }
        }
    }

    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.tunnel_up(cfg).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = cfg;
                s.step("tunnel")
            }
        }
    }

    async fn net_setup(&mut self, cfg: &WgConfig) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.net_setup(cfg).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = cfg;
                s.step("net")
            }
        }
    }

    async fn tunnel_down(&mut self) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.tunnel_down().await,
            #[cfg(test)]
            Backend::Fake(s) => s.step("tunnel_down"),
        }
    }
}

/// Logs `msg` and returns it, for use as an error value.
#[cfg(any(target_os = "linux", test))]
fn fail(log: &mut dyn FnMut(&str), msg: String) -> String {
    log(&msg);
    msg
}

/// Runs the startup sequence. Logs one line before each step and
/// "startup complete" at the end. On the first error, logs it and returns it.
/// The drop-all ruleset is applied before anything else, and all config, ENV,
/// and outer-network checks run before `drop_all` is replaced. Any failure in
/// post-`drop_all` setup deletes partial `wg0` and restores `drop_all`.
#[cfg(target_os = "linux")]
pub async fn startup(steps: &mut LinuxSteps, log: &mut dyn FnMut(&str)) -> Result<WgConfig, String> {
    run_startup(Backend::Real(steps), log).await
}

#[cfg(any(target_os = "linux", test))]
async fn apply_and_setup(
    steps: &mut Backend<'_>,
    cfg: &WgConfig,
    env: &SidecarEnv,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    log("apply firewall");
    steps.firewall(cfg, env).await?;

    log("tunnel up");
    steps.tunnel_up(cfg).await?;

    log("address, routes, reply rule, dns");
    steps.net_setup(cfg).await?;

    Ok(())
}

#[cfg(any(target_os = "linux", test))]
async fn run_startup(
    mut steps: Backend<'_>,
    log: &mut dyn FnMut(&str),
) -> Result<WgConfig, String> {
    log("apply drop-all firewall");
    if let Err(e) = steps.drop_all().await {
        return Err(fail(log, e));
    }

    log("read config");
    let config_text = match steps.read_config().await {
        Ok(t) => t,
        Err(e) => return Err(fail(log, e)),
    };

    log("parse config");
    let parsed = parse(&config_text);
    drop(config_text);
    let cfg = match parsed {
        Ok(cfg) => cfg,
        Err(e) => return Err(fail(log, format!("config: {e}"))),
    };

    log("validate environment");
    let env = match steps.read_env() {
        Ok(env) => env,
        Err(e) => return Err(fail(log, format!("env: {e}"))),
    };

    log("validate network");
    if let Err(e) = steps.validate_net(&cfg, &env).await {
        return Err(fail(log, e));
    }

    match apply_and_setup(&mut steps, &cfg, &env, log).await {
        Ok(()) => {
            log("startup complete");
            Ok(cfg)
        }
        Err(e) => {
            log(&e);
            log("rollback: delete wg0 and restore drop-all firewall");
            if let Err(de) = steps.tunnel_down().await {
                log(&format!("rollback: wg0 delete failed: {de}"));
            }
            if let Err(fe) = steps.drop_all().await {
                log(&format!("rollback: restore drop-all failed: {fe}"));
            }
            Err(e)
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn validate_outer_iface_name(name: &str, context: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 15
        || name == "lo"
        || name == "wg0"
        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err(format!("{context} is invalid"));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_outer_addrs(addrs: &[(std::net::Ipv4Addr, u8)]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(crate::net::NetError::NoOuterAddresses.to_string());
    }
    for &(_, prefix) in addrs {
        if !(1..=32).contains(&prefix) {
            return Err(crate::net::NetError::InvalidPrefix(prefix).to_string());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct ValidatedOuter {
    gw: crate::net::Gateway,
    iface: String,
    addrs: Vec<(std::net::Ipv4Addr, u8)>,
}

/// The real steps, driven over netlink and the kernel firewall API.
#[cfg(target_os = "linux")]
pub struct LinuxSteps {
    config_path: std::path::PathBuf,
    tunnel: crate::tunnel::KernelTunnel,
    outer: Option<ValidatedOuter>,
    next_hop: Option<std::net::Ipv4Addr>,
}

#[cfg(target_os = "linux")]
impl LinuxSteps {
    pub fn new(config_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            tunnel: crate::tunnel::KernelTunnel::new("wg0"),
            outer: None,
            next_hop: None,
        }
    }

    /// The endpoint next hop (endpoint itself when on-link, else the gateway),
    /// saved by `net_setup`.
    pub fn next_hop(&self) -> Option<std::net::Ipv4Addr> {
        self.next_hop
    }

    /// The validated outer network interface name, saved by `validate_net`.
    pub fn outer_iface(&self) -> Option<&str> {
        self.outer.as_ref().map(|o| o.iface.as_str())
    }

    async fn drop_all(&mut self) -> Result<(), String> {
        crate::firewall::apply_drop_all().map_err(|e| e.to_string())
    }

    async fn read_config(&mut self) -> Result<Zeroizing<String>, String> {
        read_config(&self.config_path)
    }

    fn read_env(&mut self) -> Result<SidecarEnv, String> {
        SidecarEnv::from_env().map_err(|e| e.to_string())
    }

    async fn validate_net(&mut self, cfg: &WgConfig, env: &SidecarEnv) -> Result<(), String> {
        let std::net::SocketAddr::V4(_) = cfg.peer.endpoint else {
            return Err("endpoint must be IPv4".to_string());
        };
        let nl = crate::net::Nl::connect().map_err(|e| e.to_string())?;
        let h = nl.handle();
        let (iface, gw) = match env.outer_iface.as_deref() {
            Some(requested) => {
                validate_outer_iface_name(requested, "OUTER_IFACE")?;
                let idx = nl
                    .require_link_index(requested)
                    .await
                    .map_err(|e| e.to_string())?;
                let gw = crate::net::default_gateway_v4_on(h, Some(idx))
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| format!("no IPv4 default gateway on {requested}"))?;
                (requested.to_string(), gw)
            }
            None => {
                let gw = crate::net::default_gateway_v4(h)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "no IPv4 default gateway".to_string())?;
                let name = nl
                    .link_name_by_index(gw.oif)
                    .await
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "default gateway interface not found".to_string())?;
                validate_outer_iface_name(&name, "default gateway interface")?;
                (name, gw)
            }
        };
        let addrs = crate::net::ipv4_addresses(h, gw.oif)
            .await
            .map_err(|e| e.to_string())?;
        validate_outer_addrs(&addrs)?;
        self.outer = Some(ValidatedOuter { gw, iface, addrs });
        Ok(())
    }

    async fn firewall(&mut self, cfg: &WgConfig, env: &SidecarEnv) -> Result<(), String> {
        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        let std::net::SocketAddr::V4(endpoint) = cfg.peer.endpoint else {
            return Err("endpoint must be IPv4".to_string());
        };
        let fw_cfg = crate::firewall::RuntimeFirewallConfig {
            outer_iface: outer.iface.clone(),
            endpoint_ip: *endpoint.ip(),
            endpoint_port: endpoint.port(),
            wg_fwmark: crate::tunnel::kernel::WG_FWMARK,
            rpc_ports: env.rpc_ports.clone(),
            rpc_allow_cidrs: env.rpc_allow_cidrs.clone(),
            forwarded_port: None,
        };
        crate::firewall::apply_runtime(&fw_cfg).map_err(|e| e.to_string())
    }

    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String> {
        self.tunnel.up(cfg).await.map_err(|e| e.to_string())
    }

    async fn tunnel_down(&mut self) -> Result<(), String> {
        self.tunnel.down().await.map_err(|e| e.to_string())
    }

    async fn net_setup(&mut self, cfg: &WgConfig) -> Result<(), String> {
        use std::net::SocketAddr;

        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        let nl = crate::net::Nl::connect().map_err(|e| e.to_string())?;
        let h = nl.handle();
        let SocketAddr::V4(endpoint) = cfg.peer.endpoint else {
            return Err("endpoint must be IPv4".to_string());
        };
        let next_hop = crate::net::add_endpoint_route(h, *endpoint.ip(), &outer.gw)
            .await
            .map_err(|e| e.to_string())?;
        // Reply rules before apply_tunnel_routing, so no reply from any outer
        // interface address can match WG_TABLE (`wg0` / `blackhole`).
        crate::net::add_reply_rules(
            h,
            &outer.addrs,
            &outer.gw,
            crate::net::REPLY_TABLE,
            crate::net::REPLY_RULE_PRIORITY,
        )
        .await
        .map_err(|e| e.to_string())?;
        crate::net::set_arp_base_reachable_ms(h, &outer.iface, crate::net::ARP_BASE_REACHABLE_MS)
            .await
            .map_err(|e| e.to_string())?;
        crate::net::add_addresses(h, "wg0", &cfg.interface.addresses)
            .await
            .map_err(|e| e.to_string())?;
        crate::net::apply_tunnel_routing(h, "wg0", crate::tunnel::kernel::WG_FWMARK)
            .await
            .map_err(|e| e.to_string())?;
        crate::net::write_resolver(Path::new("/etc/resolv.conf"), &cfg.interface.dns)
            .map_err(|e| format!("resolv.conf: {e}"))?;
        self.next_hop = Some(next_hop);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const PUB: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";

    fn config_text() -> String {
        [
            "[Interface]".to_string(),
            format!("PrivateKey = {PRIV}"),
            "Address = 10.0.0.2/32".to_string(),
            "DNS = 10.0.0.10".to_string(),
            "[Peer]".to_string(),
            format!("PublicKey = {PUB}"),
            "Endpoint = 10.0.0.1:51820".to_string(),
            "AllowedIPs = 0.0.0.0/0".to_string(),
        ]
        .join("\n")
    }

    /// Records every step call; `fail` names the step that returns an error.
    /// `text` is what the `read` step returns.
    #[derive(Default)]
    pub(super) struct Fake {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        pub(super) text: String,
        pub(super) env_pairs: Vec<(&'static str, &'static str)>,
        pub(super) validate_env: Option<SidecarEnv>,
        pub(super) firewall_env: Option<SidecarEnv>,
    }

    impl Fake {
        fn good() -> Self {
            Fake {
                text: config_text(),
                ..Default::default()
            }
        }

        fn failing(step: &'static str) -> Self {
            Fake {
                fail: Some(step),
                ..Fake::good()
            }
        }

        pub(super) fn step(&mut self, name: &'static str) -> Result<(), String> {
            self.calls.push(name);
            if self.fail == Some(name) {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        }
    }

    /// Runs startup and returns the result and every logged line.
    async fn run(steps: &mut Fake) -> (Result<WgConfig, String>, Vec<String>) {
        let mut logs = Vec::new();
        let mut log = |l: &str| logs.push(l.to_string());
        let res = run_startup(Backend::Fake(steps), &mut log).await;
        drop(log);
        (res, logs)
    }

    #[tokio::test]
    async fn success_runs_steps_in_order() {
        let mut steps = Fake::good();
        let (res, logs) = run(&mut steps).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(
            steps.calls,
            vec![
                "drop_all",
                "read",
                "env",
                "validate_net",
                "firewall",
                "tunnel",
                "net",
            ]
        );
        assert_eq!(
            logs,
            vec![
                "apply drop-all firewall",
                "read config",
                "parse config",
                "validate environment",
                "validate network",
                "apply firewall",
                "tunnel up",
                "address, routes, reply rule, dns",
                "startup complete",
            ]
        );
        assert_eq!(steps.validate_env, Some(SidecarEnv::default()));
        assert_eq!(steps.firewall_env, Some(SidecarEnv::default()));
    }

    #[tokio::test]
    async fn custom_env_propagates_to_validate_net_and_firewall() {
        let mut steps = Fake {
            env_pairs: vec![
                ("RPC_PORTS", "9091,8080"),
                ("RPC_ALLOW_CIDR", "192.168.50.0/24"),
                ("OUTER_IFACE", "ens5"),
            ],
            ..Fake::good()
        };
        let (res, _logs) = run(&mut steps).await;
        assert!(res.is_ok(), "{res:?}");
        let expected = SidecarEnv {
            rpc_ports: vec![9091, 8080],
            rpc_allow_cidrs: vec![crate::env::Ipv4Cidr {
                addr: std::net::Ipv4Addr::new(192, 168, 50, 0),
                prefix: 24,
            }],
            outer_iface: Some("ens5".to_string()),
        };
        assert_eq!(steps.validate_env.as_ref(), Some(&expected));
        assert_eq!(steps.firewall_env.as_ref(), Some(&expected));
    }

    #[tokio::test]
    async fn firewall_failure_rolls_back_wg0_and_restores_drop_all() {
        let mut steps = Fake::failing("firewall");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "firewall failed");
        assert_eq!(
            steps.calls,
            vec![
                "drop_all",
                "read",
                "env",
                "validate_net",
                "firewall",
                "tunnel_down",
                "drop_all",
            ]
        );
        assert!(logs.iter().any(|l| l.contains("rollback")));
        assert!(!logs.iter().any(|l| l == "startup complete"));
    }

    #[test]
    fn validate_outer_iface_and_addrs_reject_invalid_inputs() {
        for bad in ["", "lo", "wg0", "too_long_iface_name", "en/0", "en 0"] {
            assert!(validate_outer_iface_name(bad, "OUTER_IFACE").is_err(), "{bad}");
        }
        for good in ["ens5", "enp1s0", "wan0"] {
            assert!(validate_outer_iface_name(good, "OUTER_IFACE").is_ok(), "{good}");
        }

        assert!(validate_outer_addrs(&[]).is_err());
        assert!(validate_outer_addrs(&[(std::net::Ipv4Addr::new(10, 0, 0, 2), 0)]).is_err());
        assert!(validate_outer_addrs(&[
            (std::net::Ipv4Addr::new(10, 0, 0, 2), 24),
            (std::net::Ipv4Addr::new(10, 0, 0, 3), 33),
        ])
        .is_err());
        assert!(validate_outer_addrs(&[
            (std::net::Ipv4Addr::new(10, 0, 0, 2), 24),
            (std::net::Ipv4Addr::new(10, 0, 0, 3), 32),
        ])
        .is_ok());
    }

    #[tokio::test]
    async fn simulated_missing_wg_module_rolls_back_wg0_and_restores_drop_all() {
        let mut steps = Fake::failing("tunnel");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "tunnel failed");
        assert_eq!(
            steps.calls,
            vec![
                "drop_all",
                "read",
                "env",
                "validate_net",
                "firewall",
                "tunnel",
                "tunnel_down",
                "drop_all",
            ]
        );
        assert!(!logs.iter().any(|l| l == "startup complete"));
        assert!(logs.iter().any(|l| l.contains("rollback")));
    }

    #[tokio::test]
    async fn partial_startup_net_failure_rolls_back_wg0_and_restores_drop_all() {
        let mut steps = Fake::failing("net");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "net failed");
        assert_eq!(
            steps.calls,
            vec![
                "drop_all",
                "read",
                "env",
                "validate_net",
                "firewall",
                "tunnel",
                "net",
                "tunnel_down",
                "drop_all",
            ]
        );
        assert!(logs.iter().any(|l| l.contains("rollback")));
        assert!(!logs.iter().any(|l| l == "startup complete"));
    }

    #[tokio::test]
    async fn bad_config_stops_after_read_and_never_applies_endpoint_rules() {
        let mut steps = Fake {
            text: "[Interface]\nnonsense".into(),
            ..Default::default()
        };
        let (res, logs) = run(&mut steps).await;
        assert!(res.is_err());
        assert_eq!(steps.calls, vec!["drop_all", "read"]);
        assert_eq!(
            logs.first().map(String::as_str),
            Some("apply drop-all firewall")
        );
    }

    #[tokio::test]
    async fn invalid_env_stops_before_firewall_and_keeps_drop_all() {
        let mut steps = Fake {
            env_pairs: vec![("RPC_ALLOW_CIDR", "not-a-cidr")],
            ..Fake::good()
        };
        let (res, _logs) = run(&mut steps).await;
        assert!(res.is_err());
        assert_eq!(steps.calls, vec!["drop_all", "read", "env"]);
    }

    #[tokio::test]
    async fn validate_net_failure_stops_before_firewall_and_keeps_drop_all() {
        let mut steps = Fake::failing("validate_net");
        let (res, _logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "validate_net failed");
        assert_eq!(steps.calls, vec!["drop_all", "read", "env", "validate_net"]);
    }

    #[tokio::test]
    async fn unreadable_config_runs_drop_all_then_errors() {
        let mut steps = Fake::failing("read");
        let (res, _logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "read failed");
        assert_eq!(steps.calls, vec!["drop_all", "read"]);
    }

    #[tokio::test]
    async fn drop_all_failure_stops_everything() {
        let mut steps = Fake::failing("drop_all");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "drop_all failed");
        assert_eq!(steps.calls, vec!["drop_all"]);
        assert_eq!(logs.last().map(String::as_str), Some("drop_all failed"));
    }

    fn tmp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("startup-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn read_config_accepts_regular_file() {
        let dir = tmp_dir("regular");
        let p = dir.join("wg0.conf");
        std::fs::write(&p, config_text()).unwrap();
        let text = read_config(&p).expect("regular config should read");
        assert!(text.contains("[Interface]"));
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_config_rejects_symlink() {
        let dir = tmp_dir("symlink");
        let target = dir.join("real.conf");
        let link = dir.join("wg0.conf");
        std::fs::remove_file(&link).ok();
        std::fs::write(&target, config_text()).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_config(&link).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
        std::fs::remove_file(&link).ok();
        std::fs::remove_file(&target).ok();
    }

    #[test]
    fn read_config_rejects_oversized_file() {
        let dir = tmp_dir("oversized");
        let p = dir.join("wg0.conf");
        let big = vec![b'a'; (MAX_CONFIG_BYTES as usize) + 1];
        std::fs::write(&p, big).unwrap();
        let err = read_config(&p).unwrap_err();
        assert!(err.contains("limit"), "{err}");
        std::fs::remove_file(&p).ok();
    }

    #[test]
    fn read_config_rejects_directory() {
        let dir = tmp_dir("dir");
        let err = read_config(&dir).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
    }
}
