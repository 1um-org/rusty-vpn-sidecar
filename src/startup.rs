//! Startup sequence: apply a drop-all kill-switch first, then read and parse
//! the config, apply the endpoint ruleset, bring up the tunnel, then set
//! addresses, routes, the reply rule and DNS. The order is fixed, and a failed
//! step stops the sequence. Nothing here removes the firewall.
//!
//! The reply rule and its table are independent of wg0: they survive the
//! steady-state loop, its re-establish, and wg0 being deleted at shutdown.

use crate::config::{parse, WgConfig};

/// The side-effecting steps of startup. `LinuxSteps` is the real one; tests
/// use a fake that records calls.
#[allow(async_fn_in_trait)]
pub trait Steps {
    async fn drop_all(&mut self) -> Result<(), String>;
    async fn read_config(&mut self) -> Result<String, String>;
    async fn firewall(&mut self, cfg: &WgConfig) -> Result<(), String>;
    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String>;
    async fn net_setup(&mut self, cfg: &WgConfig) -> Result<(), String>;
}

/// Logs `msg` and returns it, for use as an error value.
fn fail(log: &mut dyn FnMut(&str), msg: String) -> String {
    log(&msg);
    msg
}

/// Runs the startup sequence. Logs one line before each step and
/// "startup complete" at the end. On the first error, logs it and returns it.
/// The drop-all ruleset is applied before anything else, so a failure at any
/// later step leaves all traffic blocked.
pub async fn startup<S: Steps>(
    steps: &mut S,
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
    let cfg = match parse(&config_text) {
        Ok(cfg) => cfg,
        Err(e) => return Err(fail(log, format!("config: {e}"))),
    };

    log("apply firewall");
    if let Err(e) = steps.firewall(&cfg).await {
        return Err(fail(log, e));
    }

    log("tunnel up");
    if let Err(e) = steps.tunnel_up(&cfg).await {
        return Err(fail(log, e));
    }

    log("address, routes, reply rule, dns");
    if let Err(e) = steps.net_setup(&cfg).await {
        return Err(fail(log, e));
    }

    log("startup complete");
    Ok(cfg)
}

/// The real steps, driven over netlink and the kernel firewall API.
#[cfg(target_os = "linux")]
pub struct LinuxSteps {
    config_path: std::path::PathBuf,
    tunnel: crate::tunnel::KernelTunnel,
    next_hop: Option<std::net::Ipv4Addr>,
}

#[cfg(target_os = "linux")]
impl LinuxSteps {
    pub fn new(config_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            tunnel: crate::tunnel::KernelTunnel::new("wg0"),
            next_hop: None,
        }
    }

    /// The endpoint next hop (endpoint itself when on-link, else the gateway),
    /// saved by `net_setup`.
    pub fn next_hop(&self) -> Option<std::net::Ipv4Addr> {
        self.next_hop
    }
}

#[cfg(target_os = "linux")]
impl Steps for LinuxSteps {
    async fn drop_all(&mut self) -> Result<(), String> {
        crate::firewall::apply_drop_all().map_err(|e| e.to_string())
    }

    async fn read_config(&mut self) -> Result<String, String> {
        std::fs::read_to_string(&self.config_path)
            .map_err(|e| format!("read {}: {e}", self.config_path.display()))
    }

    async fn firewall(&mut self, cfg: &WgConfig) -> Result<(), String> {
        crate::firewall::apply(cfg.peer.endpoint).map_err(|e| e.to_string())
    }

    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String> {
        use crate::tunnel::Tunnel as _;
        self.tunnel.up(cfg).await.map_err(|e| e.to_string())
    }

    async fn net_setup(&mut self, cfg: &WgConfig) -> Result<(), String> {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::path::Path;

        let (conn, h, _) = rtnetlink::new_connection().map_err(|e| format!("netlink: {e}"))?;
        let task = tokio::spawn(conn);
        let result: Result<Ipv4Addr, String> = async {
            // The gateway must be read before the default route is replaced.
            let gw = crate::net::default_gateway_v4(&h)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "no IPv4 default gateway".to_string())?;
            let SocketAddr::V4(endpoint) = cfg.peer.endpoint else {
                return Err("endpoint must be IPv4".to_string());
            };
            let next_hop = crate::net::add_endpoint_route(&h, *endpoint.ip(), &gw)
                .await
                .map_err(|e| e.to_string())?;
            // Reply rule before set_default_route, so no reply from eth0 can
            // follow a wg0 default.
            let eth0_addrs = crate::net::ipv4_addresses(&h, gw.oif)
                .await
                .map_err(|e| e.to_string())?;
            let &(src, prefix) = eth0_addrs
                .iter()
                .find(|&&(a, p)| crate::net::on_link(gw.addr, &[(a, p)]))
                .or(eth0_addrs.first())
                .ok_or_else(|| "no IPv4 address on eth0".to_string())?;
            crate::net::add_reply_rule(
                &h,
                src,
                prefix,
                &gw,
                crate::net::REPLY_TABLE,
                crate::net::REPLY_RULE_PRIORITY,
            )
            .await
            .map_err(|e| e.to_string())?;
            crate::net::set_arp_base_reachable_ms(&h, "eth0", crate::net::ARP_BASE_REACHABLE_MS)
                .await
                .map_err(|e| e.to_string())?;
            crate::net::add_addresses(&h, "wg0", &cfg.interface.addresses)
                .await
                .map_err(|e| e.to_string())?;
            crate::net::set_default_route(&h, "wg0")
                .await
                .map_err(|e| e.to_string())?;
            crate::net::write_resolver(Path::new("/etc/resolv.conf"), &cfg.interface.dns)
                .map_err(|e| format!("resolv.conf: {e}"))?;
            Ok(next_hop)
        }
        .await;
        task.abort();
        self.next_hop = Some(result?);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn config_text() -> String {
        let pubk = format!("{}=", "A".repeat(43));
        [
            "[Interface]".to_string(),
            format!("PrivateKey = {PRIV}"),
            "Address = 10.0.0.2/32".to_string(),
            "[Peer]".to_string(),
            format!("PublicKey = {pubk}"),
            "Endpoint = 10.0.0.1:51820".to_string(),
            "AllowedIPs = 0.0.0.0/0".to_string(),
        ]
        .join("\n")
    }

    /// Records every step call; `fail` names the step that returns an error.
    /// `text` is what the `read` step returns.
    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
        text: String,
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

        fn step(&mut self, name: &'static str) -> Result<(), String> {
            self.calls.push(name);
            if self.fail == Some(name) {
                Err(format!("{name} failed"))
            } else {
                Ok(())
            }
        }
    }

    impl Steps for Fake {
        async fn drop_all(&mut self) -> Result<(), String> {
            self.step("drop_all")
        }
        async fn read_config(&mut self) -> Result<String, String> {
            self.step("read")?;
            Ok(self.text.clone())
        }
        async fn firewall(&mut self, _cfg: &WgConfig) -> Result<(), String> {
            self.step("firewall")
        }
        async fn tunnel_up(&mut self, _cfg: &WgConfig) -> Result<(), String> {
            self.step("tunnel")
        }
        async fn net_setup(&mut self, _cfg: &WgConfig) -> Result<(), String> {
            self.step("net")
        }
    }

    /// Runs startup and returns the result and every logged line.
    async fn run(steps: &mut Fake) -> (Result<WgConfig, String>, Vec<String>) {
        let mut logs = Vec::new();
        let mut log = |l: &str| logs.push(l.to_string());
        let res = startup(steps, &mut log).await;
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
            vec!["drop_all", "read", "firewall", "tunnel", "net"]
        );
        assert_eq!(
            logs,
            vec![
                "apply drop-all firewall",
                "read config",
                "parse config",
                "apply firewall",
                "tunnel up",
                "address, routes, reply rule, dns",
                "startup complete",
            ]
        );
    }

    #[tokio::test]
    async fn tunnel_failure_stops_before_net() {
        let mut steps = Fake::failing("tunnel");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "tunnel failed");
        assert_eq!(steps.calls, vec!["drop_all", "read", "firewall", "tunnel"]);
        assert_eq!(logs.last().map(String::as_str), Some("tunnel failed"));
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
}
