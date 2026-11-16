//! Startup sequence: parse the config, apply the kill-switch firewall, bring
//! up the tunnel, then set addresses, routes and DNS. The order is fixed, and
//! a failed step stops the sequence. Nothing here removes the firewall.

use crate::config::{parse, WgConfig};

/// The side-effecting steps of startup. `LinuxSteps` is the real one; tests
/// use a fake that records calls.
#[allow(async_fn_in_trait)]
pub trait Steps {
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
pub async fn startup<S: Steps>(
    steps: &mut S,
    config_text: &str,
    log: &mut dyn FnMut(&str),
) -> Result<WgConfig, String> {
    log("parse config");
    let cfg = match parse(config_text) {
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

    log("address, routes, dns");
    if let Err(e) = steps.net_setup(&cfg).await {
        return Err(fail(log, e));
    }

    log("startup complete");
    Ok(cfg)
}

/// The real steps, driven over netlink and the kernel firewall API.
#[cfg(target_os = "linux")]
pub struct LinuxSteps {
    tunnel: crate::tunnel::KernelTunnel,
}

#[cfg(target_os = "linux")]
impl LinuxSteps {
    pub fn new() -> Self {
        Self { tunnel: crate::tunnel::KernelTunnel::new("wg0") }
    }
}

#[cfg(target_os = "linux")]
impl Steps for LinuxSteps {
    async fn firewall(&mut self, cfg: &WgConfig) -> Result<(), String> {
        crate::firewall::apply(cfg.peer.endpoint).map_err(|e| e.to_string())
    }

    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String> {
        use crate::tunnel::Tunnel as _;
        self.tunnel.up(cfg).await.map_err(|e| e.to_string())
    }

    async fn net_setup(&mut self, cfg: &WgConfig) -> Result<(), String> {
        use std::net::SocketAddr;
        use std::path::Path;

        let (conn, h, _) = rtnetlink::new_connection().map_err(|e| format!("netlink: {e}"))?;
        let task = tokio::spawn(conn);
        let result = async {
            // The gateway must be read before the default route is replaced.
            let gw = crate::net::default_gateway_v4(&h)
                .await
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "no IPv4 default gateway".to_string())?;
            let SocketAddr::V4(endpoint) = cfg.peer.endpoint else {
                return Err("endpoint must be IPv4".to_string());
            };
            crate::net::add_endpoint_route(&h, *endpoint.ip(), &gw)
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
            Ok(())
        }
        .await;
        task.abort();
        result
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
    #[derive(Default)]
    struct Fake {
        calls: Vec<&'static str>,
        fail: Option<&'static str>,
    }

    impl Fake {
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
    async fn run(steps: &mut Fake, text: &str) -> (Result<WgConfig, String>, Vec<String>) {
        let mut logs = Vec::new();
        let mut log = |l: &str| logs.push(l.to_string());
        let res = startup(steps, text, &mut log).await;
        drop(log);
        (res, logs)
    }

    #[tokio::test]
    async fn success_runs_steps_in_order() {
        let mut steps = Fake::default();
        let (res, logs) = run(&mut steps, &config_text()).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(steps.calls, vec!["firewall", "tunnel", "net"]);
        assert_eq!(
            logs,
            vec![
                "parse config",
                "apply firewall",
                "tunnel up",
                "address, routes, dns",
                "startup complete",
            ]
        );
    }

    #[tokio::test]
    async fn tunnel_failure_stops_before_net() {
        let mut steps = Fake { fail: Some("tunnel"), ..Default::default() };
        let (res, logs) = run(&mut steps, &config_text()).await;
        assert_eq!(res.unwrap_err(), "tunnel failed");
        assert_eq!(steps.calls, vec!["firewall", "tunnel"]);
        assert_eq!(logs.last().map(String::as_str), Some("tunnel failed"));
        assert!(!logs.iter().any(|l| l == "startup complete"));
    }

    #[tokio::test]
    async fn bad_config_never_touches_firewall() {
        let mut steps = Fake::default();
        let (res, logs) = run(&mut steps, "[Interface]\nnonsense").await;
        assert!(res.is_err());
        assert!(steps.calls.is_empty());
        assert_eq!(logs.first().map(String::as_str), Some("parse config"));
    }
}
