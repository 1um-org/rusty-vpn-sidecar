//! Startup sequence: apply a drop-all kill-switch first, then validate
//! environment (`static` or `pia` mode), config / CA cert, and outer
//! networking before replacing `drop_all`. In `static` mode, applies runtime
//! firewall, brings up `wg0`, and configures routing/DNS. In `pia` mode,
//! applies bootstrap HTTPS firewall, registers an ephemeral WG key, configures
//! `wg0` + routing/DNS under bootstrap isolation, and atomically switches to
//! runtime firewall. Any post-`drop_all` error deletes partial `wg0` and
//! restores `drop_all`.

use std::io::Read as _;
use std::path::Path;

use zeroize::Zeroizing;

#[cfg(any(target_os = "linux", test))]
use rustls_pki_types::TrustAnchor;

#[cfg(any(target_os = "linux", test))]
use crate::config::{parse, WgConfig};
#[cfg(any(target_os = "linux", test))]
use crate::env::{ResolvedEnv, SidecarEnv, VpnMode};
#[cfg(any(target_os = "linux", test))]
use crate::pia::config::{PiaAuth, PiaEnv, PiaServerSource, PiaServers, RedactedString};
use crate::pia::outer::OuterResult;
#[cfg(any(target_os = "linux", test))]
use crate::pia::PiaRegistration;

/// Maximum permitted size of `wg0.conf` or `PIA_CA_CERT` PEM files (64 KiB).
pub const MAX_CONFIG_BYTES: u64 = 65_536;

/// Reads a regular file safely into a zeroized byte buffer up to `max_bytes`.
/// Rejects symlinks, non-regular files (directories, FIFOs, sockets, devices),
/// and files larger than `max_bytes`.
pub fn read_bounded_file(
    path: &Path,
    max_bytes: u64,
    kind: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let meta =
        std::fs::symlink_metadata(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "read {}: {kind} must be a regular file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            max_bytes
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
            "read {}: {kind} must be a regular file",
            path.display()
        ));
    }
    if f_meta.len() > max_bytes {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            max_bytes
        ));
    }

    let mut raw = Zeroizing::new(Vec::with_capacity(max_bytes as usize + 1));
    f.take(max_bytes + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if raw.len() > max_bytes as usize {
        return Err(format!(
            "read {}: exceeds {} byte limit",
            path.display(),
            max_bytes
        ));
    }
    Ok(raw)
}

/// Reads a WireGuard configuration file safely into a zeroized UTF-8 string.
pub fn read_config(path: &Path) -> Result<Zeroizing<String>, String> {
    let raw = read_bounded_file(path, MAX_CONFIG_BYTES, "config")?;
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

    fn read_env(&mut self) -> Result<(ResolvedEnv, Option<TrustAnchor<'static>>), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.read_env(),
            #[cfg(test)]
            Backend::Fake(s) => s.read_env(),
        }
    }

    async fn read_config(&mut self, path: &Path) -> Result<Zeroizing<String>, String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.read_config(path).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                s.read_path = Some(path.to_path_buf());
                s.step("read")?;
                Ok(Zeroizing::new(s.text.clone()))
            }
        }
    }

    async fn validate_net(&mut self, env: &SidecarEnv) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.validate_net(env).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                s.validate_env = Some(env.clone());
                s.step("validate_net")
            }
        }
    }

    async fn outer_bootstrap(&mut self, pia: &PiaEnv) -> Result<OuterResult, String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.outer_bootstrap(pia).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                s.step("outer_bootstrap")?;
                Ok(OuterResult {
                    servers: matches!(pia.servers, PiaServerSource::Region(_))
                        .then(tests::region_servers),
                    token: matches!(pia.auth, PiaAuth::UserPass { .. })
                        .then(|| RedactedString::new("fake-outer-tok".into())),
                })
            }
        }
    }

    async fn bootstrap_fw(&mut self, pia: &PiaEnv, servers: &PiaServers) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.bootstrap_fw(pia, servers).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                s.bootstrap_targets = Some(crate::pia::bootstrap_targets(pia, servers));
                s.step("bootstrap_fw")
            }
        }
    }

    async fn pia_register(
        &mut self,
        pia: &PiaEnv,
        servers: &PiaServers,
        anchor: &TrustAnchor<'static>,
        token: &RedactedString,
    ) -> Result<PiaRegistration, String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.pia_register(pia, servers, anchor, token).await,
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = (pia, servers, anchor);
                s.register_token = Some(token.as_str().to_owned());
                s.step("pia_register")?;
                let cfg = parse(&s.text).map_err(|e| format!("fake pia config: {e}"))?;
                Ok(PiaRegistration {
                    wg_config: cfg,
                    server_vip: std::net::Ipv4Addr::new(10, 0, 0, 1),
                    token: crate::pia::config::RedactedString::new("fake-tok".into()),
                })
            }
        }
    }

    async fn runtime_fw(
        &mut self,
        cfg: &WgConfig,
        env: &SidecarEnv,
        step_name: &'static str,
    ) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => {
                let _ = step_name;
                s.firewall(cfg, env).await
            }
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = cfg;
                s.firewall_env = Some(env.clone());
                s.step(step_name)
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

    async fn clear_tunnel_routing(&mut self) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.clear_tunnel_routing().await,
            #[cfg(test)]
            Backend::Fake(s) => s.step("clear_tunnel_routing"),
        }
    }

    fn save_pf_context(
        &mut self,
        pia: &PiaEnv,
        servers: &PiaServers,
        anchor: &TrustAnchor<'static>,
        reg: &PiaRegistration,
        cfg: &WgConfig,
        env: &SidecarEnv,
    ) -> Result<(), String> {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => s.save_pf_context(pia, servers, anchor, reg, cfg, env),
            #[cfg(test)]
            Backend::Fake(s) => {
                let _ = (servers, anchor, reg, cfg, env);
                s.pf_enabled = Some(pia.pf_enabled);
                Ok(())
            }
        }
    }

    fn clear_pf_context(&mut self) {
        match self {
            #[cfg(target_os = "linux")]
            Backend::Real(s) => {
                s.pf_config = None;
                s.port_file = None;
            }
            #[cfg(test)]
            Backend::Fake(s) => {
                s.pf_enabled = None;
            }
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
/// The drop-all ruleset is applied before anything else, and all ENV, config,
/// CA cert, and outer-network checks run before `drop_all` is replaced. Any
/// failure in post-`drop_all` setup deletes partial `wg0` and restores `drop_all`.
#[cfg(target_os = "linux")]
pub async fn startup(
    steps: &mut LinuxSteps,
    log: &mut dyn FnMut(&str),
) -> Result<WgConfig, String> {
    run_startup(Backend::Real(steps), log).await
}

#[cfg(any(target_os = "linux", test))]
async fn apply_static(
    steps: &mut Backend<'_>,
    cfg: &WgConfig,
    env: &SidecarEnv,
    log: &mut dyn FnMut(&str),
) -> Result<(), String> {
    log("apply firewall");
    steps.runtime_fw(cfg, env, "firewall").await?;

    log("tunnel up");
    steps.tunnel_up(cfg).await?;

    log("address, routes, reply rule, dns");
    steps.net_setup(cfg).await?;

    Ok(())
}

/// The WireGuard server and the token: pinned / `PIA_TOKEN`, or fetched by
/// the outer bootstrap (`PIA_REGION`, `PIA_USER`/`PIA_PASS`).
#[cfg(any(target_os = "linux", test))]
async fn resolve_servers_and_token(
    steps: &mut Backend<'_>,
    pia: &PiaEnv,
    log: &mut dyn FnMut(&str),
) -> Result<(PiaServers, RedactedString), String> {
    let mut outer = match (&pia.servers, &pia.auth) {
        (PiaServerSource::Pinned(_), PiaAuth::Token(_)) => OuterResult::default(),
        (PiaServerSource::Region(_) | PiaServerSource::Pinned(_), _) => {
            log("outer bootstrap (PIA server list / token)");
            steps.outer_bootstrap(pia).await?
        }
    };
    let servers = match &pia.servers {
        PiaServerSource::Pinned(servers) => servers.clone(),
        PiaServerSource::Region(src) => {
            let servers = outer
                .servers
                .take()
                .ok_or_else(|| "outer bootstrap returned no region servers".to_string())?;
            log(&format!(
                "PIA region {}: endpoint selected",
                src.region.as_str()
            ));
            servers
        }
    };
    let token = match &pia.auth {
        PiaAuth::Token(tok) => tok.clone(),
        PiaAuth::UserPass { .. } => {
            let tok = outer
                .token
                .take()
                .ok_or_else(|| "outer bootstrap returned no token".to_string())?;
            log("PIA token acquired");
            tok
        }
    };
    Ok((servers, token))
}

#[cfg(any(target_os = "linux", test))]
async fn apply_pia(
    steps: &mut Backend<'_>,
    pia: &PiaEnv,
    anchor: &TrustAnchor<'static>,
    env: &SidecarEnv,
    log: &mut dyn FnMut(&str),
) -> Result<WgConfig, String> {
    log("delete stale wg0");
    steps.tunnel_down().await?;

    log("clear stale tunnel routing");
    steps.clear_tunnel_routing().await?;

    let (servers, token) = resolve_servers_and_token(steps, pia, log).await?;

    log("apply bootstrap firewall");
    steps.bootstrap_fw(pia, &servers).await?;

    log("register PIA WireGuard key");
    let reg = steps.pia_register(pia, &servers, anchor, &token).await?;
    let cfg = reg.wg_config.clone();

    log("tunnel up");
    steps.tunnel_up(&cfg).await?;

    log("address, routes, reply rule, dns");
    steps.net_setup(&cfg).await?;

    log("apply firewall");
    steps.runtime_fw(&cfg, env, "runtime_fw").await?;

    steps.save_pf_context(pia, &servers, anchor, &reg, &cfg, env)?;

    Ok(cfg)
}

#[cfg(any(target_os = "linux", test))]
async fn rollback_and_fail(
    steps: &mut Backend<'_>,
    log: &mut dyn FnMut(&str),
    err: String,
) -> Result<WgConfig, String> {
    steps.clear_pf_context();
    log(&err);
    log("rollback: delete wg0 and restore drop-all firewall");
    if let Err(de) = steps.tunnel_down().await {
        log(&format!("rollback: wg0 delete failed: {de}"));
    }
    if let Err(fe) = steps.drop_all().await {
        log(&format!("rollback: restore drop-all failed: {fe}"));
    }
    Err(err)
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

    log("validate environment");
    let (resolved, pia_anchor) = match steps.read_env() {
        Ok(v) => v,
        Err(e) => return Err(fail(log, format!("env: {e}"))),
    };
    let env = resolved.sidecar;

    match resolved.mode {
        VpnMode::Static { wg_config_path } => {
            log("read config");
            let config_text = match steps.read_config(&wg_config_path).await {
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
            if !cfg.peer.endpoint.is_ipv4() {
                return Err(fail(log, "endpoint must be IPv4".to_string()));
            }

            log("validate network");
            if let Err(e) = steps.validate_net(&env).await {
                return Err(fail(log, e));
            }

            match apply_static(&mut steps, &cfg, &env, log).await {
                Ok(()) => {
                    log("startup complete");
                    Ok(cfg)
                }
                Err(e) => rollback_and_fail(&mut steps, log, e).await,
            }
        }
        VpnMode::Pia(pia) => {
            let Some(anchor) = pia_anchor else {
                return Err(fail(log, "missing PIA CA anchor".to_string()));
            };

            log("validate network");
            if let Err(e) = steps.validate_net(&env).await {
                return Err(fail(log, e));
            }

            match apply_pia(&mut steps, &pia, &anchor, &env, log).await {
                Ok(cfg) => {
                    log("startup complete");
                    Ok(cfg)
                }
                Err(e) => rollback_and_fail(&mut steps, log, e).await,
            }
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn validate_outer_iface_name(name: &str, context: &str) -> Result<(), String> {
    crate::env::validate_outer_iface_name(name).map_err(|_| format!("{context} is invalid"))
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

/// The real steps, driven over netlink, the kernel firewall API, and PIA TLS.
#[cfg(target_os = "linux")]
pub struct LinuxSteps {
    config_path: std::path::PathBuf,
    tunnel: crate::tunnel::KernelTunnel,
    outer: Option<ValidatedOuter>,
    next_hop: Option<std::net::Ipv4Addr>,
    pf_config: Option<crate::pia::pf::PfConfig>,
    port_file: Option<std::path::PathBuf>,
    server_id: crate::run::ServerId,
}

#[cfg(target_os = "linux")]
impl LinuxSteps {
    /// Creates `LinuxSteps` using `config_path` as the fallback static config
    /// path when `WG_CONFIG_PATH` is unset.
    pub fn new(config_path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            tunnel: crate::tunnel::KernelTunnel::new("wg0"),
            outer: None,
            next_hop: None,
            pf_config: None,
            port_file: None,
            server_id: crate::run::ServerId::static_mode(),
        }
    }

    /// Creates `LinuxSteps` configured from environment variables, defaulting
    /// static config path to `/config/wg0.conf`.
    pub fn from_env() -> Self {
        Self::new(crate::env::DEFAULT_WG_CONFIG_PATH)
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

    /// Takes the PIA port-forwarding configuration if PIA mode ran with
    /// `PIA_PF_ENABLED=true`.
    pub fn take_pf_config(&mut self) -> Option<crate::pia::pf::PfConfig> {
        self.pf_config.take()
    }

    /// Path to `PIA_PORT_FILE` if PIA port forwarding was enabled during `startup`.
    pub fn port_file(&self) -> Option<&Path> {
        self.port_file.as_deref()
    }

    pub fn server_id(&self) -> crate::run::ServerId {
        self.server_id.clone()
    }

    async fn drop_all(&mut self) -> Result<(), String> {
        crate::firewall::apply_drop_all().map_err(|e| e.to_string())
    }

    async fn read_config(&mut self, path: &Path) -> Result<Zeroizing<String>, String> {
        read_config(path)
    }

    fn read_env(&mut self) -> Result<(ResolvedEnv, Option<TrustAnchor<'static>>), String> {
        let resolved = ResolvedEnv::from_env_with_default_wg_path(&self.config_path)
            .map_err(|e| e.to_string())?;
        let anchor = match &resolved.mode {
            VpnMode::Static { .. } => None,
            VpnMode::Pia(pia) => Some(crate::pia::load_pia_ca_anchor(pia)?),
        };
        Ok((resolved, anchor))
    }

    async fn validate_net(&mut self, env: &SidecarEnv) -> Result<(), String> {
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

    async fn outer_bootstrap(&mut self, pia: &PiaEnv) -> Result<OuterResult, String> {
        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        crate::pia::outer::fetch_outer(&outer.iface, pia)
            .await
            .map_err(|e| e.to_string())
    }

    async fn bootstrap_fw(&mut self, pia: &PiaEnv, servers: &PiaServers) -> Result<(), String> {
        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        let targets = crate::pia::bootstrap_targets(pia, servers);
        crate::firewall::apply_bootstrap(&outer.iface, &targets).map_err(|e| e.to_string())
    }

    async fn pia_register(
        &mut self,
        pia: &PiaEnv,
        servers: &PiaServers,
        anchor: &TrustAnchor<'static>,
        token: &RedactedString,
    ) -> Result<PiaRegistration, String> {
        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        let nl = crate::net::Nl::connect().map_err(|e| e.to_string())?;
        let h = nl.handle();
        crate::net::add_endpoint_route(h, servers.server_ip, &outer.gw)
            .await
            .map_err(|e| e.to_string())?;

        crate::pia::bootstrap(pia, servers, anchor, token)
            .await
            .map_err(|e| e.to_string())
    }

    fn build_runtime_fw_cfg(
        &self,
        cfg: &WgConfig,
        env: &SidecarEnv,
    ) -> Result<crate::firewall::RuntimeFirewallConfig, String> {
        let outer = self
            .outer
            .as_ref()
            .ok_or_else(|| "outer network not validated".to_string())?;
        let std::net::SocketAddr::V4(endpoint) = cfg.peer.endpoint else {
            return Err("endpoint must be IPv4".to_string());
        };
        Ok(crate::firewall::RuntimeFirewallConfig {
            outer_iface: outer.iface.clone(),
            endpoint_ip: *endpoint.ip(),
            endpoint_port: endpoint.port(),
            wg_fwmark: crate::tunnel::kernel::WG_FWMARK,
            rpc_ports: env.rpc_ports.clone(),
            rpc_allow_cidrs: env.rpc_allow_cidrs.clone(),
            forwarded_port: None,
        })
    }

    fn save_pf_context(
        &mut self,
        pia: &PiaEnv,
        servers: &PiaServers,
        anchor: &TrustAnchor<'static>,
        reg: &PiaRegistration,
        cfg: &WgConfig,
        env: &SidecarEnv,
    ) -> Result<(), String> {
        self.server_id = crate::run::ServerId::pia(&servers.server_cn);
        if !pia.pf_enabled {
            self.pf_config = None;
            self.port_file = None;
            return Ok(());
        }
        let base_fw_cfg = self.build_runtime_fw_cfg(cfg, env)?;
        self.port_file = Some(pia.port_file.clone());
        self.pf_config = Some(crate::pia::pf::PfConfig {
            server_vip: reg.server_vip,
            server_cn: servers.server_cn.clone(),
            pf_port: pia.pf_port,
            port_file: pia.port_file.clone(),
            keepalive_interval: std::time::Duration::from_secs(pia.pf_keepalive_secs),
            token: reg.token.clone(),
            anchor: anchor.clone(),
            base_fw_cfg,
            http_timeout: crate::pia::http::DEFAULT_TIMEOUT,
        });
        Ok(())
    }

    async fn firewall(&mut self, cfg: &WgConfig, env: &SidecarEnv) -> Result<(), String> {
        let fw_cfg = self.build_runtime_fw_cfg(cfg, env)?;
        crate::firewall::apply_runtime(&fw_cfg).map_err(|e| e.to_string())
    }

    async fn tunnel_up(&mut self, cfg: &WgConfig) -> Result<(), String> {
        self.tunnel.up(cfg).await.map_err(|e| e.to_string())
    }

    async fn tunnel_down(&mut self) -> Result<(), String> {
        self.tunnel.down().await.map_err(|e| e.to_string())
    }

    async fn clear_tunnel_routing(&mut self) -> Result<(), String> {
        let nl = crate::net::Nl::connect().map_err(|e| e.to_string())?;
        crate::net::clear_tunnel_routing(nl.handle())
            .await
            .map_err(|e| e.to_string())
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
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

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

    fn pia_userpass_env() -> Vec<(&'static str, &'static str)> {
        vec![
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "lon401.privacy.network"),
            ("PIA_USER", "u1"),
            ("PIA_PASS", "p1"),
        ]
    }

    pub(super) fn pia_token_env() -> Vec<(&'static str, &'static str)> {
        vec![
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "lon401.privacy.network"),
            ("PIA_TOKEN", "tok123"),
        ]
    }

    /// The servers the fake `outer_bootstrap` step picks for `PIA_REGION`.
    pub(super) fn region_servers() -> PiaServers {
        PiaServers {
            server_ip: Ipv4Addr::new(198, 51, 100, 77),
            server_cn: "region401".to_string(),
        }
    }

    /// Records every step call; `fail` names the step that returns an error.
    /// `text` is what the `read` / `pia_register` step parses.
    #[derive(Default)]
    pub(super) struct Fake {
        pub(super) calls: Vec<&'static str>,
        pub(super) fail: Option<&'static str>,
        pub(super) text: String,
        pub(super) env_pairs: Vec<(&'static str, &'static str)>,
        pub(super) read_path: Option<PathBuf>,
        pub(super) validate_env: Option<SidecarEnv>,
        pub(super) firewall_env: Option<SidecarEnv>,
        pub(super) bootstrap_targets: Option<Vec<(Ipv4Addr, u16)>>,
        pub(super) pf_enabled: Option<bool>,
        /// The token the `pia_register` step was given.
        pub(super) register_token: Option<String>,
    }

    impl Fake {
        pub(super) fn good() -> Self {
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

        pub(super) fn read_env(
            &mut self,
        ) -> Result<(ResolvedEnv, Option<TrustAnchor<'static>>), String> {
            self.step("env")?;
            let resolved = ResolvedEnv::from_pairs(self.env_pairs.iter().copied())
                .map_err(|e| e.to_string())?;
            let anchor = match &resolved.mode {
                VpnMode::Static { .. } => None,
                VpnMode::Pia(pia) => Some(crate::pia::load_pia_ca_anchor(pia)?),
            };
            Ok((resolved, anchor))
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
    pub(super) async fn run(steps: &mut Fake) -> (Result<WgConfig, String>, Vec<String>) {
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
                "env",
                "read",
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
                "validate environment",
                "read config",
                "parse config",
                "validate network",
                "apply firewall",
                "tunnel up",
                "address, routes, reply rule, dns",
                "startup complete",
            ]
        );
        assert_eq!(steps.read_path, Some(PathBuf::from("/config/wg0.conf")));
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
                ("WG_CONFIG_PATH", "/etc/wg/alt.conf"),
            ],
            ..Fake::good()
        };
        let (res, _logs) = run(&mut steps).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(steps.read_path, Some(PathBuf::from("/etc/wg/alt.conf")));
        let expected = SidecarEnv {
            rpc_ports: vec![9091, 8080],
            rpc_allow_cidrs: vec![crate::env::Ipv4Cidr {
                addr: Ipv4Addr::new(192, 168, 50, 0),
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
                "env",
                "read",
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
            assert!(
                validate_outer_iface_name(bad, "OUTER_IFACE").is_err(),
                "{bad}"
            );
        }
        for good in ["ens5", "enp1s0", "wan0"] {
            assert!(
                validate_outer_iface_name(good, "OUTER_IFACE").is_ok(),
                "{good}"
            );
        }

        assert!(validate_outer_addrs(&[]).is_err());
        assert!(validate_outer_addrs(&[(Ipv4Addr::new(10, 0, 0, 2), 0)]).is_err());
        assert!(validate_outer_addrs(&[
            (Ipv4Addr::new(10, 0, 0, 2), 24),
            (Ipv4Addr::new(10, 0, 0, 3), 33),
        ])
        .is_err());
        assert!(validate_outer_addrs(&[
            (Ipv4Addr::new(10, 0, 0, 2), 24),
            (Ipv4Addr::new(10, 0, 0, 3), 32),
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
                "env",
                "read",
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
                "env",
                "read",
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
        assert_eq!(steps.calls, vec!["drop_all", "env", "read"]);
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
        assert_eq!(steps.calls, vec!["drop_all", "env"]);
    }

    #[tokio::test]
    async fn validate_net_failure_stops_before_firewall_and_keeps_drop_all() {
        let mut steps = Fake::failing("validate_net");
        let (res, _logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "validate_net failed");
        assert_eq!(steps.calls, vec!["drop_all", "env", "read", "validate_net"]);
    }

    #[tokio::test]
    async fn unreadable_config_runs_drop_all_then_errors() {
        let mut steps = Fake::failing("read");
        let (res, _logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "read failed");
        assert_eq!(steps.calls, vec!["drop_all", "env", "read"]);
    }

    #[tokio::test]
    async fn drop_all_failure_stops_everything() {
        let mut steps = Fake::failing("drop_all");
        let (res, logs) = run(&mut steps).await;
        assert_eq!(res.unwrap_err(), "drop_all failed");
        assert_eq!(steps.calls, vec!["drop_all"]);
        assert_eq!(logs.last().map(String::as_str), Some("drop_all failed"));
    }

    #[tokio::test]
    async fn pia_success_runs_steps_in_order_and_scopes_bootstrap_targets() {
        let mut steps = Fake {
            env_pairs: pia_userpass_env(),
            ..Fake::good()
        };
        let (res, logs) = run(&mut steps).await;
        assert!(res.is_ok(), "{res:?}");
        assert_eq!(
            steps.calls,
            vec![
                "drop_all",
                "env",
                "validate_net",
                "tunnel_down",
                "clear_tunnel_routing",
                "outer_bootstrap",
                "bootstrap_fw",
                "pia_register",
                "tunnel",
                "net",
                "runtime_fw",
            ]
        );
        assert_eq!(
            steps.bootstrap_targets,
            Some(vec![(Ipv4Addr::new(198, 51, 100, 10), 1337)])
        );
        assert_eq!(steps.register_token.as_deref(), Some("fake-outer-tok"));
        assert!(logs.iter().any(|l| l == "PIA token acquired"), "{logs:?}");
        assert_eq!(logs.last().map(String::as_str), Some("startup complete"));
        assert_eq!(steps.pf_enabled, Some(true));

        // Pinned servers with PIA_TOKEN: no outer bootstrap at all.
        let mut tok_env = pia_token_env();
        tok_env.push(("PIA_PF_ENABLED", "false"));
        let mut tok_steps = Fake {
            env_pairs: tok_env,
            ..Fake::good()
        };
        let (res_tok, _) = run(&mut tok_steps).await;
        assert!(res_tok.is_ok());
        assert!(!tok_steps.calls.contains(&"outer_bootstrap"));
        assert_eq!(
            tok_steps.bootstrap_targets,
            Some(vec![(Ipv4Addr::new(198, 51, 100, 10), 1337)])
        );
        assert_eq!(tok_steps.register_token.as_deref(), Some("tok123"));
        assert_eq!(tok_steps.pf_enabled, Some(false));
    }

    #[tokio::test]
    async fn pia_invalid_env_bad_ca_and_validate_net_stop_before_bootstrap() {
        // Invalid PIA env
        let mut bad_env = Fake {
            env_pairs: vec![("PIA_USER", "only-user")],
            ..Fake::good()
        };
        assert!(run(&mut bad_env).await.0.is_err());
        assert_eq!(bad_env.calls, vec!["drop_all", "env"]);

        // Bad PIA_CA_CERT path (nonexistent) fails upfront in env step before validate_net/bootstrap_fw
        let mut bad_ca_env = pia_token_env();
        bad_ca_env.push(("PIA_CA_CERT", "/nonexistent-pia-test-ca.crt"));
        let mut bad_ca = Fake {
            env_pairs: bad_ca_env,
            ..Fake::good()
        };
        assert!(run(&mut bad_ca).await.0.is_err());
        assert_eq!(bad_ca.calls, vec!["drop_all", "env"]);

        // validate_net failure stops before bootstrap_fw
        let mut net_fail = Fake {
            env_pairs: pia_token_env(),
            fail: Some("validate_net"),
            ..Fake::good()
        };
        assert_eq!(
            run(&mut net_fail).await.0.unwrap_err(),
            "validate_net failed"
        );
        assert_eq!(net_fail.calls, vec!["drop_all", "env", "validate_net"]);
    }

    #[tokio::test]
    async fn pia_failure_at_any_post_drop_all_step_rolls_back_wg0_and_restores_drop_all() {
        for failing_step in [
            "tunnel_down",
            "clear_tunnel_routing",
            "outer_bootstrap",
            "bootstrap_fw",
            "pia_register",
            "tunnel",
            "net",
            "runtime_fw",
        ] {
            let mut steps = Fake {
                env_pairs: pia_userpass_env(),
                fail: Some(failing_step),
                ..Fake::good()
            };
            let (res, logs) = run(&mut steps).await;
            assert_eq!(res.unwrap_err(), format!("{failing_step} failed"));
            assert_eq!(
                steps.calls.last().copied(),
                Some("drop_all"),
                "step {failing_step} must restore drop_all"
            );
            assert!(
                steps
                    .calls
                    .windows(2)
                    .any(|w| w == ["tunnel_down", "drop_all"]),
                "step {failing_step} must roll back wg0 then drop_all: {:?}",
                steps.calls
            );
            assert_eq!(steps.pf_enabled, None);
            assert!(!logs.iter().any(|l| l == "startup complete"));
        }
    }

    fn tmp_dir(name: &str) -> PathBuf {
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

    #[tokio::test]
    async fn normal_logs_redact_vpn_endpoints_and_ports() {
        for env_pairs in [
            vec![],
            pia_userpass_env(),
            vec![("PIA_REGION", "br"), ("PIA_USER", "u1"), ("PIA_PASS", "p1")],
        ] {
            let mut steps = Fake {
                env_pairs,
                ..Fake::good()
            };
            let (res, logs) = run(&mut steps).await;
            assert!(res.is_ok(), "{res:?}");
            assert!(logs.iter().any(|l| l == "startup complete"));
            for secret in [
                "10.0.0.1",
                "51820",
                "198.51.100.10",
                "198.51.100.77",
                "lon401.privacy.network",
                "region401",
                "1337",
                "19999",
            ] {
                assert!(
                    !logs.iter().any(|l| l.contains(secret)),
                    "sentinel {secret} leaked in logs: {logs:?}"
                );
            }
        }
    }

    #[test]
    fn read_config_rejects_directory() {
        let dir = tmp_dir("dir");
        let err = read_config(&dir).unwrap_err();
        assert!(err.contains("regular file"), "{err}");
    }
}

#[cfg(test)]
#[path = "startup_region_tests.rs"]
mod region_tests;
