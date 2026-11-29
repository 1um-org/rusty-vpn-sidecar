//! Validated environment variable configuration for `vpn-sidecar`.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Component, Path, PathBuf};

use zeroize::Zeroizing;

use crate::pia::config::PiaEnv;

/// Default WireGuard configuration file path in static mode.
pub const DEFAULT_WG_CONFIG_PATH: &str = "/config/wg0.conf";

/// Maximum number of ports permitted in `RPC_PORTS`.
pub const MAX_RPC_PORTS: usize = 8;

/// Maximum number of IPv4 CIDRs permitted in `RPC_ALLOW_CIDR`.
pub const MAX_RPC_CIDRS: usize = 16;

/// An IPv4 CIDR block (`addr/prefix`, with `1 <= prefix <= 32`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ipv4Cidr {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

/// Error returned when an environment variable violates fail-closed rules.
/// Raw environment values are never included in error messages.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EnvError {
    message: String,
}

impl EnvError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

pub(crate) fn env_err(message: impl Into<String>) -> EnvError {
    EnvError::new(message)
}

impl fmt::Display for EnvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EnvError {}

/// Runtime configuration loaded from `RPC_PORTS`, `RPC_ALLOW_CIDR`, and `OUTER_IFACE`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SidecarEnv {
    pub rpc_ports: Vec<u16>,
    pub rpc_allow_cidrs: Vec<Ipv4Cidr>,
    pub outer_iface: Option<String>,
}

impl Default for SidecarEnv {
    fn default() -> Self {
        Self {
            rpc_ports: vec![9091],
            rpc_allow_cidrs: default_allow_cidrs(),
            outer_iface: None,
        }
    }
}

fn default_allow_cidrs() -> Vec<Ipv4Cidr> {
    vec![
        Ipv4Cidr {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            prefix: 8,
        },
        Ipv4Cidr {
            addr: Ipv4Addr::new(172, 16, 0, 0),
            prefix: 12,
        },
        Ipv4Cidr {
            addr: Ipv4Addr::new(192, 168, 0, 0),
            prefix: 16,
        },
    ]
}

impl SidecarEnv {
    /// Loads and validates environment variables from the current process environment.
    pub fn from_env() -> Result<Self, EnvError> {
        Self::from_fallible_lookup(|key| match std::env::var_os(key) {
            None => Ok(None),
            Some(v) => v
                .into_string()
                .map(Some)
                .map_err(|_| EnvError::new(format!("{key} is not valid UTF-8"))),
        })
    }

    /// Loads and validates environment variables from a custom lookup function.
    pub fn from_lookup<F>(mut lookup: F) -> Result<Self, EnvError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        Self::from_fallible_lookup(|key| Ok(lookup(key)))
    }

    fn from_fallible_lookup<F>(mut lookup: F) -> Result<Self, EnvError>
    where
        F: FnMut(&str) -> Result<Option<String>, EnvError>,
    {
        let rpc_ports = match lookup("RPC_PORTS")? {
            Some(raw) => parse_rpc_ports(&raw)?,
            None => vec![9091],
        };
        let rpc_allow_cidrs = match lookup("RPC_ALLOW_CIDR")? {
            Some(raw) => parse_allow_cidrs(&raw)?,
            None => default_allow_cidrs(),
        };
        let outer_iface = match lookup("OUTER_IFACE")? {
            Some(raw) => Some(parse_outer_iface(&raw)?),
            None => None,
        };
        Ok(Self {
            rpc_ports,
            rpc_allow_cidrs,
            outer_iface,
        })
    }
}

/// Selected VPN startup mode, validated before the drop-all firewall is replaced.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum VpnMode {
    Static { wg_config_path: PathBuf },
    Pia(PiaEnv),
}

/// Combined sidecar network/RPC settings and VPN mode configuration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ResolvedEnv {
    pub sidecar: SidecarEnv,
    pub mode: VpnMode,
}

impl ResolvedEnv {
    /// Loads and validates environment variables from the process environment,
    /// defaulting `WG_CONFIG_PATH` to [`DEFAULT_WG_CONFIG_PATH`].
    pub fn from_env() -> Result<Self, EnvError> {
        Self::from_env_with_default_wg_path(Path::new(DEFAULT_WG_CONFIG_PATH))
    }

    /// Loads and validates environment variables from the process environment,
    /// using `default_wg_path` when `WG_CONFIG_PATH` is unset in static mode.
    pub fn from_env_with_default_wg_path(default_wg_path: &Path) -> Result<Self, EnvError> {
        let mut map = collect_process_env()?;
        Self::from_map(&mut map, default_wg_path)
    }

    /// Loads and validates environment variables from an iterator of `(key, value)` pairs.
    pub fn from_pairs<'a, I>(iter: I) -> Result<Self, EnvError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        Self::from_pairs_with_default_wg_path(iter, Path::new(DEFAULT_WG_CONFIG_PATH))
    }

    /// Loads and validates environment variables from `(key, value)` pairs,
    /// using `default_wg_path` when `WG_CONFIG_PATH` is unset in static mode.
    pub fn from_pairs_with_default_wg_path<'a, I>(
        iter: I,
        default_wg_path: &Path,
    ) -> Result<Self, EnvError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut map = collect_iter_env(iter)?;
        Self::from_map(&mut map, default_wg_path)
    }

    fn from_map(
        map: &mut BTreeMap<String, Zeroizing<String>>,
        default_wg_path: &Path,
    ) -> Result<Self, EnvError> {
        let sidecar =
            SidecarEnv::from_fallible_lookup(|k| Ok(map.get(k).map(|v| v.as_str().to_string())))?;

        let has_any_pia = map.keys().any(|k| k.starts_with("PIA_"));
        let is_pia = match map.get("VPN_MODE").map(|v| v.as_str()) {
            Some("static") => false,
            Some("pia") => true,
            Some(_) => {
                return Err(EnvError::new("VPN_MODE must be \"static\" or \"pia\""));
            }
            None => has_any_pia,
        };

        let mode = if is_pia {
            VpnMode::Pia(PiaEnv::from_map(map)?)
        } else {
            let wg_config_path = match map.get("WG_CONFIG_PATH") {
                Some(raw) => validate_file_path(
                    "WG_CONFIG_PATH",
                    raw.as_str(),
                    PathPolicy::Absolute,
                )?,
                None => default_wg_path.to_path_buf(),
            };
            VpnMode::Static { wg_config_path }
        };

        Ok(Self { sidecar, mode })
    }
}

fn is_relevant_key(key: &str) -> bool {
    matches!(
        key,
        "VPN_MODE" | "WG_CONFIG_PATH" | "RPC_PORTS" | "RPC_ALLOW_CIDR" | "OUTER_IFACE"
    ) || key.starts_with("PIA_")
}

pub(crate) fn collect_process_env() -> Result<BTreeMap<String, Zeroizing<String>>, EnvError> {
    let mut map = BTreeMap::new();
    for (k_os, v_os) in std::env::vars_os() {
        let key = match k_os.to_str() {
            Some(s) => {
                if !is_relevant_key(s) {
                    continue;
                }
                s.to_string()
            }
            None => {
                #[cfg(unix)]
                {
                    use std::os::unix::ffi::OsStrExt;
                    if k_os.as_bytes().starts_with(b"PIA_") {
                        return Err(EnvError::new("PIA_* environment key is not valid UTF-8"));
                    }
                }
                continue;
            }
        };
        let val = v_os
            .into_string()
            .map(Zeroizing::new)
            .map_err(|_| EnvError::new(format!("{key} is not valid UTF-8")))?;
        map.insert(key, val);
    }
    Ok(map)
}

pub(crate) fn collect_iter_env<'a, I>(
    iter: I,
) -> Result<BTreeMap<String, Zeroizing<String>>, EnvError>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut map = BTreeMap::new();
    for (k, v) in iter {
        if !is_relevant_key(k) {
            continue;
        }
        if map
            .insert(k.to_string(), Zeroizing::new(v.to_string()))
            .is_some()
        {
            return Err(EnvError::new(format!("duplicate environment variable {k}")));
        }
    }
    Ok(map)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathPolicy {
    AnyRelativeOrAbsolute,
    Absolute,
    AbsoluteWithNonRootParent,
}

pub(crate) fn validate_file_path(
    key: &str,
    raw: &str,
    policy: PathPolicy,
) -> Result<PathBuf, EnvError> {
    if raw.is_empty() || raw.contains('\0') || raw.ends_with('/') {
        return Err(EnvError::new(format!("{key} is not a valid file path")));
    }
    let path = Path::new(raw);
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(EnvError::new(format!("{key} must not contain '..'")));
    }
    match policy {
        PathPolicy::AnyRelativeOrAbsolute => {}
        PathPolicy::Absolute => {
            if !path.is_absolute() {
                return Err(EnvError::new(format!("{key} must be an absolute path")));
            }
        }
        PathPolicy::AbsoluteWithNonRootParent => {
            if !path.is_absolute()
                || !path.parent().is_some_and(|p| p != Path::new("/"))
            {
                return Err(EnvError::new(format!(
                    "{key} must be an absolute path with a non-root parent directory"
                )));
            }
        }
    }
    Ok(path.to_path_buf())
}

pub(crate) fn parse_nonzero_u16(key: &str, raw: &str) -> Result<u16, EnvError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(EnvError::new(format!(
            "{key} contains an invalid port (must be 1..=65535)"
        )));
    }
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p != 0)
        .ok_or_else(|| EnvError::new(format!("{key} contains an invalid port (must be 1..=65535)")))
}

fn parse_rpc_ports(raw: &str) -> Result<Vec<u16>, EnvError> {
    let mut ports = Vec::new();
    let mut seen = HashSet::new();
    for item in raw.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(EnvError::new(
                "RPC_PORTS must be a non-empty comma-separated list of ports",
            ));
        }
        if ports.len() >= MAX_RPC_PORTS {
            return Err(EnvError::new(format!(
                "RPC_PORTS exceeds maximum of {MAX_RPC_PORTS} entries"
            )));
        }
        let port = parse_nonzero_u16("RPC_PORTS", item)?;
        if !seen.insert(port) {
            return Err(EnvError::new("RPC_PORTS contains duplicate ports"));
        }
        ports.push(port);
    }
    Ok(ports)
}

fn parse_allow_cidrs(raw: &str) -> Result<Vec<Ipv4Cidr>, EnvError> {
    let mut cidrs = Vec::new();
    for item in raw.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(EnvError::new(
                "RPC_ALLOW_CIDR must be a non-empty comma-separated list of IPv4 CIDRs",
            ));
        }
        if cidrs.len() >= MAX_RPC_CIDRS {
            return Err(EnvError::new(format!(
                "RPC_ALLOW_CIDR exceeds maximum of {MAX_RPC_CIDRS} entries"
            )));
        }
        let Some((addr_s, prefix_s)) = item.split_once('/') else {
            return Err(EnvError::new(
                "RPC_ALLOW_CIDR contains an invalid IPv4 CIDR (expected a.b.c.d/p with 1 <= p <= 32)",
            ));
        };
        let addr: Ipv4Addr = addr_s.parse().map_err(|_| {
            EnvError::new(
                "RPC_ALLOW_CIDR contains an invalid IPv4 CIDR (expected a.b.c.d/p with 1 <= p <= 32)",
            )
        })?;
        if prefix_s.is_empty() || !prefix_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EnvError::new(
                "RPC_ALLOW_CIDR contains an invalid IPv4 CIDR (expected a.b.c.d/p with 1 <= p <= 32)",
            ));
        }
        let prefix = prefix_s
            .parse::<u8>()
            .ok()
            .filter(|&p| (1..=32).contains(&p))
            .ok_or_else(|| {
                EnvError::new(
                    "RPC_ALLOW_CIDR contains an invalid IPv4 CIDR (expected a.b.c.d/p with 1 <= p <= 32)",
                )
            })?;
        cidrs.push(Ipv4Cidr { addr, prefix });
    }
    Ok(cidrs)
}

/// Validates a non-loopback, non-`wg0` outer Linux interface name (`1..=15` ASCII
/// graphic bytes, no `'/'`). Never includes the raw interface name in errors.
pub fn validate_outer_iface_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty()
        || name.len() > 15
        || name == "lo"
        || name == "wg0"
        || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err("outer interface name is invalid");
    }
    Ok(())
}

fn parse_outer_iface(raw: &str) -> Result<String, EnvError> {
    validate_outer_iface_name(raw).map_err(|_| EnvError::new("OUTER_IFACE is invalid"))?;
    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn load(pairs: &[(&str, &str)]) -> Result<SidecarEnv, EnvError> {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        SidecarEnv::from_lookup(|k| map.get(k).map(|v| (*v).to_string()))
    }

    #[test]
    fn defaults_when_unset() {
        let env = load(&[]).unwrap();
        assert_eq!(env, SidecarEnv::default());
        assert_eq!(env.rpc_ports, vec![9091]);
        assert_eq!(env.rpc_allow_cidrs.len(), 3);
        assert_eq!(env.outer_iface, None);
    }

    #[test]
    fn valid_custom_env_parses() {
        let env = load(&[
            ("RPC_PORTS", "9091, 8080,443"),
            ("RPC_ALLOW_CIDR", "10.0.0.0/8, 192.168.1.5/32"),
            ("OUTER_IFACE", "ens3"),
        ])
        .unwrap();
        assert_eq!(env.rpc_ports, vec![9091, 8080, 443]);
        assert_eq!(
            env.rpc_allow_cidrs,
            vec![
                Ipv4Cidr {
                    addr: Ipv4Addr::new(10, 0, 0, 0),
                    prefix: 8,
                },
                Ipv4Cidr {
                    addr: Ipv4Addr::new(192, 168, 1, 5),
                    prefix: 32,
                },
            ]
        );
        assert_eq!(env.outer_iface.as_deref(), Some("ens3"));
    }

    #[test]
    fn rpc_ports_rejects_invalid_inputs_without_echoing_value() {
        for bad in [
            "",
            "   ",
            "0",
            "9091,0",
            "9091,9091",
            "9091,",
            ",9091",
            "9091,,9092",
            "+9091",
            "-1",
            "70000",
            "secret_port_val",
        ] {
            let err = load(&[("RPC_PORTS", bad)]).unwrap_err();
            if bad == "secret_port_val" {
                assert!(!err.to_string().contains(bad));
            }
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn rpc_allow_cidr_rejects_invalid_inputs_without_echoing_value() {
        for bad in [
            "",
            "   ",
            "10.0.0.1",
            "10.0.0.0/0",
            "10.0.0.0/33",
            "10.0.0.0/+24",
            "10.0.0.0/",
            "/24",
            "10.0.0.0/8,",
            ",10.0.0.0/8",
            "10.0.0.0/8,,192.168.0.0/16",
            "fd00::/8",
            "2001:db8::1/128",
            "bad_secret_cidr",
        ] {
            let err = load(&[("RPC_ALLOW_CIDR", bad)]).unwrap_err();
            if bad == "bad_secret_cidr" {
                assert!(!err.to_string().contains(bad));
            }
        }
    }

    #[test]
    fn outer_iface_rejects_invalid_names_without_echoing_value() {
        for bad in [
            "",
            "lo",
            "wg0",
            "eth0123456789abcdef",
            "eth 0",
            "eth0\t",
            "eth/0",
            "eth0\0",
            "eth0é",
            "secret_iface_too_long",
        ] {
            let err = load(&[("OUTER_IFACE", bad)]).unwrap_err();
            if bad == "secret_iface_too_long" {
                assert!(!err.to_string().contains(bad));
            }
        }
        assert!(load(&[("OUTER_IFACE", "eth012345678901")]).is_ok()); // 15 bytes ok
    }

    #[test]
    fn rpc_ports_accepts_max_8_and_rejects_9_without_echoing_value() {
        let ok = (9001..=9008)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let env = load(&[("RPC_PORTS", &ok)]).unwrap();
        assert_eq!(env.rpc_ports.len(), MAX_RPC_PORTS);

        let too_many = (9001..=9009)
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let err = load(&[("RPC_PORTS", &too_many)]).unwrap_err();
        assert!(!err.to_string().contains("9009"));
    }

    #[test]
    fn rpc_allow_cidr_accepts_max_16_and_rejects_17_without_echoing_value() {
        let ok = (0..16)
            .map(|i| format!("10.{i}.0.0/16"))
            .collect::<Vec<_>>()
            .join(",");
        let env = load(&[("RPC_ALLOW_CIDR", &ok)]).unwrap();
        assert_eq!(env.rpc_allow_cidrs.len(), MAX_RPC_CIDRS);

        let too_many = (0..17)
            .map(|i| format!("10.{i}.0.0/16"))
            .collect::<Vec<_>>()
            .join(",");
        let err = load(&[("RPC_ALLOW_CIDR", &too_many)]).unwrap_err();
        assert!(!err.to_string().contains("10.16.0.0/16"));
    }

    #[test]
    fn resolved_env_defaults_to_static_and_validates_wg_config_path() {
        let env = ResolvedEnv::from_pairs([]).unwrap();
        assert_eq!(
            env.mode,
            VpnMode::Static {
                wg_config_path: PathBuf::from(DEFAULT_WG_CONFIG_PATH),
            }
        );

        let custom = ResolvedEnv::from_pairs([
            ("VPN_MODE", "static"),
            ("WG_CONFIG_PATH", "/etc/wireguard/custom.conf"),
        ])
        .unwrap();
        assert_eq!(
            custom.mode,
            VpnMode::Static {
                wg_config_path: PathBuf::from("/etc/wireguard/custom.conf"),
            }
        );

        for bad_mode in ["", "STATIC", "PIA", "wireguard", "auto"] {
            assert!(
                ResolvedEnv::from_pairs([("VPN_MODE", bad_mode)]).is_err(),
                "{bad_mode}"
            );
        }

        for bad_path in [
            "",
            "wg0.conf",
            "config/wg0.conf",
            "/config/../wg0.conf",
            "/config/wg0.conf/",
            "/",
            "/config/wg0.conf\0",
        ] {
            assert!(
                ResolvedEnv::from_pairs([("WG_CONFIG_PATH", bad_path)]).is_err(),
                "{bad_path}"
            );
        }
    }

    #[test]
    fn resolved_env_detects_pia_from_any_pia_prefix_and_fails_closed_on_partial() {
        // Partial known PIA_* var triggers PIA mode and fails closed (never falls back to static).
        assert!(ResolvedEnv::from_pairs([("PIA_USER", "p123")]).is_err());

        // Unknown PIA_* var triggers PIA mode and fails closed.
        assert!(ResolvedEnv::from_pairs([("PIA_UNKNOWN", "1")]).is_err());

        // Explicit VPN_MODE=pia without PIA_* fails closed.
        assert!(ResolvedEnv::from_pairs([("VPN_MODE", "pia")]).is_err());

        // Complete PIA config auto-detects PIA mode when VPN_MODE is unset.
        let pia = ResolvedEnv::from_pairs([
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "lon401.privacy.network"),
            ("PIA_TOKEN", "tok123"),
        ])
        .unwrap();
        assert!(matches!(pia.mode, VpnMode::Pia(_)));
    }
}
