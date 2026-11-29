//! Validated environment variable configuration for `vpn-sidecar`.

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;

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
        if !item.bytes().all(|b| b.is_ascii_digit()) {
            return Err(EnvError::new(
                "RPC_PORTS contains an invalid port (must be 1..=65535)",
            ));
        }
        let port = item
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| {
                EnvError::new("RPC_PORTS contains an invalid port (must be 1..=65535)")
            })?;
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

fn parse_outer_iface(raw: &str) -> Result<String, EnvError> {
    if raw.is_empty()
        || raw.len() > 15
        || raw == "lo"
        || raw == "wg0"
        || !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err(EnvError::new("OUTER_IFACE is invalid"));
    }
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
}
