//! Validated PIA environment variable configuration (`PIA_*`).
//!
//! All credentials are stored in redacted zeroizing buffers whose `Debug`
//! output is always `"[REDACTED]"`. Raw environment values are never echoed
//! in error messages.

use std::collections::BTreeMap;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use rustls_pki_types::ServerName;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::env::{env_err, parse_nonzero_u16, validate_file_path, EnvError, PathPolicy};
use crate::pia::region::PiaRegionId;

/// Default PIA authentication API port.
pub const DEFAULT_PIA_AUTH_PORT: u16 = 443;

/// Default PIA WireGuard registration API port.
pub const DEFAULT_PIA_WG_API_PORT: u16 = 1337;

/// Default PIA port-forwarding API port.
pub const DEFAULT_PIA_PF_PORT: u16 = 19999;

/// Default path for writing the active PIA forwarded port.
pub const DEFAULT_PIA_PORT_FILE: &str = "/run/vpn/forwarded_port";

/// Default PIA port-forwarding keepalive/bind interval in seconds.
pub const DEFAULT_PIA_PF_KEEPALIVE_SECS: u64 = 900;

/// Maximum permitted `PIA_PF_KEEPALIVE_SECS`.
pub const MAX_PIA_PF_KEEPALIVE_SECS: u64 = 3600;

/// Maximum number of DNS servers permitted in `PIA_DNS`.
pub const MAX_PIA_DNS: usize = 8;

const KNOWN_PIA_KEYS: &[&str] = &[
    "PIA_REGION",
    "PIA_SERVERLIST_PUBKEY",
    "PIA_SERVERLIST_CA",
    "PIA_SERVER_IP",
    "PIA_SERVER_CN",
    "PIA_USER",
    "PIA_PASS",
    "PIA_TOKEN",
    "PIA_META_IP",
    "PIA_META_CN",
    "PIA_AUTH_PORT",
    "PIA_WG_API_PORT",
    "PIA_PF_ENABLED",
    "PIA_PF_PORT",
    "PIA_PORT_FILE",
    "PIA_PF_KEEPALIVE_SECS",
    "PIA_CA_CERT",
    "PIA_DNS",
];

/// A sensitive string value whose `Debug` output is always `"[REDACTED]"`
/// and whose memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct RedactedString(String);

impl RedactedString {
    /// Wraps a sensitive `String`, taking ownership without copying.
    pub fn from_zeroizing(mut value: Zeroizing<String>) -> Self {
        Self(std::mem::take(&mut *value))
    }

    /// Wraps a sensitive `String`.
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// Exposes the sensitive string slice for in-memory protocol use.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

/// PIA authentication method (`PIA_USER`+`PIA_PASS` or pre-acquired `PIA_TOKEN`).
#[derive(Clone, PartialEq, Eq, Debug, Zeroize, ZeroizeOnDrop)]
pub enum PiaAuth {
    UserPass {
        user: RedactedString,
        pass: RedactedString,
    },
    Token(RedactedString),
}

/// The PIA WireGuard (`/addKey`) and meta (`/authv3/generateToken`) servers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PiaServers {
    pub server_ip: Ipv4Addr,
    pub server_cn: String,
    pub meta_ip: Ipv4Addr,
    pub meta_cn: String,
}

/// `PIA_REGION` settings: the region id and optional overrides for the
/// server-list signing key and the server-list TLS roots (test harness only).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PiaRegionSource {
    pub region: PiaRegionId,
    pub pubkey_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
}

/// Where the PIA servers come from: pinned by `PIA_SERVER_IP`/`PIA_SERVER_CN`,
/// or picked from PIA's signed server list by `PIA_REGION` at startup.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PiaServerSource {
    Pinned(PiaServers),
    Region(PiaRegionSource),
}

/// Validated PIA configuration loaded from `PIA_*` environment variables.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PiaEnv {
    pub servers: PiaServerSource,
    pub auth_port: u16,
    pub wg_api_port: u16,
    pub auth: PiaAuth,
    pub pf_enabled: bool,
    pub pf_port: u16,
    pub port_file: PathBuf,
    pub pf_keepalive_secs: u64,
    pub ca_cert_path: Option<PathBuf>,
    pub dns: Option<Vec<Ipv4Addr>>,
}

impl PiaEnv {
    /// Loads and validates `PIA_*` configuration from the process environment.
    pub fn from_env() -> Result<Self, EnvError> {
        let mut map = crate::env::collect_process_env()?;
        Self::from_map(&mut map)
    }

    /// Loads and validates `PIA_*` configuration from an iterator of `(key, value)` pairs.
    pub fn from_pairs<'a, I>(iter: I) -> Result<Self, EnvError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut map = crate::env::collect_iter_env(iter)?;
        Self::from_map(&mut map)
    }

    pub(crate) fn from_map(
        map: &mut BTreeMap<String, Zeroizing<String>>,
    ) -> Result<Self, EnvError> {
        for key in map.keys() {
            if key.starts_with("PIA_") && !KNOWN_PIA_KEYS.contains(&key.as_str()) {
                return Err(env_err(format!("unknown PIA environment variable {key}")));
            }
        }

        let servers = parse_server_source(map)?;
        let auth = parse_pia_auth(map)?;

        let auth_port = match map.get("PIA_AUTH_PORT") {
            Some(v) => parse_nonzero_u16("PIA_AUTH_PORT", v.as_str())?,
            None => DEFAULT_PIA_AUTH_PORT,
        };
        let wg_api_port = match map.get("PIA_WG_API_PORT") {
            Some(v) => parse_nonzero_u16("PIA_WG_API_PORT", v.as_str())?,
            None => DEFAULT_PIA_WG_API_PORT,
        };
        let pf_enabled = match map.get("PIA_PF_ENABLED") {
            Some(v) => parse_strict_bool("PIA_PF_ENABLED", v.as_str())?,
            None => true,
        };
        let pf_port = match map.get("PIA_PF_PORT") {
            Some(v) => parse_nonzero_u16("PIA_PF_PORT", v.as_str())?,
            None => DEFAULT_PIA_PF_PORT,
        };
        let port_file = match map.get("PIA_PORT_FILE") {
            Some(v) => validate_file_path(
                "PIA_PORT_FILE",
                v.as_str(),
                PathPolicy::AbsoluteWithNonRootParent,
            )?,
            None => PathBuf::from(DEFAULT_PIA_PORT_FILE),
        };
        let pf_keepalive_secs = match map.get("PIA_PF_KEEPALIVE_SECS") {
            Some(v) => parse_keepalive_secs(v.as_str())?,
            None => DEFAULT_PIA_PF_KEEPALIVE_SECS,
        };
        let ca_cert_path = match map.get("PIA_CA_CERT") {
            Some(v) => Some(validate_file_path(
                "PIA_CA_CERT",
                v.as_str(),
                PathPolicy::AnyRelativeOrAbsolute,
            )?),
            None => None,
        };
        let dns = match map.get("PIA_DNS") {
            Some(v) => Some(parse_pia_dns(v.as_str())?),
            None => None,
        };

        Ok(Self {
            servers,
            auth_port,
            wg_api_port,
            auth,
            pf_enabled,
            pf_port,
            port_file,
            pf_keepalive_secs,
            ca_cert_path,
            dns,
        })
    }
}

fn parse_server_source(
    map: &BTreeMap<String, Zeroizing<String>>,
) -> Result<PiaServerSource, EnvError> {
    const PINNED_KEYS: [&str; 4] = [
        "PIA_SERVER_IP",
        "PIA_SERVER_CN",
        "PIA_META_IP",
        "PIA_META_CN",
    ];
    const REGION_ONLY_KEYS: [&str; 2] = ["PIA_SERVERLIST_PUBKEY", "PIA_SERVERLIST_CA"];
    let optional_path = |key: &str| -> Result<Option<PathBuf>, EnvError> {
        map.get(key)
            .map(|v| validate_file_path(key, v.as_str(), PathPolicy::AnyRelativeOrAbsolute))
            .transpose()
    };

    if let Some(raw) = map.get("PIA_REGION") {
        if let Some(key) = PINNED_KEYS.iter().find(|k| map.contains_key(**k)) {
            return Err(env_err(format!(
                "PIA_REGION and {key} are mutually exclusive"
            )));
        }
        let region = PiaRegionId::parse(raw.as_str())
            .map_err(|_| env_err("PIA_REGION must be a PIA region id such as br or us_florida"))?;
        return Ok(PiaServerSource::Region(PiaRegionSource {
            region,
            pubkey_path: optional_path("PIA_SERVERLIST_PUBKEY")?,
            ca_path: optional_path("PIA_SERVERLIST_CA")?,
        }));
    }
    if let Some(key) = REGION_ONLY_KEYS.iter().find(|k| map.contains_key(**k)) {
        return Err(env_err(format!("{key} requires PIA_REGION")));
    }

    let server_ip = match map.get("PIA_SERVER_IP") {
        Some(v) => parse_pia_ipv4("PIA_SERVER_IP", v.as_str())?,
        None => {
            return Err(env_err(
                "PIA_REGION or PIA_SERVER_IP is required in PIA mode",
            ))
        }
    };
    let server_cn = match map.get("PIA_SERVER_CN") {
        Some(v) => parse_pia_hostname("PIA_SERVER_CN", v.as_str())?,
        None => return Err(env_err("PIA_SERVER_CN is required with PIA_SERVER_IP")),
    };
    let meta_ip = match map.get("PIA_META_IP") {
        Some(v) => parse_pia_ipv4("PIA_META_IP", v.as_str())?,
        None => server_ip,
    };
    let meta_cn = match map.get("PIA_META_CN") {
        Some(v) => parse_pia_hostname("PIA_META_CN", v.as_str())?,
        None => server_cn.clone(),
    };
    Ok(PiaServerSource::Pinned(PiaServers {
        server_ip,
        server_cn,
        meta_ip,
        meta_cn,
    }))
}

fn validate_secret_field(key: &str, value: &str, reject_colon: bool) -> Result<(), EnvError> {
    if value.is_empty() {
        return Err(env_err(format!("{key} must not be empty")));
    }
    if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(env_err(format!(
            "{key} contains disallowed control characters"
        )));
    }
    if reject_colon && value.contains(':') {
        return Err(env_err(format!("{key} must not contain ':'")));
    }
    Ok(())
}

fn parse_pia_auth(map: &mut BTreeMap<String, Zeroizing<String>>) -> Result<PiaAuth, EnvError> {
    let user = map.remove("PIA_USER");
    let pass = map.remove("PIA_PASS");
    let token = map.remove("PIA_TOKEN");

    let validated_user = match user {
        Some(u) => {
            validate_secret_field("PIA_USER", u.as_str(), true)?;
            Some(RedactedString::from_zeroizing(u))
        }
        None => None,
    };
    let validated_pass = match pass {
        Some(p) => {
            validate_secret_field("PIA_PASS", p.as_str(), false)?;
            Some(RedactedString::from_zeroizing(p))
        }
        None => None,
    };
    let user_pass = match (validated_user, validated_pass) {
        (Some(u), Some(p)) => Some(PiaAuth::UserPass { user: u, pass: p }),
        (Some(_), None) | (None, Some(_)) => {
            return Err(env_err("PIA_USER and PIA_PASS must both be set"));
        }
        (None, None) => None,
    };

    if let Some(tok) = token {
        validate_secret_field("PIA_TOKEN", tok.as_str(), false)?;
        return Ok(PiaAuth::Token(RedactedString::from_zeroizing(tok)));
    }

    user_pass.ok_or_else(|| env_err("PIA_USER and PIA_PASS or PIA_TOKEN must be set in PIA mode"))
}

pub(crate) fn is_disallowed_peer_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast()
}

pub(crate) fn is_disallowed_dns_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast()
}

fn parse_pia_ipv4(key: &str, raw: &str) -> Result<Ipv4Addr, EnvError> {
    let ip: Ipv4Addr = raw
        .parse()
        .map_err(|_| env_err(format!("{key} must be a valid IPv4 address")))?;
    if is_disallowed_peer_ipv4(ip) {
        return Err(env_err(format!("{key} is a disallowed IPv4 address")));
    }
    Ok(ip)
}

fn parse_pia_hostname(key: &str, raw: &str) -> Result<String, EnvError> {
    if !is_valid_pia_hostname(raw) {
        return Err(env_err(format!("{key} must be a valid DNS hostname")));
    }
    Ok(raw.to_string())
}

/// True when `raw` is an ASCII DNS hostname usable as a TLS server name.
pub fn is_valid_pia_hostname(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > 253
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return false;
    }
    matches!(ServerName::try_from(raw), Ok(ServerName::DnsName(_)))
}

fn parse_strict_bool(key: &str, raw: &str) -> Result<bool, EnvError> {
    if raw.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(env_err(format!("{key} must be \"true\" or \"false\"")))
    }
}

fn parse_keepalive_secs(raw: &str) -> Result<u64, EnvError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(env_err(format!(
            "PIA_PF_KEEPALIVE_SECS must be an integer in 1..={MAX_PIA_PF_KEEPALIVE_SECS}"
        )));
    }
    raw.parse::<u64>()
        .ok()
        .filter(|&v| (1..=MAX_PIA_PF_KEEPALIVE_SECS).contains(&v))
        .ok_or_else(|| {
            env_err(format!(
                "PIA_PF_KEEPALIVE_SECS must be an integer in 1..={MAX_PIA_PF_KEEPALIVE_SECS}"
            ))
        })
}

fn parse_pia_dns(raw: &str) -> Result<Vec<Ipv4Addr>, EnvError> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim) {
        if item.is_empty() {
            return Err(env_err(
                "PIA_DNS must be a non-empty comma-separated list of IPv4 addresses",
            ));
        }
        if out.len() >= MAX_PIA_DNS {
            return Err(env_err(format!(
                "PIA_DNS exceeds maximum of {MAX_PIA_DNS} entries"
            )));
        }
        let ip: Ipv4Addr = item
            .parse()
            .map_err(|_| env_err("PIA_DNS contains an invalid IPv4 address"))?;
        if is_disallowed_dns_ipv4(ip) {
            return Err(env_err("PIA_DNS contains a disallowed IPv4 address"));
        }
        out.push(ip);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned(env: &PiaEnv) -> &PiaServers {
        match &env.servers {
            PiaServerSource::Pinned(s) => s,
            PiaServerSource::Region(_) => panic!("expected pinned servers"),
        }
    }

    fn base_user_pass() -> Vec<(&'static str, &'static str)> {
        vec![
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "lon401.privacy.network"),
            ("PIA_USER", "p1234567"),
            ("PIA_PASS", "super-secret-pass"),
        ]
    }

    #[test]
    fn valid_defaults_and_debug_redacts_secrets() {
        let env = PiaEnv::from_pairs(base_user_pass()).unwrap();
        let s = pinned(&env);
        assert_eq!(s.server_ip, Ipv4Addr::new(198, 51, 100, 10));
        assert_eq!(s.server_cn, "lon401.privacy.network");
        assert_eq!(s.meta_ip, s.server_ip);
        assert_eq!(s.meta_cn, s.server_cn);
        assert_eq!(env.auth_port, 443);
        assert_eq!(env.wg_api_port, 1337);
        assert!(env.pf_enabled);
        assert_eq!(env.pf_port, 19999);
        assert_eq!(env.port_file, PathBuf::from("/run/vpn/forwarded_port"));
        assert_eq!(env.pf_keepalive_secs, 900);
        assert_eq!(env.ca_cert_path, None);
        assert_eq!(env.dns, None);

        let dbg = format!("{env:?}");
        assert!(!dbg.contains("p1234567"));
        assert!(!dbg.contains("super-secret-pass"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn token_auth_and_all_optional_overrides_parse() {
        let env = PiaEnv::from_pairs([
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "wg01"),
            ("PIA_META_IP", "203.0.113.5"),
            ("PIA_META_CN", "www.privateinternetaccess.com"),
            ("PIA_TOKEN", "tok_abc123+=/"),
            ("PIA_AUTH_PORT", "8443"),
            ("PIA_WG_API_PORT", "2337"),
            ("PIA_PF_ENABLED", "FaLsE"),
            ("PIA_PF_PORT", "29999"),
            ("PIA_PORT_FILE", "/var/run/pia/port"),
            ("PIA_PF_KEEPALIVE_SECS", "120"),
            ("PIA_CA_CERT", "/etc/pia/ca.crt"),
            ("PIA_DNS", "10.0.0.242, 10.0.0.243"),
        ])
        .unwrap();
        assert_eq!(pinned(&env).meta_ip, Ipv4Addr::new(203, 0, 113, 5));
        assert_eq!(pinned(&env).meta_cn, "www.privateinternetaccess.com");
        assert_eq!(env.auth_port, 8443);
        assert_eq!(env.wg_api_port, 2337);
        assert!(!env.pf_enabled);
        assert_eq!(env.pf_port, 29999);
        assert_eq!(env.port_file, PathBuf::from("/var/run/pia/port"));
        assert_eq!(env.pf_keepalive_secs, 120);
        assert_eq!(env.ca_cert_path, Some(PathBuf::from("/etc/pia/ca.crt")));
        assert_eq!(
            env.dns,
            Some(vec![
                Ipv4Addr::new(10, 0, 0, 242),
                Ipv4Addr::new(10, 0, 0, 243)
            ])
        );
        let dbg = format!("{env:?}");
        assert!(!dbg.contains("tok_abc123"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn unknown_pia_key_rejected() {
        let mut pairs = base_user_pass();
        pairs.push(("PIA_SEREVR_IP", "198.51.100.99"));
        let err = PiaEnv::from_pairs(pairs).unwrap_err();
        assert!(err.to_string().contains("PIA_SEREVR_IP"));
        assert!(!err.to_string().contains("198.51.100.99"));
    }

    #[test]
    fn ip_and_hostname_validation_rejects_bad_values_without_echo() {
        for bad_ip in [
            "",
            "0.0.0.0",
            "127.0.0.1",
            "127.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "secret_bad_ip.example",
        ] {
            let err = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", bad_ip),
                ("PIA_SERVER_CN", "cn.example"),
                ("PIA_TOKEN", "tok"),
            ])
            .unwrap_err();
            assert!(!err.to_string().contains("secret_bad_ip"));

            let err_meta = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", "198.51.100.10"),
                ("PIA_SERVER_CN", "cn.example"),
                ("PIA_META_IP", bad_ip),
                ("PIA_TOKEN", "tok"),
            ])
            .unwrap_err();
            assert!(!err_meta.to_string().contains("secret_bad_ip"));
        }

        let overlong = "a".repeat(254);
        let overlong_label = format!("{}.example.com", "a".repeat(64));
        for bad_cn in [
            "",
            ".leading.dot",
            "trailing.dot.",
            "double..dot",
            "bad host",
            "bad/slash",
            "*.wildcard.com",
            "198.51.100.10",
            overlong.as_str(),
            overlong_label.as_str(),
            "secret_bad_cn!",
        ] {
            let err = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", "198.51.100.10"),
                ("PIA_SERVER_CN", bad_cn),
                ("PIA_TOKEN", "tok"),
            ])
            .unwrap_err();
            assert!(!err.to_string().contains("secret_bad_cn"), "{bad_cn}");
        }
    }

    #[test]
    fn credentials_validation_fails_closed_without_echo() {
        // Missing all creds
        assert!(PiaEnv::from_pairs([
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "cn.example"),
        ])
        .is_err());

        // User without pass, pass without user
        assert!(PiaEnv::from_pairs([
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "cn.example"),
            ("PIA_USER", "u"),
        ])
        .is_err());
        assert!(PiaEnv::from_pairs([
            ("PIA_SERVER_IP", "198.51.100.10"),
            ("PIA_SERVER_CN", "cn.example"),
            ("PIA_PASS", "p"),
        ])
        .is_err());

        // Empty, control chars, colon in user
        for bad in ["", "secret\r", "secret\n", "secret\0", "user:colon"] {
            let err = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", "198.51.100.10"),
                ("PIA_SERVER_CN", "cn.example"),
                ("PIA_USER", bad),
                ("PIA_PASS", "goodpass"),
            ])
            .unwrap_err();
            assert!(!err.to_string().contains("secret"));
            assert!(!err.to_string().contains("colon"));
        }

        for bad in ["", "secret\r", "secret\n", "secret\0"] {
            let err_p = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", "198.51.100.10"),
                ("PIA_SERVER_CN", "cn.example"),
                ("PIA_USER", "gooduser"),
                ("PIA_PASS", bad),
            ])
            .unwrap_err();
            assert!(!err_p.to_string().contains("secret"));

            let err_t = PiaEnv::from_pairs([
                ("PIA_SERVER_IP", "198.51.100.10"),
                ("PIA_SERVER_CN", "cn.example"),
                ("PIA_TOKEN", bad),
            ])
            .unwrap_err();
            assert!(!err_t.to_string().contains("secret"));
        }
    }

    #[test]
    fn ports_booleans_paths_keepalive_and_dns_reject_invalid_values() {
        for key in ["PIA_AUTH_PORT", "PIA_WG_API_PORT", "PIA_PF_PORT"] {
            for bad in ["", "0", "+443", "443 ", "65536", "abc"] {
                assert!(
                    PiaEnv::from_pairs([
                        ("PIA_SERVER_IP", "198.51.100.10"),
                        ("PIA_SERVER_CN", "cn.example"),
                        ("PIA_TOKEN", "tok"),
                        (key, bad),
                    ])
                    .is_err(),
                    "{key}={bad}"
                );
            }
        }

        for bad_bool in ["", "1", "0", "yes", "no", " true"] {
            assert!(
                PiaEnv::from_pairs([
                    ("PIA_SERVER_IP", "198.51.100.10"),
                    ("PIA_SERVER_CN", "cn.example"),
                    ("PIA_TOKEN", "tok"),
                    ("PIA_PF_ENABLED", bad_bool),
                ])
                .is_err(),
                "{bad_bool}"
            );
        }

        for bad_port_file in [
            "",
            "relative/port",
            "/",
            "/forwarded_port",
            "/run/vpn/",
            "/run/../etc/port",
            "/run/vpn/port\0",
        ] {
            assert!(
                PiaEnv::from_pairs([
                    ("PIA_SERVER_IP", "198.51.100.10"),
                    ("PIA_SERVER_CN", "cn.example"),
                    ("PIA_TOKEN", "tok"),
                    ("PIA_PORT_FILE", bad_port_file),
                ])
                .is_err(),
                "{bad_port_file}"
            );
        }

        for bad_ka in ["", "0", "3601", "+60", "abc"] {
            assert!(
                PiaEnv::from_pairs([
                    ("PIA_SERVER_IP", "198.51.100.10"),
                    ("PIA_SERVER_CN", "cn.example"),
                    ("PIA_TOKEN", "tok"),
                    ("PIA_PF_KEEPALIVE_SECS", bad_ka),
                ])
                .is_err(),
                "{bad_ka}"
            );
        }

        for bad_ca in ["", "/etc/pia/", "/etc/../ca.crt", "/etc/ca.crt\0"] {
            assert!(
                PiaEnv::from_pairs([
                    ("PIA_SERVER_IP", "198.51.100.10"),
                    ("PIA_SERVER_CN", "cn.example"),
                    ("PIA_TOKEN", "tok"),
                    ("PIA_CA_CERT", bad_ca),
                ])
                .is_err(),
                "{bad_ca}"
            );
        }

        let nine_dns = (1..=9)
            .map(|i| format!("10.0.0.{i}"))
            .collect::<Vec<_>>()
            .join(",");
        for bad_dns in [
            "",
            "10.0.0.1,",
            ",10.0.0.1",
            "10.0.0.1,,10.0.0.2",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "2001:db8::1",
            nine_dns.as_str(),
        ] {
            assert!(
                PiaEnv::from_pairs([
                    ("PIA_SERVER_IP", "198.51.100.10"),
                    ("PIA_SERVER_CN", "cn.example"),
                    ("PIA_TOKEN", "tok"),
                    ("PIA_DNS", bad_dns),
                ])
                .is_err(),
                "{bad_dns}"
            );
        }
    }
}
