//! `PIA_REGION`: picks the WireGuard and meta servers of a region from PIA's
//! RSA-signed server list. The PIA signature is the root of trust; TLS to the
//! list host is defense in depth.

use std::fmt;
use std::net::Ipv4Addr;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::signature::Verifier as _;
use serde::Deserialize;
use sha2::Sha256;

use crate::pia::config::{is_disallowed_peer_ipv4, is_valid_pia_hostname, PiaServers};

/// Host serving PIA's server list (public WebPKI certificate).
pub const SERVERLIST_HOST: &str = "serverlist.piaservers.net";

/// Path of the v6 server list: JSON, a blank line, then a base64 signature.
pub const SERVERLIST_PATH: &str = "/vpninfo/servers/v6";

/// Upper bound for the signed list (the live list was 184 KB on 2026-12-09).
pub const MAX_SERVERLIST_BYTES: usize = 1 << 20;

/// PIA's server-list signing key (RSA-2048, SHA-256 PKCS#1 v1.5), as shipped
/// in `pia-foss/desktop` `daemon/src/environment.cpp`.
pub const EMBEDDED_SERVERLIST_PUBKEY_PEM: &str = include_str!("serverlist.rsa.2048.pub.pem");

const MAX_REGION_ID_LEN: usize = 64;

/// Errors while verifying the server list or picking a region.
#[derive(Debug, PartialEq, Eq)]
pub enum RegionError {
    InvalidRegionId,
    PublicKey,
    MissingSignature,
    BadSignature,
    InvalidJson,
    UnknownRegion(String),
    Offline(String),
    NoPortForwarding(String),
    NoServer(String, &'static str),
    InvalidServer(String, &'static str),
}

impl fmt::Display for RegionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegionError::InvalidRegionId => f.write_str("invalid PIA region id"),
            RegionError::PublicKey => f.write_str("invalid server-list public key"),
            RegionError::MissingSignature => f.write_str("server list has no signature"),
            RegionError::BadSignature => f.write_str("server list signature does not verify"),
            RegionError::InvalidJson => f.write_str("server list JSON is invalid"),
            RegionError::UnknownRegion(r) => write!(f, "PIA region {r} is not in the server list"),
            RegionError::Offline(r) => write!(f, "PIA region {r} is offline"),
            RegionError::NoPortForwarding(r) => write!(
                f,
                "PIA region {r} does not support port forwarding; pick another region or set PIA_PF_ENABLED=false"
            ),
            RegionError::NoServer(r, group) => write!(f, "PIA region {r} has no {group} server"),
            RegionError::InvalidServer(r, group) => {
                write!(f, "PIA region {r} has an invalid {group} server")
            }
        }
    }
}

impl std::error::Error for RegionError {}

/// A validated PIA region id (`[a-z0-9_-]`, 1..=64 bytes), such as `br`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PiaRegionId(String);

impl PiaRegionId {
    /// Parses a region id; the error never echoes the input.
    pub fn parse(raw: &str) -> Result<Self, RegionError> {
        let ok = !raw.is_empty()
            && raw.len() <= MAX_REGION_ID_LEN
            && raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(RegionError::InvalidRegionId)
        }
    }

    /// The region id.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The key that verifies server-list signatures.
#[derive(Clone, Debug)]
pub struct ServerListKey(VerifyingKey<Sha256>);

impl ServerListKey {
    /// Parses an RSA `SubjectPublicKeyInfo` PEM (`BEGIN PUBLIC KEY`).
    pub fn from_pem(pem: &str) -> Result<Self, RegionError> {
        let key =
            rsa::PublicKey::from_public_key_pem(pem.trim()).map_err(|_| RegionError::PublicKey)?;
        Ok(Self(VerifyingKey::new(key)))
    }

    /// PIA's embedded signing key.
    pub fn embedded() -> Result<Self, RegionError> {
        Self::from_pem(EMBEDDED_SERVERLIST_PUBKEY_PEM)
    }
}

/// Splits `raw` into JSON and signature at the first blank line, verifies the
/// signature over the JSON bytes, and returns the JSON. Fails closed.
pub fn verify_signed_list<'a>(raw: &'a [u8], key: &ServerListKey) -> Result<&'a [u8], RegionError> {
    let sep = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or(RegionError::MissingSignature)?;
    let (json, rest) = raw.split_at(sep);
    let b64: Vec<u8> = rest
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return Err(RegionError::MissingSignature);
    }
    let sig_bytes = STANDARD
        .decode(&b64)
        .map_err(|_| RegionError::BadSignature)?;
    let sig = Signature::try_from(sig_bytes.as_slice()).map_err(|_| RegionError::BadSignature)?;
    key.0
        .verify(json, &sig)
        .map_err(|_| RegionError::BadSignature)?;
    Ok(json)
}

/// Regions stay raw so one malformed region elsewhere in the list cannot
/// break the pick; only the requested one is deserialized.
#[derive(Deserialize)]
struct ServerList {
    regions: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct Region {
    #[serde(default)]
    port_forward: bool,
    #[serde(default)]
    offline: bool,
    servers: RegionServers,
}

#[derive(Deserialize)]
struct RegionServers {
    #[serde(default)]
    wg: Vec<Server>,
    #[serde(default)]
    meta: Vec<Server>,
}

#[derive(Deserialize)]
struct Server {
    ip: String,
    cn: String,
}

/// Picks the first `wg` and first `meta` server of `region` from verified
/// list JSON. With `require_pf`, the region must support port forwarding.
pub fn select_region(
    json: &[u8],
    region: &PiaRegionId,
    require_pf: bool,
) -> Result<PiaServers, RegionError> {
    let list: ServerList = serde_json::from_slice(json).map_err(|_| RegionError::InvalidJson)?;
    let id = region.as_str();
    let raw = list
        .regions
        .into_iter()
        .find(|r| r.get("id").and_then(serde_json::Value::as_str) == Some(id))
        .ok_or_else(|| RegionError::UnknownRegion(id.to_owned()))?;
    let found = Region::deserialize(raw).map_err(|_| RegionError::InvalidJson)?;
    if found.offline {
        return Err(RegionError::Offline(id.to_owned()));
    }
    if require_pf && !found.port_forward {
        return Err(RegionError::NoPortForwarding(id.to_owned()));
    }
    let (server_ip, server_cn) = first_server(id, &found.servers.wg, "wg")?;
    let (meta_ip, meta_cn) = first_server(id, &found.servers.meta, "meta")?;
    Ok(PiaServers {
        server_ip,
        server_cn,
        meta_ip,
        meta_cn,
    })
}

fn first_server(
    region: &str,
    servers: &[Server],
    group: &'static str,
) -> Result<(Ipv4Addr, String), RegionError> {
    let s = servers
        .first()
        .ok_or_else(|| RegionError::NoServer(region.to_owned(), group))?;
    let invalid = || RegionError::InvalidServer(region.to_owned(), group);
    let ip: Ipv4Addr = s.ip.parse().map_err(|_| invalid())?;
    if is_disallowed_peer_ipv4(ip) || !is_valid_pia_hostname(&s.cn) {
        return Err(invalid());
    }
    Ok((ip, s.cn.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIGNED: &[u8] = include_bytes!("../../tests/fixtures/serverlist/list.signed");
    const TEST_PUB: &str = include_str!("../../tests/fixtures/serverlist/test.pub.pem");
    const OTHER_PUB: &str = include_str!("../../tests/fixtures/serverlist/other.pub.pem");

    fn verified() -> &'static [u8] {
        let key = ServerListKey::from_pem(TEST_PUB).unwrap();
        verify_signed_list(SIGNED, &key).unwrap()
    }

    fn id(s: &str) -> PiaRegionId {
        PiaRegionId::parse(s).unwrap()
    }

    #[test]
    fn embedded_pia_key_parses() {
        ServerListKey::embedded().unwrap();
    }

    #[test]
    fn good_signature_verifies_and_returns_json_only() {
        let json = verified();
        assert!(json.starts_with(b"{\"groups\""));
        assert!(json.ends_with(b"}"));
    }

    #[test]
    fn tampered_list_fails() {
        let mut raw = SIGNED.to_vec();
        let pos = raw.windows(13).position(|w| w == b"198.51.100.10").unwrap();
        raw[pos + 12] = b'9';
        let key = ServerListKey::from_pem(TEST_PUB).unwrap();
        assert_eq!(
            verify_signed_list(&raw, &key),
            Err(RegionError::BadSignature)
        );
    }

    #[test]
    fn wrong_key_fails() {
        let key = ServerListKey::from_pem(OTHER_PUB).unwrap();
        assert_eq!(
            verify_signed_list(SIGNED, &key),
            Err(RegionError::BadSignature)
        );
        let pia = ServerListKey::embedded().unwrap();
        assert_eq!(
            verify_signed_list(SIGNED, &pia),
            Err(RegionError::BadSignature)
        );
    }

    #[test]
    fn missing_or_garbage_signature_fails() {
        let key = ServerListKey::from_pem(TEST_PUB).unwrap();
        let json_only = &SIGNED[..SIGNED.windows(2).position(|w| w == b"\n\n").unwrap()];
        assert_eq!(
            verify_signed_list(json_only, &key),
            Err(RegionError::MissingSignature)
        );
        let mut blank_sig = json_only.to_vec();
        blank_sig.extend_from_slice(b"\n\n\n");
        assert_eq!(
            verify_signed_list(&blank_sig, &key),
            Err(RegionError::MissingSignature)
        );
        let mut garbage = json_only.to_vec();
        garbage.extend_from_slice(b"\n\n!!not-base64!!");
        assert_eq!(
            verify_signed_list(&garbage, &key),
            Err(RegionError::BadSignature)
        );
        assert_eq!(
            ServerListKey::from_pem("nope").unwrap_err(),
            RegionError::PublicKey
        );
    }

    #[test]
    fn region_pick_uses_first_wg_and_meta_server() {
        let s = select_region(verified(), &id("br"), true).unwrap();
        assert_eq!(
            s,
            PiaServers {
                server_ip: Ipv4Addr::new(198, 51, 100, 10),
                server_cn: "saopaulo401".into(),
                meta_ip: Ipv4Addr::new(198, 51, 100, 20),
                meta_cn: "saopaulo401".into(),
            }
        );
    }

    #[test]
    fn region_pick_failures_are_specific() {
        let json = verified();
        assert_eq!(
            select_region(json, &id("xx"), false),
            Err(RegionError::UnknownRegion("xx".into()))
        );
        assert_eq!(
            select_region(json, &id("gone"), false),
            Err(RegionError::Offline("gone".into()))
        );
        assert_eq!(
            select_region(json, &id("us_florida"), true),
            Err(RegionError::NoPortForwarding("us_florida".into()))
        );
        assert!(select_region(json, &id("us_florida"), false).is_ok());
        assert_eq!(
            select_region(json, &id("nowg"), false),
            Err(RegionError::NoServer("nowg".into(), "wg"))
        );
        assert_eq!(
            select_region(b"[]", &id("br"), false),
            Err(RegionError::InvalidJson)
        );
    }

    #[test]
    fn invalid_server_entries_are_rejected() {
        for (ip, cn) in [
            ("0.0.0.0", "ok401"),
            ("not-ip", "ok401"),
            ("198.51.100.1", "bad cn"),
        ] {
            let json = format!(
                r#"{{"regions":[{{"id":"r","servers":{{"wg":[{{"ip":"{ip}","cn":"{cn}"}}],"meta":[{{"ip":"198.51.100.2","cn":"m"}}]}}}}]}}"#
            );
            assert_eq!(
                select_region(json.as_bytes(), &id("r"), false),
                Err(RegionError::InvalidServer("r".into(), "wg"))
            );
        }
    }

    #[test]
    fn a_malformed_other_region_does_not_break_the_pick() {
        let json = br#"{"regions":[
            {"id":"broken","servers":{"wg":[{"ip":"198.51.100.9"}]}},
            {"id":"noservers"},
            {"id":"r","servers":{"wg":[{"ip":"198.51.100.1","cn":"w"}],"meta":[{"ip":"198.51.100.2","cn":"m"}]}}
        ]}"#;
        assert!(select_region(json, &id("r"), false).is_ok());
        assert_eq!(
            select_region(json, &id("broken"), false),
            Err(RegionError::InvalidJson)
        );
    }

    #[test]
    fn region_id_validation() {
        for ok in ["br", "us_florida", "de-frankfurt", "a1"] {
            assert_eq!(PiaRegionId::parse(ok).unwrap().as_str(), ok);
        }
        let long = "a".repeat(65);
        for bad in ["", "BR", "br ", "b/r", "br\n", long.as_str()] {
            assert_eq!(PiaRegionId::parse(bad), Err(RegionError::InvalidRegionId));
        }
    }
}
