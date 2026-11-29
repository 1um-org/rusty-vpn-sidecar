//! WireGuard configuration types and the `wg-quick`-style parser.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use base64::engine::general_purpose::STANDARD;
use base64::{DecodeSliceError, Engine as _};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A 32-byte WireGuard key. Debug never prints the bytes and memory is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Key(pub [u8; 32]);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(\"[REDACTED]\")")
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Interface {
    pub private_key: Key,
    #[zeroize(skip)]
    pub addresses: Vec<IpCidr>,
    #[zeroize(skip)]
    pub dns: Vec<IpAddr>,
    #[zeroize(skip)]
    pub mtu: Option<u16>,
}

impl fmt::Debug for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Interface")
            .field("private_key", &"[REDACTED]")
            .field("addresses", &self.addresses)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Peer {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    #[zeroize(skip)]
    pub endpoint: SocketAddr,
    #[zeroize(skip)]
    pub allowed_ips: Vec<IpCidr>,
    #[zeroize(skip)]
    pub persistent_keepalive: Option<u16>,
}

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("public_key", &self.public_key)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("endpoint", &self.endpoint)
            .field("allowed_ips", &self.allowed_ips)
            .field("persistent_keepalive", &self.persistent_keepalive)
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct WgConfig {
    pub interface: Interface,
    pub peer: Peer,
}

impl fmt::Debug for WgConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgConfig")
            .field("interface", &self.interface)
            .field("peer", &self.peer)
            .finish()
    }
}

impl WgConfig {
    /// Validates all semantic invariants of a WireGuard configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_non_zero_key(0, "PrivateKey", &self.interface.private_key)?;
        validate_addresses(0, &self.interface.addresses)?;
        validate_dns(0, &self.interface.dns)?;
        if let Some(mtu) = self.interface.mtu {
            validate_mtu(0, mtu)?;
        }
        validate_non_zero_key(0, "PublicKey", &self.peer.public_key)?;
        if let Some(psk) = &self.peer.preshared_key {
            validate_non_zero_key(0, "PresharedKey", psk)?;
        }
        validate_endpoint(0, self.peer.endpoint)?;
        validate_allowed_ips(0, &self.peer.allowed_ips)?;
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ConfigError {
    pub line: usize,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ConfigError {}

fn err(line: usize, message: impl Into<String>) -> ConfigError {
    ConfigError {
        line,
        message: message.into(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Interface,
    Peer,
}

#[derive(Default)]
struct RawInterface {
    header_line: usize,
    private_key: Option<Key>,
    addresses: Option<Vec<IpCidr>>,
    dns: Option<Vec<IpAddr>>,
    mtu: Option<u16>,
}

#[derive(Default)]
struct RawPeer {
    header_line: usize,
    public_key: Option<Key>,
    preshared_key: Option<Key>,
    endpoint: Option<SocketAddr>,
    allowed_ips: Option<Vec<IpCidr>>,
    persistent_keepalive: Option<u16>,
}

/// Parses WireGuard config text (`wg-quick` format). Fails closed: unknown
/// keys or sections, duplicate keys and keys outside a section are errors.
/// Key material is never included in error messages.
pub fn parse(text: &str) -> Result<WgConfig, ConfigError> {
    let mut section: Option<Section> = None;
    let mut interface: Option<RawInterface> = None;
    let mut peer: Option<RawPeer> = None;
    let mut seen_keys: HashSet<String> = HashSet::new();

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let content = strip_comment(raw).trim();
        if content.is_empty() {
            continue;
        }

        if let Some(rest) = content.strip_prefix('[') {
            let name = rest
                .strip_suffix(']')
                .ok_or_else(|| err(line_no, "malformed section header"))?
                .trim();
            if name.eq_ignore_ascii_case("Interface") {
                if interface.is_some() {
                    return Err(err(line_no, "duplicate [Interface] section"));
                }
                interface = Some(RawInterface {
                    header_line: line_no,
                    ..Default::default()
                });
                section = Some(Section::Interface);
            } else if name.eq_ignore_ascii_case("Peer") {
                if peer.is_some() {
                    return Err(err(
                        line_no,
                        "more than one [Peer] section; exactly one is required",
                    ));
                }
                peer = Some(RawPeer {
                    header_line: line_no,
                    ..Default::default()
                });
                section = Some(Section::Peer);
            } else {
                return Err(err(line_no, format!("unknown section [{name}]")));
            }
            seen_keys.clear();
            continue;
        }

        let (key, value) = content
            .split_once('=')
            .ok_or_else(|| err(line_no, "expected `key = value` or a [section] header"))?;
        let key = key.trim();
        let value = value.trim();

        let Some(sec) = section else {
            return Err(err(
                line_no,
                format!("key {key} appears before any section"),
            ));
        };
        let lkey = key.to_ascii_lowercase();
        if !seen_keys.insert(lkey.clone()) {
            return Err(err(line_no, format!("duplicate key {key}")));
        }

        match sec {
            Section::Interface => {
                let iface = interface.as_mut().expect("section implies interface");
                match lkey.as_str() {
                    "privatekey" => {
                        iface.private_key = Some(parse_key(line_no, "PrivateKey", value)?)
                    }
                    "address" => {
                        let items = split_list(line_no, "Address", value)?;
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            out.push(parse_cidr(line_no, "Address", item)?);
                        }
                        validate_addresses(line_no, &out)?;
                        iface.addresses = Some(out);
                    }
                    "dns" => {
                        let items = split_list(line_no, "DNS", value)?;
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            let ip = item
                                .parse::<IpAddr>()
                                .map_err(|_| err(line_no, "DNS entry is not a valid IP address"))?;
                            out.push(ip);
                        }
                        validate_dns(line_no, &out)?;
                        iface.dns = Some(out);
                    }
                    "mtu" => {
                        let mtu = if value.bytes().all(|b| b.is_ascii_digit()) {
                            value.parse::<u16>().ok()
                        } else {
                            None
                        }
                        .ok_or_else(|| err(line_no, "MTU must be an integer 1280..=9000"))?;
                        validate_mtu(line_no, mtu)?;
                        iface.mtu = Some(mtu);
                    }
                    _ => return Err(err(line_no, format!("unknown key {key} in [Interface]"))),
                }
            }
            Section::Peer => {
                let p = peer.as_mut().expect("section implies peer");
                match lkey.as_str() {
                    "publickey" => p.public_key = Some(parse_key(line_no, "PublicKey", value)?),
                    "presharedkey" => {
                        p.preshared_key = Some(parse_key(line_no, "PresharedKey", value)?)
                    }
                    "endpoint" => p.endpoint = Some(parse_endpoint(line_no, value)?),
                    "allowedips" => {
                        let items = split_list(line_no, "AllowedIPs", value)?;
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            out.push(parse_cidr(line_no, "AllowedIPs", item)?);
                        }
                        validate_allowed_ips(line_no, &out)?;
                        p.allowed_ips = Some(out);
                    }
                    "persistentkeepalive" => {
                        p.persistent_keepalive = if value.eq_ignore_ascii_case("off") {
                            None
                        } else {
                            let parsed = if value.bytes().all(|b| b.is_ascii_digit()) {
                                value.parse::<u16>().ok()
                            } else {
                                None
                            };
                            match parsed {
                                Some(0) => None,
                                Some(n) => Some(n),
                                None => {
                                    return Err(err(
                                        line_no,
                                        "PersistentKeepalive must be 0..=65535 or off",
                                    ))
                                }
                            }
                        }
                    }
                    _ => return Err(err(line_no, format!("unknown key {key} in [Peer]"))),
                }
            }
        }
    }

    let iface = interface.ok_or_else(|| err(0, "missing [Interface] section"))?;
    let peer = peer.ok_or_else(|| err(0, "missing [Peer] section; exactly one is required"))?;

    let missing = |section: &str, header: usize, key: &str| {
        err(header, format!("missing required key {key} in [{section}]"))
    };
    let interface = Interface {
        private_key: iface
            .private_key
            .ok_or_else(|| missing("Interface", iface.header_line, "PrivateKey"))?,
        addresses: iface
            .addresses
            .ok_or_else(|| missing("Interface", iface.header_line, "Address"))?,
        dns: iface
            .dns
            .ok_or_else(|| missing("Interface", iface.header_line, "DNS"))?,
        mtu: iface.mtu,
    };
    let peer = Peer {
        public_key: peer
            .public_key
            .ok_or_else(|| missing("Peer", peer.header_line, "PublicKey"))?,
        preshared_key: peer.preshared_key,
        endpoint: peer
            .endpoint
            .ok_or_else(|| missing("Peer", peer.header_line, "Endpoint"))?,
        allowed_ips: peer
            .allowed_ips
            .ok_or_else(|| missing("Peer", peer.header_line, "AllowedIPs"))?,
        persistent_keepalive: peer.persistent_keepalive,
    };
    Ok(WgConfig { interface, peer })
}

/// Removes a `#` or `;` comment. Base64 keys and IP syntax never contain these.
fn strip_comment(line: &str) -> &str {
    match line.find(['#', ';']) {
        Some(i) => &line[..i],
        None => line,
    }
}

fn validate_non_zero_key(line: usize, name: &str, key: &Key) -> Result<(), ConfigError> {
    if key.0 == [0u8; 32] {
        return Err(err(line, format!("{name} must not be all zeros")));
    }
    Ok(())
}

fn validate_addresses(line: usize, addrs: &[IpCidr]) -> Result<(), ConfigError> {
    let mut has_v4 = false;
    for c in addrs {
        if let IpAddr::V4(v4) = c.addr {
            has_v4 = true;
            if v4.is_unspecified() || !(1..=32).contains(&c.prefix) {
                return Err(err(
                    line,
                    "Address IPv4 CIDR must have a non-unspecified address and prefix 1..=32",
                ));
            }
        }
    }
    if !has_v4 {
        return Err(err(line, "Address must contain at least one IPv4 address"));
    }
    Ok(())
}

fn validate_dns(line: usize, dns: &[IpAddr]) -> Result<(), ConfigError> {
    let mut has_v4 = false;
    for ip in dns {
        if let IpAddr::V4(v4) = ip {
            has_v4 = true;
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return Err(err(line, "DNS entry has a disallowed IPv4 address"));
            }
        }
    }
    if !has_v4 {
        return Err(err(line, "DNS must contain at least one IPv4 address"));
    }
    Ok(())
}

fn validate_mtu(line: usize, mtu: u16) -> Result<(), ConfigError> {
    if !(1280..=9000).contains(&mtu) {
        return Err(err(line, "MTU must be 1280..=9000"));
    }
    Ok(())
}

fn validate_endpoint(line: usize, endpoint: SocketAddr) -> Result<(), ConfigError> {
    let SocketAddr::V4(v4) = endpoint else {
        return Err(err(line, "Endpoint must be an IPv4 ip:port"));
    };
    if v4.port() == 0 {
        return Err(err(line, "Endpoint port must not be 0"));
    }
    let ip = *v4.ip();
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
        return Err(err(line, "Endpoint IPv4 address is disallowed"));
    }
    Ok(())
}

fn validate_allowed_ips(line: usize, allowed_ips: &[IpCidr]) -> Result<(), ConfigError> {
    if !allowed_ips.iter().any(|c| c.addr.is_ipv4()) {
        return Err(err(line, "AllowedIPs must contain at least one IPv4 CIDR"));
    }
    Ok(())
}

/// Decodes a standard-base64 32-byte non-zero WireGuard key without echoing
/// key material in any error message.
pub fn parse_key_str(name: &str, value: &str) -> Result<Key, ConfigError> {
    parse_key(0, name, value)
}

fn parse_key(line: usize, name: &str, value: &str) -> Result<Key, ConfigError> {
    let mut buf = Zeroizing::new([0u8; 48]);
    let n = match STANDARD.decode_slice(value, &mut *buf) {
        Ok(n) => n,
        Err(DecodeSliceError::OutputSliceTooSmall) => {
            return Err(err(line, format!("{name} must decode to exactly 32 bytes")));
        }
        Err(DecodeSliceError::DecodeError(_)) => {
            return Err(err(line, format!("{name} is not valid base64")));
        }
    };
    if n != 32 {
        return Err(err(line, format!("{name} must decode to exactly 32 bytes")));
    }
    let mut key = Key([0u8; 32]);
    key.0.copy_from_slice(&buf[..32]);
    validate_non_zero_key(line, name, &key)?;
    Ok(key)
}

fn split_list<'a>(line: usize, name: &str, value: &'a str) -> Result<Vec<&'a str>, ConfigError> {
    let items: Vec<&str> = value.split(',').map(str::trim).collect();
    if items.iter().any(|s| s.is_empty()) {
        return Err(err(line, format!("{name} has an empty entry")));
    }
    Ok(items)
}

fn parse_cidr(line: usize, name: &str, item: &str) -> Result<IpCidr, ConfigError> {
    let bad = || err(line, format!("invalid CIDR in {name}"));
    let (addr_s, prefix_s) = match item.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (item, None),
    };
    let addr: IpAddr = addr_s.parse().map_err(|_| bad())?;
    let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_s {
        None => max,
        Some(p) => p
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| p.parse::<u8>().ok())
            .flatten()
            .filter(|&n| n <= max)
            .ok_or_else(bad)?,
    };
    Ok(IpCidr { addr, prefix })
}

fn parse_endpoint(line: usize, value: &str) -> Result<SocketAddr, ConfigError> {
    if value.starts_with('[') {
        return Err(err(line, "Endpoint must be an IPv4 ip:port"));
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| err(line, "Endpoint must be ip:port"))?;
    if host.contains(':') {
        return Err(err(line, "Endpoint must be an IPv4 ip:port"));
    }
    let ip: Ipv4Addr = host.parse().map_err(|_| {
        err(
            line,
            "Endpoint must be an IP address, not a hostname: no DNS lookup is done outside the tunnel",
        )
    })?;
    let port: u16 = port
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| port.parse().ok())
        .flatten()
        .ok_or_else(|| err(line, "Endpoint port is not a valid port"))?;
    let sa = SocketAddr::V4(SocketAddrV4::new(ip, port));
    validate_endpoint(line, sa)?;
    Ok(sa)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_key_str_validates_base64_length_and_nonzero_without_echoing_input() {
        let valid_b64 = STANDARD.encode([7u8; 32]);
        assert_eq!(
            parse_key_str("server_key", &valid_b64).unwrap().0,
            [7u8; 32]
        );

        let zero_b64 = STANDARD.encode([0u8; 32]);
        assert!(parse_key_str("server_key", &zero_b64).is_err());

        let short_b64 = STANDARD.encode([7u8; 31]);
        assert!(parse_key_str("server_key", &short_b64).is_err());

        let long_b64 = STANDARD.encode([7u8; 64]);
        assert!(parse_key_str("server_key", &long_b64).is_err());

        let bad_b64 = "not-valid-b64-SECRET_VAL!";
        let err = parse_key_str("server_key", bad_b64).unwrap_err();
        assert!(!err.to_string().contains("SECRET_VAL"));
    }
}
