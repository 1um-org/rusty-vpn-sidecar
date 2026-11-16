//! WireGuard configuration types and the `wg-quick`-style parser.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

/// A 32-byte WireGuard key. Debug never prints the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(pub [u8; 32]);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Interface {
    pub private_key: Key,
    pub addresses: Vec<IpCidr>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u16>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    pub public_key: Key,
    pub preshared_key: Option<Key>,
    pub endpoint: SocketAddr,
    pub allowed_ips: Vec<IpCidr>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct WgConfig {
    pub interface: Interface,
    pub peer: Peer,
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
    ConfigError { line, message: message.into() }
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
                interface = Some(RawInterface { header_line: line_no, ..Default::default() });
                section = Some(Section::Interface);
            } else if name.eq_ignore_ascii_case("Peer") {
                if peer.is_some() {
                    return Err(err(
                        line_no,
                        "more than one [Peer] section; exactly one is required",
                    ));
                }
                peer = Some(RawPeer { header_line: line_no, ..Default::default() });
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
            return Err(err(line_no, format!("key {key} appears before any section")));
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
                        iface.addresses = Some(out);
                    }
                    "dns" => {
                        let items = split_list(line_no, "DNS", value)?;
                        let mut out = Vec::with_capacity(items.len());
                        for item in items {
                            let ip = item.parse::<IpAddr>().map_err(|_| {
                                err(line_no, format!("DNS entry '{item}' is not an IP address"))
                            })?;
                            out.push(ip);
                        }
                        iface.dns = Some(out);
                    }
                    "mtu" => {
                        iface.mtu = Some(value.parse::<u16>().map_err(|_| {
                            err(line_no, format!("MTU '{value}' is not a number 0..=65535"))
                        })?)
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
                        p.allowed_ips = Some(out);
                    }
                    "persistentkeepalive" => {
                        p.persistent_keepalive = if value.eq_ignore_ascii_case("off") {
                            None
                        } else {
                            match value.parse::<u16>() {
                                Ok(0) => None,
                                Ok(n) => Some(n),
                                Err(_) => {
                                    return Err(err(
                                        line_no,
                                        format!(
                                            "PersistentKeepalive '{value}' must be 0..=65535 or off"
                                        ),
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
        dns: iface.dns.unwrap_or_default(),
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

fn parse_key(line: usize, name: &str, value: &str) -> Result<Key, ConfigError> {
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| err(line, format!("{name} is not valid base64")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| err(line, format!("{name} must decode to exactly 32 bytes")))?;
    Ok(Key(arr))
}

fn split_list<'a>(line: usize, name: &str, value: &'a str) -> Result<Vec<&'a str>, ConfigError> {
    let items: Vec<&str> = value.split(',').map(str::trim).collect();
    if items.iter().any(|s| s.is_empty()) {
        return Err(err(line, format!("{name} has an empty entry")));
    }
    Ok(items)
}

fn parse_cidr(line: usize, name: &str, item: &str) -> Result<IpCidr, ConfigError> {
    let bad = || err(line, format!("invalid CIDR '{item}' in {name}"));
    let (addr_s, prefix_s) = match item.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (item, None),
    };
    let addr: IpAddr = addr_s.parse().map_err(|_| bad())?;
    let max: u8 = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix_s {
        None => max,
        Some(p) => p.parse::<u8>().ok().filter(|&n| n <= max).ok_or_else(bad)?,
    };
    Ok(IpCidr { addr, prefix })
}

fn parse_endpoint(line: usize, value: &str) -> Result<SocketAddr, ConfigError> {
    if value.starts_with('[') {
        return value.parse::<SocketAddr>().map_err(|_| {
            err(line, format!("Endpoint '{value}' must be [ipv6]:port with a valid port"))
        });
    }
    let (host, port) = value
        .rsplit_once(':')
        .ok_or_else(|| err(line, "Endpoint must be ip:port"))?;
    if host.contains(':') {
        return Err(err(line, "IPv6 Endpoint must be written as [ipv6]:port"));
    }
    let ip: IpAddr = host.parse().map_err(|_| {
        err(
            line,
            "Endpoint must be an IP address, not a hostname: no DNS lookup is done outside the tunnel",
        )
    })?;
    let port: u16 = port
        .parse()
        .map_err(|_| err(line, format!("Endpoint port '{port}' is not a valid port")))?;
    Ok(SocketAddr::new(ip, port))
}
