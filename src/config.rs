//! WireGuard configuration types and the `wg-quick`-style parser.

use std::fmt;
use std::net::{IpAddr, SocketAddr};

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

/// Parses WireGuard config text. Not implemented yet.
pub fn parse(text: &str) -> Result<WgConfig, ConfigError> {
    let _ = text;
    todo!()
}
