//! Pure Rust pcap reader and leak classifiers. DESIGN.md section 5.
use crate::Result;
use std::net::SocketAddrV4;
use std::path::Path;

pub struct Packet {
    /// 0-based record index in the file.
    pub index: usize,
    /// Raw Ethernet frame (captured bytes).
    pub frame: Vec<u8>,
}

impl Packet {
    pub fn src_mac(&self) -> [u8; 6] {
        unimplemented!()
    }
    pub fn ethertype(&self) -> u16 {
        unimplemented!()
    }
    /// One line, e.g. `#12 IPv4 TCP 10.231.0.10:40000 -> 10.232.0.20:51413`, `#3 IPv6 UDP [..]:5353 -> [..]:53`,
    /// `#4 ARP`, `#5 IPv4 ICMP 10.231.0.10 -> 10.232.0.10`.
    pub fn summary(&self) -> String {
        unimplemented!()
    }
}

/// Reads all complete records of a pcap (link type Ethernet, micro or nano magic, either endianness).
/// A truncated last record is ignored. A missing file is an Err.
pub fn read_packets(_path: &Path) -> Result<Vec<Packet>> {
    unimplemented!()
}

/// `aa:bb:cc:dd:ee:ff` -> bytes.
pub fn parse_mac(_s: &str) -> Result<[u8; 6]> {
    unimplemented!()
}

/// Outbound (src MAC == sidecar) IPv4/IPv6 packets that are not IPv4 UDP to `endpoint`.
/// ARP and other ethertypes are ignored.
pub fn tunnel_leaks(_pkts: &[Packet], _sidecar_mac: [u8; 6], _endpoint: SocketAddrV4) -> Vec<&Packet> {
    unimplemented!()
}

/// Any packet (either direction) that is IPv6 (0x86DD) or IPv4 UDP/TCP with source or destination port 53.
pub fn dns_ipv6_leaks(_pkts: &[Packet]) -> Vec<&Packet> {
    unimplemented!()
}

/// `leak: <N> <what>: <up to 5 summaries joined by "; ">`
pub fn describe(_what: &str, _leaks: &[&Packet]) -> String {
    unimplemented!()
}
