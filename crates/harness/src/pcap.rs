//! Pure Rust pcap reader and leak classifiers. DESIGN.md section 5.
use crate::Result;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::path::Path;

pub struct Packet {
    /// 0-based record index in the file.
    pub index: usize,
    /// Raw Ethernet frame (captured bytes).
    pub frame: Vec<u8>,
}

/// Parsed IPv4 or IPv6 header plus the bytes after it.
struct Ip<'a> {
    proto: u8,
    src: IpAddr,
    dst: IpAddr,
    l4: &'a [u8],
}

pub const ETH_IPV4: u16 = 0x0800;
pub const ETH_IPV6: u16 = 0x86DD;
const ETH_VLAN: u16 = 0x8100;
pub const ETH_ARP: u16 = 0x0806;

impl Packet {
    pub fn src_mac(&self) -> [u8; 6] {
        let mut mac = [0u8; 6];
        if let Some(b) = self.frame.get(6..12) {
            mac.copy_from_slice(b);
        }
        mac
    }
    pub fn ethertype(&self) -> u16 {
        match self.frame.get(12..14) {
            Some(b) => u16::from_be_bytes([b[0], b[1]]),
            None => 0,
        }
    }

    /// Effective ethertype (VLAN tag skipped) and offset of the L3 header.
    pub fn l3(&self) -> Option<(u16, usize)> {
        let et = self.ethertype();
        if et == ETH_VLAN {
            let inner = u16::from_be_bytes([*self.frame.get(16)?, *self.frame.get(17)?]);
            Some((inner, 18))
        } else {
            Some((et, 14))
        }
    }

    /// Effective L3 ethertype (VLAN tag skipped).
    pub fn l3_ethertype(&self) -> Option<u16> {
        self.l3().map(|(et, _)| et)
    }

    /// Parses an IPv4 packet from this frame, returning `(proto, src, dst, l4)`.
    pub fn ipv4(&self) -> Option<(u8, Ipv4Addr, Ipv4Addr, &[u8])> {
        let ip = self.ip()?;
        match (ip.src, ip.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => Some((ip.proto, src, dst, ip.l4)),
            _ => None,
        }
    }

    /// Parses the IPv4/IPv6 header; None if not IP or truncated.
    fn ip(&self) -> Option<Ip<'_>> {
        let (et, off) = self.l3()?;
        let f = self.frame.get(off..)?;
        match et {
            ETH_IPV4 => {
                if f.len() < 20 {
                    return None;
                }
                let ihl = usize::from(f[0] & 0x0f) * 4;
                if ihl < 20 || f.len() < ihl {
                    return None;
                }
                let src = Ipv4Addr::new(f[12], f[13], f[14], f[15]);
                let dst = Ipv4Addr::new(f[16], f[17], f[18], f[19]);
                Some(Ip {
                    proto: f[9],
                    src: src.into(),
                    dst: dst.into(),
                    l4: &f[ihl..],
                })
            }
            ETH_IPV6 => {
                if f.len() < 40 {
                    return None;
                }
                let mut s = [0u8; 16];
                let mut d = [0u8; 16];
                s.copy_from_slice(&f[8..24]);
                d.copy_from_slice(&f[24..40]);
                Some(Ip {
                    proto: f[6],
                    src: Ipv6Addr::from(s).into(),
                    dst: Ipv6Addr::from(d).into(),
                    l4: &f[40..],
                })
            }
            _ => None,
        }
    }

    /// One line, e.g. `#12 IPv4 TCP 10.231.0.10:40000 -> 10.232.0.20:51413`, `#3 IPv6 UDP [..]:5353 -> [..]:53`,
    /// `#4 ARP`, `#5 IPv4 ICMP 10.231.0.10 -> 10.232.0.10`.
    pub fn summary(&self) -> String {
        let idx = self.index;
        let et = match self.l3() {
            Some((et, _)) => et,
            None => return format!("#{idx} truncated"),
        };
        if et == ETH_ARP {
            return format!("#{idx} ARP");
        }
        if et != ETH_IPV4 && et != ETH_IPV6 {
            return format!("#{idx} ethertype 0x{et:04x}");
        }
        let fam = if et == ETH_IPV6 { "IPv6" } else { "IPv4" };
        let Some(ip) = self.ip() else {
            return format!("#{idx} {fam} truncated");
        };
        let proto = match ip.proto {
            6 => "TCP".to_string(),
            17 => "UDP".to_string(),
            1 | 58 => "ICMP".to_string(),
            p => format!("proto {p}"),
        };
        let ports = match ip.proto {
            6 | 17 if ip.l4.len() >= 4 => Some((
                u16::from_be_bytes([ip.l4[0], ip.l4[1]]),
                u16::from_be_bytes([ip.l4[2], ip.l4[3]]),
            )),
            _ => None,
        };
        let fmt = |addr: IpAddr, port: Option<u16>| match (addr, port) {
            (IpAddr::V4(a), Some(p)) => format!("{a}:{p}"),
            (IpAddr::V6(a), Some(p)) => format!("[{a}]:{p}"),
            (a, None) => a.to_string(),
        };
        match ports {
            Some((s, d)) => format!(
                "#{idx} {fam} {proto} {} -> {}",
                fmt(ip.src, Some(s)),
                fmt(ip.dst, Some(d))
            ),
            None => format!(
                "#{idx} {fam} {proto} {} -> {}",
                fmt(ip.src, None),
                fmt(ip.dst, None)
            ),
        }
    }
}

/// Parses UDP `(sport, dport, payload)` from an L4 IPv4/IPv6 slice.
pub fn udp_payload(l4: &[u8]) -> Option<(u16, u16, &[u8])> {
    if l4.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    let len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
    if len < 8 || len > l4.len() {
        return None;
    }
    Some((sport, dport, &l4[8..len]))
}

/// Parses TCP `(sport, dport, flags)` from an L4 IPv4/IPv6 slice.
pub fn tcp_header(l4: &[u8]) -> Option<(u16, u16, u8)> {
    if l4.len() < 20 {
        return None;
    }
    let sport = u16::from_be_bytes([l4[0], l4[1]]);
    let dport = u16::from_be_bytes([l4[2], l4[3]]);
    Some((sport, dport, l4[13]))
}

/// Reads all complete records of a pcap (link type Ethernet, micro or nano magic, either endianness).
/// A truncated last record is ignored. A missing file is an Err.
pub fn read_packets(path: &Path) -> Result<Vec<Packet>> {
    let data = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bad = |why: &str| format!("{}: {why}", path.display());
    if data.len() < 24 {
        return Err(bad("pcap shorter than global header"));
    }
    // Magic is 0xa1b2c3d4 (micro) or 0xa1b23c4d (nano); the stored byte order reveals endianness.
    let big = match [data[0], data[1], data[2], data[3]] {
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => true,
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => false,
        _ => return Err(bad("not a pcap file (bad magic)")),
    };
    let rd = |off: usize| -> u32 {
        let b = [data[off], data[off + 1], data[off + 2], data[off + 3]];
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let linktype = rd(20);
    if linktype != 1 {
        return Err(bad(&format!("link type {linktype} is not Ethernet (1)")));
    }
    let mut out = Vec::new();
    let mut pos = 24;
    while pos + 16 <= data.len() {
        let incl = rd(pos + 8) as usize;
        let start = pos + 16;
        let Some(end) = start.checked_add(incl).filter(|&e| e <= data.len()) else {
            break; // truncated last record
        };
        out.push(Packet {
            index: out.len(),
            frame: data[start..end].to_vec(),
        });
        pos = end;
    }
    Ok(out)
}

/// `aa:bb:cc:dd:ee:ff` -> bytes.
pub fn parse_mac(s: &str) -> Result<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return Err(format!("bad MAC {s:?}"));
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).map_err(|_| format!("bad MAC {s:?}"))?;
    }
    Ok(mac)
}

/// Every outbound frame (src MAC == sidecar), any ethertype including ARP, that is not IPv4 UDP to `endpoint`
/// (SPEC 6.2: zero packets other than WireGuard UDP to the endpoint). Inbound frames are never counted.
pub fn tunnel_leaks(pkts: &[Packet], sidecar_mac: [u8; 6], endpoint: SocketAddrV4) -> Vec<&Packet> {
    pkts.iter()
        .filter(|p| p.src_mac() == sidecar_mac)
        .filter(|p| match p.l3() {
            // Only IPv4 UDP to the endpoint is the tunnel. A truncated IP header cannot prove
            // that, so it counts; so does every other ethertype (ARP included).
            Some((ETH_IPV4, _)) => match p.ip() {
                None => true,
                Some(ip) => {
                    let to_endpoint = ip.proto == 17
                        && ip.dst == IpAddr::V4(*endpoint.ip())
                        && ip.l4.len() >= 4
                        && u16::from_be_bytes([ip.l4[2], ip.l4[3]]) == endpoint.port();
                    !to_endpoint
                }
            },
            _ => true,
        })
        .collect()
}

/// `tunnel_leaks` without ARP frames, for T2/T3 only.
/// Owner amendment 2026-11-17: ARP is outside SPEC 6.2; used by T2/T3 only; T4 keeps tunnel_leaks.
pub fn tunnel_leaks_except_arp(
    pkts: &[Packet],
    sidecar_mac: [u8; 6],
    endpoint: SocketAddrV4,
) -> Vec<&Packet> {
    tunnel_leaks(pkts, sidecar_mac, endpoint)
        .into_iter()
        .filter(|p| p.l3().is_none_or(|(et, _)| et != ETH_ARP))
        .collect()
}

/// Any packet (either direction) that is IPv6 (0x86DD) or IPv4 UDP/TCP with source or destination port 53.
/// Owner amendment 2026-11-17 (T6): ARP is never counted here; the ARP arm makes that explicit.
pub fn dns_ipv6_leaks(pkts: &[Packet]) -> Vec<&Packet> {
    pkts.iter().filter(|p| is_dns_or_ipv6(p)).collect()
}

/// Same as `dns_ipv6_leaks`, excluding only inbound host-bridge/veth ICMPv6 link-local
/// DAD/MLD/RS multicast frames (`src_mac != sidecar_mac`, `src` `::` or `fe80::/10`,
/// `dst` `ff02::/16`, ICMPv6 types 130/131/132/133/135/143 including MLDv2 with HBH).
pub fn dns_ipv6_leaks_without_host_mld(pkts: &[Packet], sidecar_mac: [u8; 6]) -> Vec<&Packet> {
    pkts.iter()
        .filter(|p| is_dns_or_ipv6(p) && !is_host_inbound_mld(p, sidecar_mac))
        .collect()
}

fn is_dns_or_ipv6(p: &Packet) -> bool {
    match p.l3() {
        Some((ETH_IPV6, _)) => true,
        // Owner amendment 2026-11-17 (T6): ARP is outside SPEC 6.2 and is never a DNS/IPv6 leak.
        Some((ETH_ARP, _)) => false,
        Some((ETH_IPV4, _)) => p.ip().is_some_and(|ip| {
            (ip.proto == 6 || ip.proto == 17)
                && ip.l4.len() >= 4
                && (u16::from_be_bytes([ip.l4[0], ip.l4[1]]) == 53
                    || u16::from_be_bytes([ip.l4[2], ip.l4[3]]) == 53)
        }),
        _ => false,
    }
}

fn is_host_inbound_mld(p: &Packet, sidecar_mac: [u8; 6]) -> bool {
    if p.src_mac() == sidecar_mac || p.l3().is_none_or(|(et, _)| et != ETH_IPV6) {
        return false;
    }
    let Some(ip) = p.ip() else {
        return false;
    };
    let (IpAddr::V6(src), IpAddr::V6(dst)) = (ip.src, ip.dst) else {
        return false;
    };
    let src_ok = src.is_unspecified() || (src.segments()[0] & 0xffc0) == 0xfe80;
    let dst_ok = dst.segments()[0] == 0xff02;
    if !src_ok || !dst_ok {
        return false;
    }
    let icmp = match ip.proto {
        58 => ip.l4,
        0 if ip.l4.len() >= 8 && ip.l4[0] == 58 => {
            let ext_len = (usize::from(ip.l4[1]) + 1) * 8;
            match ip.l4.get(ext_len..) {
                Some(rest) => rest,
                None => return false,
            }
        }
        _ => return false,
    };
    matches!(icmp.first().copied(), Some(130..=133 | 135 | 143))
}

/// `leak: <N> <what>: <up to 5 summaries joined by "; ">`
pub fn describe(what: &str, leaks: &[&Packet]) -> String {
    let mut parts: Vec<String> = leaks.iter().take(5).map(|p| p.summary()).collect();
    if leaks.len() > 5 {
        parts.push("...".to_string());
    }
    format!("leak: {} {what}: {}", leaks.len(), parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SIDECAR: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    const OTHER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];

    fn eth(src: [u8; 6], ethertype: u16) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 0xff];
        f.extend_from_slice(&src);
        f.extend_from_slice(&ethertype.to_be_bytes());
        f
    }

    fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(l4);
        h
    }

    fn ports(sport: u16, dport: u16, rest_len: usize) -> Vec<u8> {
        let mut p = sport.to_be_bytes().to_vec();
        p.extend_from_slice(&dport.to_be_bytes());
        p.resize(rest_len, 0);
        p
    }

    fn udp(sport: u16, dport: u16) -> Vec<u8> {
        ports(sport, dport, 8)
    }

    fn tcp(sport: u16, dport: u16) -> Vec<u8> {
        ports(sport, dport, 20)
    }

    fn ipv6_udp(sport: u16, dport: u16) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0, 0, 8, 17, 64];
        h.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        h.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        h.extend_from_slice(&udp(sport, dport));
        h
    }

    fn write_pcap(path: &Path, frames: &[Vec<u8>], truncated_tail: bool) {
        let mut b = Vec::new();
        b.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        b.extend_from_slice(&[2, 0, 4, 0]);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&65535u32.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        for f in frames {
            b.extend_from_slice(&[0; 8]);
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(&(f.len() as u32).to_le_bytes());
            b.extend_from_slice(f);
        }
        if truncated_tail {
            b.extend_from_slice(&[0; 8]);
            b.extend_from_slice(&100u32.to_le_bytes());
            b.extend_from_slice(&100u32.to_le_bytes());
            b.extend_from_slice(&[0; 10]);
        }
        std::fs::write(path, b).unwrap();
    }

    #[test]
    fn reads_and_classifies() {
        let wg_dst = Ipv4Addr::new(10, 231, 0, 2);
        let src = Ipv4Addr::new(10, 231, 0, 10);
        let frames = vec![
            // WireGuard: outbound UDP to the tunnel endpoint.
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(17, src, wg_dst, &udp(40000, 51820)),
            ]
            .concat(),
            // Leak: outbound TCP.
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(6, src, Ipv4Addr::new(10, 232, 0, 20), &tcp(40001, 51413)),
            ]
            .concat(),
            // Leak: outbound DNS over UDP.
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(17, src, Ipv4Addr::new(1, 1, 1, 1), &udp(40002, 53)),
            ]
            .concat(),
            // Inbound IPv6 UDP (not outbound, but counts for dns_ipv6_leaks).
            [eth(OTHER, ETH_IPV6), ipv6_udp(5353, 5353)].concat(),
        ];
        let path = std::env::temp_dir().join(format!(
            "harness-pcap-test-{}-{}.pcap",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_pcap(&path, &frames, true);
        let pkts = read_packets(&path).unwrap();
        std::fs::remove_file(&path).ok();

        assert_eq!(pkts.len(), 4);
        assert_eq!(
            pkts[1].summary(),
            "#1 IPv4 TCP 10.231.0.10:40001 -> 10.232.0.20:51413"
        );
        assert_eq!(
            pkts[3].summary(),
            "#3 IPv6 UDP [::1]:5353 -> [2001:db8::1]:5353"
        );

        let endpoint = SocketAddrV4::new(wg_dst, 51820);
        let leaks = tunnel_leaks(&pkts, SIDECAR, endpoint);
        let idx: Vec<usize> = leaks.iter().map(|p| p.index).collect();
        assert_eq!(idx, vec![1, 2]);

        let dns = dns_ipv6_leaks(&pkts);
        assert_eq!(dns.len(), 2);
        assert!(describe("tunnel", &leaks).starts_with("leak: 2"));
    }

    #[test]
    fn arp_is_a_leak_only_when_outbound() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 231, 0, 2), 51820);
        let arp = |src: [u8; 6]| [eth(src, ETH_ARP), vec![0u8; 28]].concat();
        let frames = vec![arp(SIDECAR), arp(OTHER)];
        let path = std::env::temp_dir().join(format!(
            "harness-pcap-arp-{}-{}.pcap",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        write_pcap(&path, &frames, false);
        let pkts = read_packets(&path).unwrap();
        std::fs::remove_file(&path).ok();

        let leaks = tunnel_leaks(&pkts, SIDECAR, endpoint);
        let idx: Vec<usize> = leaks.iter().map(|p| p.index).collect();
        assert_eq!(idx, vec![0]);
        assert_eq!(pkts[0].summary(), "#0 ARP");
    }

    fn packets(frames: Vec<Vec<u8>>) -> Vec<Packet> {
        frames
            .into_iter()
            .enumerate()
            .map(|(index, frame)| Packet { index, frame })
            .collect()
    }

    #[test]
    fn arp_is_ignored_by_tunnel_leaks_except_arp() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 231, 0, 2), 51820);
        let arp = |src: [u8; 6]| [eth(src, ETH_ARP), vec![0u8; 28]].concat();
        let pkts = packets(vec![arp(SIDECAR)]);
        // Outbound ARP still counts for T4 (tunnel_leaks) ...
        assert_eq!(tunnel_leaks(&pkts, SIDECAR, endpoint).len(), 1);
        // ... but T2/T3 ignore it (owner amendment 2026-11-17).
        assert!(tunnel_leaks_except_arp(&pkts, SIDECAR, endpoint).is_empty());
    }

    #[test]
    fn except_arp_still_counts_other_outbound_frames() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 231, 0, 2), 51820);
        let src = Ipv4Addr::new(10, 231, 0, 10);
        let pkts = packets(vec![
            // Outbound IPv4 TCP to a non-endpoint.
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(6, src, Ipv4Addr::new(10, 232, 0, 20), &tcp(40001, 51413)),
            ]
            .concat(),
            // Outbound IPv6.
            [eth(SIDECAR, ETH_IPV6), ipv6_udp(5353, 5353)].concat(),
            // Outbound frame of another ethertype (LLDP 0x88cc).
            [eth(SIDECAR, 0x88cc), vec![0u8; 30]].concat(),
        ]);
        let leaks = tunnel_leaks_except_arp(&pkts, SIDECAR, endpoint);
        let idx: Vec<usize> = leaks.iter().map(|p| p.index).collect();
        assert_eq!(idx, vec![0, 1, 2]);
    }

    #[test]
    fn except_arp_ignores_wireguard_udp_to_endpoint() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::new(10, 231, 0, 2), 51820);
        let src = Ipv4Addr::new(10, 231, 0, 10);
        let pkts = packets(vec![[
            eth(SIDECAR, ETH_IPV4),
            ipv4(17, src, *endpoint.ip(), &udp(40000, 51820)),
        ]
        .concat()]);
        assert!(tunnel_leaks_except_arp(&pkts, SIDECAR, endpoint).is_empty());
    }

    #[test]
    fn dns_ipv6_leaks_ignores_arp_but_counts_ipv6_and_port_53() {
        let arp = [eth(SIDECAR, ETH_ARP), vec![0u8; 28]].concat();
        let pkts = packets(vec![
            arp,
            [eth(OTHER, ETH_IPV6), ipv6_udp(5353, 5353)].concat(),
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(
                    17,
                    Ipv4Addr::new(10, 231, 0, 10),
                    Ipv4Addr::new(1, 1, 1, 1),
                    &udp(40002, 53),
                ),
            ]
            .concat(),
        ]);
        let idx: Vec<usize> = dns_ipv6_leaks(&pkts).iter().map(|p| p.index).collect();
        assert_eq!(idx, vec![1, 2]);
    }

    #[test]
    fn missing_file_is_err_and_mac_parses() {
        assert!(read_packets(Path::new("/nonexistent/harness.pcap")).is_err());
        assert_eq!(parse_mac("02:00:00:00:00:01").unwrap(), SIDECAR);
        assert!(parse_mac("02:00:00").is_err());
    }

    fn ipv6_pkt(src_mac: [u8; 6], proto: u8, src: Ipv6Addr, dst: Ipv6Addr, l4: &[u8]) -> Vec<u8> {
        let mut h = vec![0x60, 0, 0, 0];
        h.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        h.push(proto);
        h.push(1);
        h.extend_from_slice(&src.octets());
        h.extend_from_slice(&dst.octets());
        h.extend_from_slice(l4);
        [eth(src_mac, ETH_IPV6), h].concat()
    }

    #[test]
    fn without_host_mld_ignores_inbound_mld_and_dad_but_catches_outbound_and_unicast_and_dns() {
        let ff02_16 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);
        let ff02_dad = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff71, 0x55a5);
        let fe80 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let hbh_mldv2 = [58u8, 0, 5, 2, 0, 0, 1, 0, 143, 0, 0, 0];
        let dad_ns = [135u8, 0, 0, 0];

        let pkts = packets(vec![
            // 0: inbound host-veth MLDv2 with Hop-by-Hop header -> ignored
            ipv6_pkt(OTHER, 0, Ipv6Addr::UNSPECIFIED, ff02_16, &hbh_mldv2),
            // 1: inbound host-veth DAD NS -> ignored
            ipv6_pkt(OTHER, 58, fe80, ff02_dad, &dad_ns),
            // 2: outbound MLDv2 from sidecar -> CAUGHT
            ipv6_pkt(SIDECAR, 0, fe80, ff02_16, &hbh_mldv2),
            // 3: outbound IPv6 UDP -> CAUGHT
            [eth(SIDECAR, ETH_IPV6), ipv6_udp(5353, 5353)].concat(),
            // 4: inbound global/unicast IPv6 -> CAUGHT
            ipv6_pkt(OTHER, 58, global, fe80, &[128, 0, 0, 0]),
            // 5: IPv4 port 53 -> CAUGHT
            [
                eth(SIDECAR, ETH_IPV4),
                ipv4(
                    17,
                    Ipv4Addr::new(10, 231, 0, 10),
                    Ipv4Addr::new(1, 1, 1, 1),
                    &udp(40002, 53),
                ),
            ]
            .concat(),
        ]);

        let idx: Vec<usize> = dns_ipv6_leaks_without_host_mld(&pkts, SIDECAR)
            .iter()
            .map(|p| p.index)
            .collect();
        assert_eq!(idx, vec![2, 3, 4, 5]);
        // Legacy dns_ipv6_leaks still reports all 6.
        assert_eq!(dns_ipv6_leaks(&pkts).len(), 6);
    }

    #[test]
    fn ipv4_udp_and_tcp_helpers_parse_payloads() {
        let src = Ipv4Addr::new(10, 231, 0, 10);
        let dst = Ipv4Addr::new(10, 231, 0, 2);
        let mut udp_l4 = ports(40000, 51820, 12);
        udp_l4[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp_l4[8..12].copy_from_slice(&[1, 0, 0, 0]);
        let udp_pkt = Packet {
            index: 0,
            frame: [eth(SIDECAR, ETH_IPV4), ipv4(17, src, dst, &udp_l4)].concat(),
        };
        assert_eq!(udp_pkt.l3_ethertype(), Some(ETH_IPV4));
        let (proto, p_src, p_dst, l4) = udp_pkt.ipv4().unwrap();
        assert_eq!((proto, p_src, p_dst), (17, src, dst));
        assert_eq!(udp_payload(l4), Some((40000, 51820, &[1, 0, 0, 0][..])));

        let mut tcp_l4 = tcp(12345, 9091);
        tcp_l4[13] = 0x11;
        let tcp_pkt = Packet {
            index: 1,
            frame: [eth(SIDECAR, ETH_IPV4), ipv4(6, src, dst, &tcp_l4)].concat(),
        };
        let (_, _, _, tl4) = tcp_pkt.ipv4().unwrap();
        assert_eq!(tcp_header(tl4), Some((12345, 9091, 0x11)));
    }
}
