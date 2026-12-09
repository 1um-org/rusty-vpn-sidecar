//! Minimal UDP DNS client: one `A` query for the PIA server-list host to the outer nameservers, before the tunnel exists.

use std::fmt;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::pia::config::{is_disallowed_peer_ipv4, is_valid_pia_hostname};

/// DNS server port.
pub const DNS_PORT: u16 = 53;

/// Most `A` records kept from one answer.
pub const MAX_A_RECORDS: usize = 8;

/// Default per-nameserver timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest UDP DNS message without EDNS (RFC 1035 4.2.1).
const MAX_UDP_MESSAGE: usize = 512;
const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;
const FLAG_QR: u8 = 0x80;
const FLAG_TC: u8 = 0x02;
const FLAG_RD: u8 = 0x01;
const OPCODE_MASK: u8 = 0x78;
const RCODE_MASK: u8 = 0x0f;
const RCODE_NXDOMAIN: u8 = 3;
/// Most name labels or pointers walked while skipping one name.
const MAX_NAME_STEPS: usize = 128;

/// Errors from building a query, talking to a nameserver, or parsing a reply.
#[derive(Debug, PartialEq, Eq)]
pub enum DnsError {
    InvalidName,
    NoNameserver,
    Random,
    Io(ErrorKind),
    TimedOut,
    Malformed(&'static str),
    IdMismatch,
    NotAnswer,
    QuestionMismatch,
    Truncated,
    NxDomain,
    ServerFailure(u8),
    NoAddress,
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::InvalidName => f.write_str("invalid DNS name"),
            DnsError::NoNameserver => f.write_str("no nameserver to query"),
            DnsError::Random => f.write_str("random query id unavailable"),
            DnsError::Io(kind) => write!(f, "DNS socket I/O failed ({kind:?})"),
            DnsError::TimedOut => f.write_str("DNS query timed out"),
            DnsError::Malformed(msg) => write!(f, "malformed DNS reply: {msg}"),
            DnsError::IdMismatch => f.write_str("DNS reply id does not match the query"),
            DnsError::NotAnswer => f.write_str("DNS reply is not a standard query response"),
            DnsError::QuestionMismatch => f.write_str("DNS reply does not echo the question"),
            DnsError::Truncated => f.write_str("DNS reply is truncated"),
            DnsError::NxDomain => f.write_str("DNS name does not exist"),
            DnsError::ServerFailure(rcode) => write!(f, "DNS server returned rcode {rcode}"),
            DnsError::NoAddress => f.write_str("DNS reply has no usable IPv4 address"),
        }
    }
}

impl std::error::Error for DnsError {}

/// Builds a recursive `A`/`IN` query for `name` with transaction id `id`.
pub fn build_query(id: u16, name: &str) -> Result<Vec<u8>, DnsError> {
    if !is_valid_pia_hostname(name) {
        return Err(DnsError::InvalidName);
    }
    let mut q = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[FLAG_RD, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let len = u8::try_from(label.len()).map_err(|_| DnsError::InvalidName)?;
        if len == 0 || len > 63 {
            return Err(DnsError::InvalidName);
        }
        q.push(len);
        q.extend(label.bytes().map(|b| b.to_ascii_lowercase()));
    }
    q.push(0);
    q.extend_from_slice(&TYPE_A.to_be_bytes());
    q.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok(q)
}

/// Parses the reply to `query`: same id, a response, no truncation, rcode 0,
/// the question echoed (ASCII case-insensitive), then up to [`MAX_A_RECORDS`]
/// usable `A`/`IN` addresses from the answer section (CNAME records skipped).
pub fn parse_reply(reply: &[u8], query: &[u8]) -> Result<Vec<Ipv4Addr>, DnsError> {
    let (Some(header), Some(qheader)) = (reply.get(..HEADER_LEN), query.get(..HEADER_LEN)) else {
        return Err(DnsError::Malformed("short header"));
    };
    if header[..2] != qheader[..2] {
        return Err(DnsError::IdMismatch);
    }
    if header[2] & FLAG_QR == 0 || header[2] & OPCODE_MASK != 0 {
        return Err(DnsError::NotAnswer);
    }
    if header[2] & FLAG_TC != 0 {
        return Err(DnsError::Truncated);
    }
    match header[3] & RCODE_MASK {
        0 => {}
        RCODE_NXDOMAIN => return Err(DnsError::NxDomain),
        rcode => return Err(DnsError::ServerFailure(rcode)),
    }
    if u16::from_be_bytes([header[4], header[5]]) != 1 {
        return Err(DnsError::QuestionMismatch);
    }
    let question = &query[HEADER_LEN..];
    let answer_start = HEADER_LEN + question.len();
    match reply.get(HEADER_LEN..answer_start) {
        Some(echoed) if echoed.eq_ignore_ascii_case(question) => {}
        _ => return Err(DnsError::QuestionMismatch),
    }
    let ancount = u16::from_be_bytes([header[6], header[7]]);
    collect_a_records(reply, answer_start, ancount)
}

fn collect_a_records(
    reply: &[u8],
    mut pos: usize,
    ancount: u16,
) -> Result<Vec<Ipv4Addr>, DnsError> {
    let mut out = Vec::new();
    for _ in 0..ancount {
        pos = skip_name(reply, pos)?;
        let fixed = reply
            .get(pos..pos.saturating_add(10))
            .ok_or(DnsError::Malformed("short record"))?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let class = u16::from_be_bytes([fixed[2], fixed[3]]);
        let rdlen = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let start = pos + 10;
        let rdata = reply
            .get(start..start.saturating_add(rdlen))
            .ok_or(DnsError::Malformed("short record data"))?;
        pos = start + rdlen;
        if rtype != TYPE_A || class != CLASS_IN {
            continue;
        }
        let octets: [u8; 4] = rdata
            .try_into()
            .map_err(|_| DnsError::Malformed("A record is not 4 bytes"))?;
        let ip = Ipv4Addr::from(octets);
        if !is_disallowed_peer_ipv4(ip) && !out.contains(&ip) && out.len() < MAX_A_RECORDS {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(DnsError::NoAddress);
    }
    Ok(out)
}

/// Returns the offset after the (possibly compressed) name at `pos`.
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize, DnsError> {
    for _ in 0..MAX_NAME_STEPS {
        let len = *msg.get(pos).ok_or(DnsError::Malformed("short name"))?;
        match len {
            0 => return Ok(pos + 1),
            l if l & 0xc0 == 0xc0 => {
                msg.get(pos + 1)
                    .ok_or(DnsError::Malformed("short name pointer"))?;
                return Ok(pos + 2);
            }
            l if l & 0xc0 != 0 => return Err(DnsError::Malformed("bad label type")),
            l => pos += 1 + usize::from(l),
        }
    }
    Err(DnsError::Malformed("name too long"))
}

/// Resolves `name` to IPv4 addresses, asking each nameserver in turn with
/// `timeout` each; returns the first good answer or the last error.
pub async fn resolve_a(
    nameservers: &[Ipv4Addr],
    name: &str,
    timeout: Duration,
) -> Result<Vec<Ipv4Addr>, DnsError> {
    let mut last = DnsError::NoNameserver;
    for &ns in nameservers {
        let mut id = [0u8; 2];
        getrandom::getrandom(&mut id).map_err(|_| DnsError::Random)?;
        let query = build_query(u16::from_be_bytes(id), name)?;
        match tokio::time::timeout(timeout, query_one(ns, &query)).await {
            Ok(Ok(ips)) => return Ok(ips),
            Ok(Err(e)) => last = e,
            Err(_) => last = DnsError::TimedOut,
        }
    }
    Err(last)
}

/// Sends `query` to `ns:53` and waits for its reply; datagrams with another
/// id (late or spoofed) are ignored until the caller's timeout.
async fn query_one(ns: Ipv4Addr, query: &[u8]) -> Result<Vec<Ipv4Addr>, DnsError> {
    let io = |e: std::io::Error| DnsError::Io(e.kind());
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        .await
        .map_err(io)?;
    sock.connect(SocketAddrV4::new(ns, DNS_PORT))
        .await
        .map_err(io)?;
    sock.send(query).await.map_err(io)?;
    let mut buf = [0u8; MAX_UDP_MESSAGE];
    loop {
        let n = sock.recv(&mut buf).await.map_err(io)?;
        match parse_reply(buf.get(..n).unwrap_or_default(), query) {
            Err(DnsError::IdMismatch) => continue,
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "serverlist.piaservers.net";

    fn reply(query: &[u8], flags: [u8; 2], answers: &[&[u8]]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2..4].copy_from_slice(&flags);
        let an = u16::try_from(answers.len()).unwrap();
        r[6..8].copy_from_slice(&an.to_be_bytes());
        for a in answers {
            r.extend_from_slice(a);
        }
        r
    }

    /// One record whose owner is a pointer to the question name (offset 12).
    fn rr(rtype: u16, rdata: &[u8]) -> Vec<u8> {
        let mut v = vec![0xc0, 0x0c];
        v.extend_from_slice(&rtype.to_be_bytes());
        v.extend_from_slice(&CLASS_IN.to_be_bytes());
        v.extend_from_slice(&300u32.to_be_bytes());
        v.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        v.extend_from_slice(rdata);
        v
    }

    const OK: [u8; 2] = [0x81, 0x80];

    #[test]
    fn query_bytes_are_a_recursive_in_question() {
        let q = build_query(0xbeef, "Serverlist.PIAservers.net").unwrap();
        let mut want = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        want.extend_from_slice(b"\x0aserverlist\x0apiaservers\x03net\x00");
        want.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(q, want);
        for bad in ["", "a..b", "bad host", "x.", &"a".repeat(64)] {
            assert_eq!(build_query(1, bad), Err(DnsError::InvalidName), "{bad}");
        }
    }

    #[test]
    fn good_answer_returns_addresses_filtered_and_capped() {
        let q = build_query(7, HOST).unwrap();
        let mut answers = vec![
            rr(TYPE_A, &[198, 51, 100, 1]),
            rr(TYPE_A, &[198, 51, 100, 1]),
            rr(TYPE_A, &[127, 0, 0, 1]),
            rr(TYPE_A, &[0, 0, 0, 0]),
        ];
        answers.extend((2..=12).map(|i| rr(TYPE_A, &[198, 51, 100, i])));
        let refs: Vec<&[u8]> = answers.iter().map(Vec::as_slice).collect();
        let ips = parse_reply(&reply(&q, OK, &refs), &q).unwrap();
        assert_eq!(ips.len(), MAX_A_RECORDS);
        assert_eq!(ips[0], Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(ips[1], Ipv4Addr::new(198, 51, 100, 2));
    }

    #[test]
    fn cname_then_a_skips_the_cname() {
        let q = build_query(7, HOST).unwrap();
        // CNAME rdata: "cdn" + pointer back to "piaservers.net" (offset 12+11).
        let cname = rr(5, b"\x03cdn\xc0\x17");
        // Owner of the A record: a pointer to the CNAME target inside rdata.
        let mut a = rr(TYPE_A, &[203, 0, 113, 9]);
        let target = u8::try_from(q.len() + cname.len() - 6).unwrap();
        a[1] = target;
        let r = reply(&q, OK, &[&cname, &a]);
        assert_eq!(parse_reply(&r, &q), Ok(vec![Ipv4Addr::new(203, 0, 113, 9)]));
    }

    #[test]
    fn uncompressed_and_compressed_names_both_parse() {
        let q = build_query(7, HOST).unwrap();
        let mut full = q[HEADER_LEN..q.len() - 4].to_vec();
        full.extend_from_slice(&rr(TYPE_A, &[198, 51, 100, 3])[2..]);
        let r = reply(&q, OK, &[&full]);
        assert_eq!(
            parse_reply(&r, &q),
            Ok(vec![Ipv4Addr::new(198, 51, 100, 3)])
        );

        let mut bad_label = rr(TYPE_A, &[198, 51, 100, 3]);
        bad_label[0] = 0x40;
        let r = reply(&q, OK, &[&bad_label]);
        assert!(matches!(parse_reply(&r, &q), Err(DnsError::Malformed(_))));
    }

    #[test]
    fn wrong_id_question_or_flags_are_rejected() {
        let q = build_query(7, HOST).unwrap();
        let a = rr(TYPE_A, &[198, 51, 100, 1]);
        let mut r = reply(&q, OK, &[&a]);
        r[1] = 8;
        assert_eq!(parse_reply(&r, &q), Err(DnsError::IdMismatch));

        let other = build_query(7, "other.piaservers.net").unwrap();
        let r = reply(&other, OK, &[&a]);
        assert_eq!(parse_reply(&r, &q), Err(DnsError::QuestionMismatch));

        let r = reply(&q, [0x01, 0x80], &[&a]);
        assert_eq!(parse_reply(&r, &q), Err(DnsError::NotAnswer));
        assert_eq!(
            parse_reply(&r[..5], &q),
            Err(DnsError::Malformed("short header"))
        );
    }

    #[test]
    fn nxdomain_servfail_truncated_and_empty_are_errors() {
        let q = build_query(7, HOST).unwrap();
        let a = rr(TYPE_A, &[198, 51, 100, 1]);
        assert_eq!(
            parse_reply(&reply(&q, [0x81, 0x83], &[]), &q),
            Err(DnsError::NxDomain)
        );
        assert_eq!(
            parse_reply(&reply(&q, [0x81, 0x82], &[]), &q),
            Err(DnsError::ServerFailure(2))
        );
        assert_eq!(
            parse_reply(&reply(&q, [0x83, 0x80], &[&a]), &q),
            Err(DnsError::Truncated)
        );
        assert_eq!(
            parse_reply(&reply(&q, OK, &[]), &q),
            Err(DnsError::NoAddress)
        );
        let mut short = reply(&q, OK, &[&a]);
        short.truncate(short.len() - 2);
        assert!(matches!(
            parse_reply(&short, &q),
            Err(DnsError::Malformed(_))
        ));
        let bad_len = rr(TYPE_A, &[198, 51, 100, 1, 0]);
        assert!(matches!(
            parse_reply(&reply(&q, OK, &[&bad_len]), &q),
            Err(DnsError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn resolve_without_nameservers_fails() {
        assert_eq!(
            resolve_a(&[], HOST, Duration::from_millis(10)).await,
            Err(DnsError::NoNameserver)
        );
    }
}
