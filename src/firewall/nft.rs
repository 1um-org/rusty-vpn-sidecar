//! Pure-Rust `nf_tables` netlink batch engine over `netlink_sys::Socket`.
//!
//! Encodes atomic table-replacement batches (`NFNL_MSG_BATCH_BEGIN` ..
//! `NFNL_MSG_BATCH_END`) directly using Linux UAPI `nf_tables` / `nfnetlink`
//! constants without C libraries (`libnftnl`, `libmnl`, `libclang`) or `nft`.

use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use netlink_sys::protocols::NETLINK_NETFILTER;
use netlink_sys::{Socket, SocketAddr};

use crate::env::Ipv4Cidr;
use crate::firewall::FirewallError;

// Netlink header / attribute flags (<linux/netlink.h>)
const NLMSG_ALIGNTO: usize = 4;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_HDRLEN: usize = 16;
const NLA_HDRLEN: usize = 4;
const NLA_F_NESTED: u16 = 0x8000;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;

// Netfilter / nfnetlink (<linux/netfilter.h>, <linux/netfilter/nfnetlink.h>)
const NFNETLINK_V0: u8 = 0;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;

const NFPROTO_UNSPEC: u8 = 0;
const NFPROTO_INET: u8 = 1;
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

const NF_DROP: i32 = 0;
const NF_ACCEPT: i32 = 1;

const NF_INET_LOCAL_IN: u32 = 1;
const NF_INET_FORWARD: u32 = 2;
const NF_INET_LOCAL_OUT: u32 = 3;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

// Conntrack state bitmasks (<linux/netfilter/nf_conntrack_common.h>)
pub(crate) const CT_STATE_INVALID: u32 = 1 << 0;
pub(crate) const CT_STATE_ESTABLISHED: u32 = 1 << 1;
pub(crate) const CT_STATE_RELATED: u32 = 1 << 2;

// nf_tables message types (<linux/netfilter/nf_tables.h>)
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_DELTABLE: u16 = 2;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

const NFT_NAME_MAXLEN: usize = 256;
const IFNAMSIZ: usize = 16;

// nf_tables registers
const NFT_REG_VERDICT: u32 = 0;
const NFT_REG_1: u32 = 1;

// Table attributes
const NFTA_TABLE_NAME: u16 = 1;

// Chain attributes
const NFTA_CHAIN_TABLE: u16 = 1;
const NFTA_CHAIN_NAME: u16 = 3;
const NFTA_CHAIN_HOOK: u16 = 4;
const NFTA_CHAIN_POLICY: u16 = 5;
const NFTA_CHAIN_TYPE: u16 = 7;

// Hook attributes
const NFTA_HOOK_HOOKNUM: u16 = 1;
const NFTA_HOOK_PRIORITY: u16 = 2;

// Rule & list attributes
const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;

// Expression attributes
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

// Data & verdict attributes
const NFTA_DATA_VALUE: u16 = 1;
const NFTA_DATA_VERDICT: u16 = 2;
const NFTA_VERDICT_CODE: u16 = 1;

// Immediate attributes
const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

// Bitwise attributes
const NFT_BITWISE_MASK_XOR: u32 = 0;
const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_LEN: u16 = 3;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_BITWISE_OP: u16 = 6;

// Cmp attributes
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;
const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;

// Payload attributes
const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
const NFTA_PAYLOAD_DREG: u16 = 1;
const NFTA_PAYLOAD_BASE: u16 = 2;
const NFTA_PAYLOAD_OFFSET: u16 = 3;
const NFTA_PAYLOAD_LEN: u16 = 4;

// Meta attributes
const NFT_META_MARK: u32 = 3;
const NFT_META_IIFNAME: u32 = 6;
const NFT_META_OIFNAME: u32 = 7;
const NFT_META_NFPROTO: u32 = 15;
const NFT_META_L4PROTO: u32 = 16;
const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;

// Conntrack attributes
const NFT_CT_STATE: u32 = 0;
const NFTA_CT_DREG: u16 = 1;
const NFTA_CT_KEY: u16 = 2;

// Socket receive timeout for kernel ACK draining.
const SOCKET_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainHook {
    Forward,
    Input,
    Output,
}

impl ChainHook {
    const ALL: [Self; 3] = [Self::Forward, Self::Input, Self::Output];

    const fn name(self) -> &'static str {
        match self {
            Self::Forward => "forward",
            Self::Input => "input",
            Self::Output => "output",
        }
    }

    const fn hooknum(self) -> u32 {
        match self {
            Self::Forward => NF_INET_FORWARD,
            Self::Input => NF_INET_LOCAL_IN,
            Self::Output => NF_INET_LOCAL_OUT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum L4Proto {
    Tcp,
    Udp,
}

impl L4Proto {
    const fn wire(self) -> u8 {
        match self {
            Self::Tcp => IPPROTO_TCP,
            Self::Udp => IPPROTO_UDP,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Expr {
    Meta {
        key: u32,
    },
    CtState,
    Payload {
        base: u32,
        offset: u32,
        len: u32,
    },
    BitwiseMaskXor {
        len: u32,
        mask: [u8; 4],
        xor: [u8; 4],
    },
    Cmp {
        op: u32,
        data: Vec<u8>,
    },
    Verdict(i32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleSpec {
    pub(crate) chain: ChainHook,
    pub(crate) exprs: Vec<Expr>,
}

/// Fluent builder ensuring `meta nfproto ipv4` precedes IPv4 payload rules
/// and `meta l4proto` precedes transport port payload rules.
pub(crate) struct RuleBuilder {
    chain: ChainHook,
    exprs: Vec<Expr>,
    has_nfproto_v4: bool,
    l4proto: Option<L4Proto>,
}

impl RuleBuilder {
    pub(crate) fn new(chain: ChainHook) -> Self {
        Self {
            chain,
            exprs: Vec::new(),
            has_nfproto_v4: false,
            l4proto: None,
        }
    }

    fn iface_match(mut self, meta_key: u32, iface: &str) -> Result<Self, FirewallError> {
        let bytes = encode_ifname_bytes(iface)?;
        self.exprs.push(Expr::Meta { key: meta_key });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: bytes,
        });
        Ok(self)
    }

    pub(crate) fn iifname(self, iface: &str) -> Result<Self, FirewallError> {
        self.iface_match(NFT_META_IIFNAME, iface)
    }

    pub(crate) fn oifname(self, iface: &str) -> Result<Self, FirewallError> {
        self.iface_match(NFT_META_OIFNAME, iface)
    }

    pub(crate) fn nfproto_ipv4(mut self) -> Self {
        if !self.has_nfproto_v4 {
            self.exprs.push(Expr::Meta {
                key: NFT_META_NFPROTO,
            });
            self.exprs.push(Expr::Cmp {
                op: NFT_CMP_EQ,
                data: vec![NFPROTO_IPV4],
            });
            self.has_nfproto_v4 = true;
        }
        self
    }

    pub(crate) fn nfproto_ipv6(mut self) -> Self {
        self.exprs.push(Expr::Meta {
            key: NFT_META_NFPROTO,
        });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: vec![NFPROTO_IPV6],
        });
        self
    }

    pub(crate) fn mark(mut self, fwmark: u32) -> Self {
        self.exprs.push(Expr::Meta { key: NFT_META_MARK });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: fwmark.to_ne_bytes().to_vec(),
        });
        self
    }

    fn ensure_l4proto(&mut self, proto: L4Proto) {
        if self.l4proto != Some(proto) {
            self.exprs.push(Expr::Meta {
                key: NFT_META_L4PROTO,
            });
            self.exprs.push(Expr::Cmp {
                op: NFT_CMP_EQ,
                data: vec![proto.wire()],
            });
            self.l4proto = Some(proto);
        }
    }

    fn addr_v4_match(mut self, offset: u32, addr: Ipv4Addr) -> Self {
        self = self.nfproto_ipv4();
        self.exprs.push(Expr::Payload {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len: 4,
        });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: addr.octets().to_vec(),
        });
        self
    }

    pub(crate) fn saddr_v4(self, addr: Ipv4Addr) -> Self {
        self.addr_v4_match(12, addr)
    }

    pub(crate) fn daddr_v4(self, addr: Ipv4Addr) -> Self {
        self.addr_v4_match(16, addr)
    }

    fn cidr_v4_match(mut self, offset: u32, cidr: Ipv4Cidr) -> Result<Self, FirewallError> {
        let (mask, network) = ipv4_cidr_mask_and_net(cidr)?;
        self = self.nfproto_ipv4();
        self.exprs.push(Expr::Payload {
            base: NFT_PAYLOAD_NETWORK_HEADER,
            offset,
            len: 4,
        });
        if cidr.prefix < 32 {
            self.exprs.push(Expr::BitwiseMaskXor {
                len: 4,
                mask: mask.to_be_bytes(),
                xor: 0u32.to_be_bytes(),
            });
        }
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: network.to_be_bytes().to_vec(),
        });
        Ok(self)
    }

    pub(crate) fn saddr_cidr_v4(self, cidr: Ipv4Cidr) -> Result<Self, FirewallError> {
        self.cidr_v4_match(12, cidr)
    }

    pub(crate) fn daddr_cidr_v4(self, cidr: Ipv4Cidr) -> Result<Self, FirewallError> {
        self.cidr_v4_match(16, cidr)
    }

    fn port_match(mut self, proto: L4Proto, offset: u32, port: u16) -> Self {
        self.ensure_l4proto(proto);
        self.exprs.push(Expr::Payload {
            base: NFT_PAYLOAD_TRANSPORT_HEADER,
            offset,
            len: 2,
        });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_EQ,
            data: port.to_be_bytes().to_vec(),
        });
        self
    }

    pub(crate) fn sport(self, proto: L4Proto, port: u16) -> Self {
        self.port_match(proto, 0, port)
    }

    pub(crate) fn dport(self, proto: L4Proto, port: u16) -> Self {
        self.port_match(proto, 2, port)
    }

    pub(crate) fn ct_state(mut self, bitmask: u32) -> Self {
        self.exprs.push(Expr::CtState);
        self.exprs.push(Expr::BitwiseMaskXor {
            len: 4,
            mask: bitmask.to_ne_bytes(),
            xor: 0u32.to_ne_bytes(),
        });
        self.exprs.push(Expr::Cmp {
            op: NFT_CMP_NEQ,
            data: 0u32.to_ne_bytes().to_vec(),
        });
        self
    }

    pub(crate) fn accept(mut self) -> RuleSpec {
        self.exprs.push(Expr::Verdict(NF_ACCEPT));
        RuleSpec {
            chain: self.chain,
            exprs: self.exprs,
        }
    }

    pub(crate) fn drop_verdict(mut self) -> RuleSpec {
        self.exprs.push(Expr::Verdict(NF_DROP));
        RuleSpec {
            chain: self.chain,
            exprs: self.exprs,
        }
    }
}

pub(crate) fn ipv4_cidr_mask_and_net(cidr: Ipv4Cidr) -> Result<(u32, u32), FirewallError> {
    if !(1..=32).contains(&cidr.prefix) {
        return Err(FirewallError::Build(format!(
            "invalid IPv4 CIDR prefix length: {}",
            cidr.prefix
        )));
    }
    let mask = u32::MAX << (32 - u32::from(cidr.prefix));
    let net = u32::from(cidr.addr) & mask;
    Ok((mask, net))
}

fn encode_ifname_bytes(iface: &str) -> Result<Vec<u8>, FirewallError> {
    if iface.is_empty()
        || iface.len() >= IFNAMSIZ
        || !iface.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err(FirewallError::Build("invalid interface name".into()));
    }
    let mut bytes = Vec::with_capacity(iface.len() + 1);
    bytes.extend_from_slice(iface.as_bytes());
    bytes.push(0);
    Ok(bytes)
}

fn validate_nft_name(name: &str, kind: &str) -> Result<(), FirewallError> {
    if name.is_empty() || name.len() >= NFT_NAME_MAXLEN || name.bytes().any(|b| b == 0) {
        return Err(FirewallError::Build(format!("invalid {kind} name")));
    }
    Ok(())
}

const fn align4(len: usize) -> usize {
    (len + (NLMSG_ALIGNTO - 1)) & !(NLMSG_ALIGNTO - 1)
}

fn push_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) -> Result<(), FirewallError> {
    let raw_len = NLA_HDRLEN
        .checked_add(payload.len())
        .ok_or_else(|| FirewallError::Build("netlink attribute overflow".into()))?;
    let nla_len = u16::try_from(raw_len)
        .map_err(|_| FirewallError::Build("netlink attribute exceeds u16 length".into()))?;
    let padded_len = align4(raw_len);
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(buf.len() + (padded_len - raw_len), 0);
    Ok(())
}

fn push_nla_cstr(buf: &mut Vec<u8>, attr_type: u16, s: &str) -> Result<(), FirewallError> {
    if s.bytes().any(|b| b == 0) {
        return Err(FirewallError::Build(
            "string attribute contains interior NUL".into(),
        ));
    }
    let mut cstr = Vec::with_capacity(s.len() + 1);
    cstr.extend_from_slice(s.as_bytes());
    cstr.push(0);
    push_nla(buf, attr_type, &cstr)
}

fn push_nla_be32(buf: &mut Vec<u8>, attr_type: u16, val: u32) -> Result<(), FirewallError> {
    push_nla(buf, attr_type, &val.to_be_bytes())
}

fn push_nla_be_i32(buf: &mut Vec<u8>, attr_type: u16, val: i32) -> Result<(), FirewallError> {
    push_nla(buf, attr_type, &val.to_be_bytes())
}

fn push_nla_nested<F>(buf: &mut Vec<u8>, attr_type: u16, build: F) -> Result<(), FirewallError>
where
    F: FnOnce(&mut Vec<u8>) -> Result<(), FirewallError>,
{
    let start = buf.len();
    buf.extend_from_slice(&[0u8; NLA_HDRLEN]);
    build(buf)?;
    let raw_len = buf.len() - start;
    let nla_len = u16::try_from(raw_len)
        .map_err(|_| FirewallError::Build("nested attribute exceeds u16 length".into()))?;
    let nested_type = attr_type | NLA_F_NESTED;
    buf[start..start + 2].copy_from_slice(&nla_len.to_ne_bytes());
    buf[start + 2..start + 4].copy_from_slice(&nested_type.to_ne_bytes());
    let padded_len = align4(raw_len);
    buf.resize(start + padded_len, 0);
    Ok(())
}

fn push_nlmsg<F>(
    buf: &mut Vec<u8>,
    msg_type: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
    build_attrs: F,
) -> Result<(), FirewallError>
where
    F: FnOnce(&mut Vec<u8>) -> Result<(), FirewallError>,
{
    let start = buf.len();
    // nlmsghdr (16 bytes)
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched below
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel)

    // nfgenmsg (4 bytes): nfgen_family (u8), version (u8), res_id (__be16)
    buf.push(family);
    buf.push(NFNETLINK_V0);
    // res_id is passed as `10u16.to_be()` (already byte-swapped into native
    // representation of __be16) or `0`; writing `.to_ne_bytes()` preserves exact
    // big-endian wire bytes on all architectures.
    buf.extend_from_slice(&res_id.to_ne_bytes());

    build_attrs(buf)?;

    let len = u32::try_from(buf.len() - start)
        .map_err(|_| FirewallError::Build("netlink message exceeds u32 length".into()))?;
    buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
    debug_assert_eq!(buf.len() % NLMSG_ALIGNTO, 0);
    Ok(())
}

const fn nft_msg(sub_msg: u16) -> u16 {
    (NFNL_SUBSYS_NFTABLES << 8) | sub_msg
}

fn encode_expr(buf: &mut Vec<u8>, expr: &Expr) -> Result<(), FirewallError> {
    push_nla_nested(buf, NFTA_LIST_ELEM, |elem| match expr {
        Expr::Meta { key } => {
            push_nla_cstr(elem, NFTA_EXPR_NAME, "meta")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_META_DREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_META_KEY, *key)
            })
        }
        Expr::CtState => {
            push_nla_cstr(elem, NFTA_EXPR_NAME, "ct")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_CT_DREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_CT_KEY, NFT_CT_STATE)
            })
        }
        Expr::Payload { base, offset, len } => {
            push_nla_cstr(elem, NFTA_EXPR_NAME, "payload")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_PAYLOAD_DREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_PAYLOAD_BASE, *base)?;
                push_nla_be32(data, NFTA_PAYLOAD_OFFSET, *offset)?;
                push_nla_be32(data, NFTA_PAYLOAD_LEN, *len)
            })
        }
        Expr::BitwiseMaskXor { len, mask, xor } => {
            let n = usize::try_from(*len)
                .ok()
                .filter(|&n| n > 0 && n <= 4)
                .ok_or_else(|| FirewallError::Build("invalid bitwise operand length".into()))?;
            push_nla_cstr(elem, NFTA_EXPR_NAME, "bitwise")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_BITWISE_SREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_BITWISE_DREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_BITWISE_LEN, *len)?;
                push_nla_be32(data, NFTA_BITWISE_OP, NFT_BITWISE_MASK_XOR)?;
                push_nla_nested(data, NFTA_BITWISE_MASK, |m| {
                    push_nla(m, NFTA_DATA_VALUE, &mask[..n])
                })?;
                push_nla_nested(data, NFTA_BITWISE_XOR, |x| {
                    push_nla(x, NFTA_DATA_VALUE, &xor[..n])
                })
            })
        }
        Expr::Cmp { op, data: val } => {
            push_nla_cstr(elem, NFTA_EXPR_NAME, "cmp")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_CMP_SREG, NFT_REG_1)?;
                push_nla_be32(data, NFTA_CMP_OP, *op)?;
                push_nla_nested(data, NFTA_CMP_DATA, |d| push_nla(d, NFTA_DATA_VALUE, val))
            })
        }
        Expr::Verdict(code) => {
            push_nla_cstr(elem, NFTA_EXPR_NAME, "immediate")?;
            push_nla_nested(elem, NFTA_EXPR_DATA, |data| {
                push_nla_be32(data, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT)?;
                push_nla_nested(data, NFTA_IMMEDIATE_DATA, |d| {
                    push_nla_nested(d, NFTA_DATA_VERDICT, |v| {
                        push_nla_be_i32(v, NFTA_VERDICT_CODE, *code)
                    })
                })
            })
        }
    })
}

/// Builds the full atomic replacement netlink batch for `table` and `rules`.
/// Returns `(wire_bytes, final_seq)`.
pub(crate) fn build_replace_table_batch(
    table: &str,
    rules: &[RuleSpec],
) -> Result<(Vec<u8>, u32), FirewallError> {
    validate_nft_name(table, "table")?;

    let mut buf = Vec::with_capacity(4096 + rules.len() * 512);
    let mut seq = 0u32;
    let res_id = NFNL_SUBSYS_NFTABLES.to_be();

    // 1. NFNL_MSG_BATCH_BEGIN
    push_nlmsg(
        &mut buf,
        NFNL_MSG_BATCH_BEGIN,
        0,
        seq,
        NFPROTO_UNSPEC,
        res_id,
        |_| Ok(()),
    )?;
    seq += 1;

    // 2. Ensure table exists before delete (NEWTABLE with NLM_F_CREATE, NO NLM_F_EXCL)
    push_nlmsg(
        &mut buf,
        nft_msg(NFT_MSG_NEWTABLE),
        NLM_F_CREATE,
        seq,
        NFPROTO_INET,
        0,
        |b| push_nla_cstr(b, NFTA_TABLE_NAME, table),
    )?;
    seq += 1;

    // 3. Delete existing table inside the same atomic batch
    push_nlmsg(
        &mut buf,
        nft_msg(NFT_MSG_DELTABLE),
        0,
        seq,
        NFPROTO_INET,
        0,
        |b| push_nla_cstr(b, NFTA_TABLE_NAME, table),
    )?;
    seq += 1;

    // 4. Recreate fresh table exclusively
    push_nlmsg(
        &mut buf,
        nft_msg(NFT_MSG_NEWTABLE),
        NLM_F_CREATE | NLM_F_EXCL,
        seq,
        NFPROTO_INET,
        0,
        |b| push_nla_cstr(b, NFTA_TABLE_NAME, table),
    )?;
    seq += 1;

    // 5. Create forward, input, output base chains with drop policy
    for hook in ChainHook::ALL {
        push_nlmsg(
            &mut buf,
            nft_msg(NFT_MSG_NEWCHAIN),
            NLM_F_CREATE,
            seq,
            NFPROTO_INET,
            0,
            |b| {
                push_nla_cstr(b, NFTA_CHAIN_TABLE, table)?;
                push_nla_cstr(b, NFTA_CHAIN_NAME, hook.name())?;
                push_nla_nested(b, NFTA_CHAIN_HOOK, |h| {
                    push_nla_be32(h, NFTA_HOOK_HOOKNUM, hook.hooknum())?;
                    push_nla_be_i32(h, NFTA_HOOK_PRIORITY, 0)
                })?;
                push_nla_be_i32(b, NFTA_CHAIN_POLICY, NF_DROP)?;
                push_nla_cstr(b, NFTA_CHAIN_TYPE, "filter")
            },
        )?;
        seq += 1;
    }

    // 6. Append all rules
    for rule in rules {
        push_nlmsg(
            &mut buf,
            nft_msg(NFT_MSG_NEWRULE),
            NLM_F_CREATE | NLM_F_APPEND,
            seq,
            NFPROTO_INET,
            0,
            |b| {
                push_nla_cstr(b, NFTA_RULE_TABLE, table)?;
                push_nla_cstr(b, NFTA_RULE_CHAIN, rule.chain.name())?;
                push_nla_nested(b, NFTA_RULE_EXPRESSIONS, |exprs| {
                    for expr in &rule.exprs {
                        encode_expr(exprs, expr)?;
                    }
                    Ok(())
                })
            },
        )?;
        seq += 1;
    }

    // 7. NFNL_MSG_BATCH_END with NLM_F_ACK
    let final_seq = seq;
    push_nlmsg(
        &mut buf,
        NFNL_MSG_BATCH_END,
        NLM_F_ACK,
        final_seq,
        NFPROTO_UNSPEC,
        res_id,
        |_| Ok(()),
    )?;

    Ok((buf, final_seq))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplyStatus {
    NeedMore,
    Done,
}

fn read_u32_ne(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn read_u16_ne(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn read_i32_ne(bytes: &[u8]) -> i32 {
    i32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Parses one netlink reply datagram (possibly containing multiple `nlmsghdr`
/// messages). Returns an error on any non-zero `NLMSG_ERROR`, `Done` once
/// the ACK/DONE for `final_seq` is observed, or `NeedMore` otherwise.
fn process_reply_datagram(buf: &[u8], final_seq: u32) -> Result<ReplyStatus, FirewallError> {
    if buf.is_empty() {
        return Err(FirewallError::Netlink(
            "empty netlink reply datagram".into(),
        ));
    }

    let mut offset = 0usize;
    while offset < buf.len() {
        let remaining = &buf[offset..];
        if remaining.len() < NLMSG_HDRLEN {
            return Err(FirewallError::Netlink(
                "truncated netlink message header".into(),
            ));
        }

        let nlmsg_len = read_u32_ne(&remaining[0..4]) as usize;
        let nlmsg_type = read_u16_ne(&remaining[4..6]);
        let nlmsg_seq = read_u32_ne(&remaining[8..12]);

        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > remaining.len() {
            return Err(FirewallError::Netlink(format!(
                "invalid netlink message length {nlmsg_len} (remaining {})",
                remaining.len()
            )));
        }

        let payload = &remaining[NLMSG_HDRLEN..nlmsg_len];
        match nlmsg_type {
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return Err(FirewallError::Netlink(
                        "truncated NLMSG_ERROR payload".into(),
                    ));
                }
                let err_code = read_i32_ne(&payload[0..4]);
                if err_code != 0 {
                    let errno = i32::try_from(err_code.unsigned_abs()).unwrap_or(libc::EINVAL);
                    return Err(FirewallError::NetlinkErrno {
                        seq: nlmsg_seq,
                        errno,
                    });
                }
                if nlmsg_seq == final_seq {
                    return Ok(ReplyStatus::Done);
                }
            }
            NLMSG_DONE => {
                if nlmsg_seq == final_seq {
                    return Ok(ReplyStatus::Done);
                }
            }
            NLMSG_NOOP => {}
            _ => {}
        }

        let step = align4(nlmsg_len);
        if step > remaining.len() {
            // Final message in datagram may omit trailing alignment padding.
            break;
        }
        offset += step;
    }

    Ok(ReplyStatus::NeedMore)
}

fn set_socket_timeout(sock: &Socket, opt: libc::c_int, dur: Duration) -> Result<(), FirewallError> {
    let tv = libc::timeval {
        tv_sec: dur.as_secs() as libc::time_t,
        tv_usec: dur.subsec_micros() as libc::suseconds_t,
    };
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            (&tv as *const libc::timeval).cast::<libc::c_void>(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(FirewallError::Netlink(format!(
            "setsockopt timeout failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Sends a finalized netlink batch over `NETLINK_NETFILTER` and drains kernel
/// ACKs until `final_seq` (or returns the exact kernel errno on error).
pub(crate) fn send_batch(batch: &[u8], final_seq: u32) -> Result<(), FirewallError> {
    let mut sock = Socket::new(NETLINK_NETFILTER)
        .map_err(|e| FirewallError::Netlink(format!("open NETLINK_NETFILTER socket: {e}")))?;
    sock.bind_auto()
        .map_err(|e| FirewallError::Netlink(format!("bind netlink socket: {e}")))?;
    let kernel = SocketAddr::new(0, 0);
    sock.connect(&kernel)
        .map_err(|e| FirewallError::Netlink(format!("connect netlink socket: {e}")))?;

    set_socket_timeout(&sock, libc::SO_RCVTIMEO, SOCKET_TIMEOUT)?;
    set_socket_timeout(&sock, libc::SO_SNDTIMEO, SOCKET_TIMEOUT)?;

    // Ensure send buffer accommodates max-size rule batches (~16 CIDRs x 8 ports).
    if batch.len() > 128 * 1024 {
        let sndbuf = i32::try_from(batch.len().clamp(262_144, 1_048_576)).unwrap_or(1_048_576);
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&sndbuf as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let sent = sock
        .send(batch, 0)
        .map_err(|e| FirewallError::Netlink(format!("send netlink batch: {e}")))?;
    if sent != batch.len() {
        return Err(FirewallError::Netlink(format!(
            "short netlink send: sent {sent} of {} bytes",
            batch.len()
        )));
    }

    let deadline = Instant::now() + SOCKET_TIMEOUT;
    loop {
        match sock.recv_from_full() {
            Ok((reply, sender)) => {
                if sender.port_number() != 0 {
                    return Err(FirewallError::Netlink(format!(
                        "unexpected netlink sender port {}",
                        sender.port_number()
                    )));
                }
                if process_reply_datagram(&reply, final_seq)? == ReplyStatus::Done {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted && Instant::now() < deadline => {
                continue;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                return Err(FirewallError::Netlink(
                    "timed out waiting for kernel netlink ACK".into(),
                ));
            }
            Err(e) => {
                return Err(FirewallError::Netlink(format!(
                    "recv netlink ACK failed: {e}"
                )));
            }
        }
    }
}

/// Atomically replaces `table` (`inet`) with `rules` in a single kernel batch.
pub(crate) fn apply_table(table: &str, rules: &[RuleSpec]) -> Result<(), FirewallError> {
    let (batch, final_seq) = build_replace_table_batch(table, rules)?;
    send_batch(&batch, final_seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ParsedMsg<'a> {
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
        family: u8,
        version: u8,
        res_id_wire: [u8; 2],
        attrs: &'a [u8],
    }

    fn parse_batch(buf: &[u8]) -> Vec<ParsedMsg<'_>> {
        let mut msgs = Vec::new();
        let mut off = 0usize;
        while off < buf.len() {
            let rem = &buf[off..];
            let len = read_u32_ne(&rem[0..4]) as usize;
            assert!(len >= 20 && len <= rem.len(), "bad nlmsg_len={len}");
            assert_eq!(len % NLMSG_ALIGNTO, 0, "unaligned nlmsg_len={len}");
            msgs.push(ParsedMsg {
                nlmsg_type: read_u16_ne(&rem[4..6]),
                nlmsg_flags: read_u16_ne(&rem[6..8]),
                nlmsg_seq: read_u32_ne(&rem[8..12]),
                nlmsg_pid: read_u32_ne(&rem[12..16]),
                family: rem[16],
                version: rem[17],
                res_id_wire: [rem[18], rem[19]],
                attrs: &rem[20..len],
            });
            off += align4(len);
        }
        assert_eq!(off, buf.len());
        msgs
    }

    struct ParsedAttr<'a> {
        nla_type: u16,
        nested: bool,
        payload: &'a [u8],
    }

    fn parse_attrs(mut buf: &[u8]) -> Vec<ParsedAttr<'_>> {
        let mut out = Vec::new();
        while !buf.is_empty() {
            let len = read_u16_ne(&buf[0..2]) as usize;
            let raw_type = read_u16_ne(&buf[2..4]);
            assert!(len >= 4 && len <= buf.len(), "bad nla_len={len}");
            out.push(ParsedAttr {
                nla_type: raw_type & !NLA_F_NESTED,
                nested: (raw_type & NLA_F_NESTED) != 0,
                payload: &buf[4..len],
            });
            let step = align4(len);
            buf = &buf[step..];
        }
        out
    }

    fn mk_nlmsg_error(seq: u32, err: i32) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&(36u32).to_ne_bytes()); // 16 hdr + 4 err + 16 orig hdr
        msg.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        msg.extend_from_slice(&0u16.to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.extend_from_slice(&err.to_ne_bytes());
        msg.extend_from_slice(&[0u8; 16]);
        msg
    }

    #[test]
    fn batch_framing_sequences_flags_and_res_id() {
        let rule = RuleBuilder::new(ChainHook::Input)
            .iifname("lo")
            .unwrap()
            .accept();
        let (batch, final_seq) = build_replace_table_batch("vpn_sidecar", &[rule]).unwrap();
        let msgs = parse_batch(&batch);

        // BEGIN, NEWTABLE, DELTABLE, NEWTABLE(EXCL), 3 NEWCHAIN, 1 NEWRULE, END = 9
        assert_eq!(msgs.len(), 9);
        assert_eq!(final_seq, 8);
        for (idx, m) in msgs.iter().enumerate() {
            assert_eq!(m.nlmsg_seq, idx as u32);
            assert_eq!(m.nlmsg_pid, 0);
            assert_eq!(m.version, NFNETLINK_V0);
            assert_ne!(m.nlmsg_flags & NLM_F_REQUEST, 0);
        }

        // BATCH_BEGIN
        assert_eq!(msgs[0].nlmsg_type, NFNL_MSG_BATCH_BEGIN);
        assert_eq!(msgs[0].family, NFPROTO_UNSPEC);
        assert_eq!(msgs[0].res_id_wire, 10u16.to_be_bytes());
        assert_eq!(msgs[0].nlmsg_flags, NLM_F_REQUEST);

        // NEWTABLE (no EXCL) -> DELTABLE -> NEWTABLE (EXCL)
        assert_eq!(msgs[1].nlmsg_type, nft_msg(NFT_MSG_NEWTABLE));
        assert_eq!(msgs[1].family, NFPROTO_INET);
        assert_eq!(msgs[1].nlmsg_flags, NLM_F_REQUEST | NLM_F_CREATE);
        assert_eq!(msgs[1].res_id_wire, [0, 0]);

        assert_eq!(msgs[2].nlmsg_type, nft_msg(NFT_MSG_DELTABLE));
        assert_eq!(msgs[2].nlmsg_flags, NLM_F_REQUEST);

        assert_eq!(msgs[3].nlmsg_type, nft_msg(NFT_MSG_NEWTABLE));
        assert_eq!(
            msgs[3].nlmsg_flags,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL
        );

        // Chains: forward, input, output
        for (i, expected_hook) in [
            ("forward", NF_INET_FORWARD),
            ("input", NF_INET_LOCAL_IN),
            ("output", NF_INET_LOCAL_OUT),
        ]
        .iter()
        .enumerate()
        {
            let m = &msgs[4 + i];
            assert_eq!(m.nlmsg_type, nft_msg(NFT_MSG_NEWCHAIN));
            assert_eq!(m.nlmsg_flags, NLM_F_REQUEST | NLM_F_CREATE);
            let attrs = parse_attrs(m.attrs);
            assert_eq!(attrs[0].nla_type, NFTA_CHAIN_TABLE);
            assert_eq!(attrs[0].payload, b"vpn_sidecar\0");
            assert_eq!(attrs[1].nla_type, NFTA_CHAIN_NAME);
            assert_eq!(
                attrs[1].payload,
                format!("{}\0", expected_hook.0).as_bytes()
            );
            assert_eq!(attrs[2].nla_type, NFTA_CHAIN_HOOK);
            assert!(attrs[2].nested);
            let hook_attrs = parse_attrs(attrs[2].payload);
            assert_eq!(hook_attrs[0].nla_type, NFTA_HOOK_HOOKNUM);
            assert_eq!(hook_attrs[0].payload, expected_hook.1.to_be_bytes());
            assert_eq!(hook_attrs[1].nla_type, NFTA_HOOK_PRIORITY);
            assert_eq!(hook_attrs[1].payload, 0i32.to_be_bytes());
            assert_eq!(attrs[3].nla_type, NFTA_CHAIN_POLICY);
            assert_eq!(attrs[3].payload, NF_DROP.to_be_bytes());
            assert_eq!(attrs[4].nla_type, NFTA_CHAIN_TYPE);
            assert_eq!(attrs[4].payload, b"filter\0");
        }

        // Rule
        assert_eq!(msgs[7].nlmsg_type, nft_msg(NFT_MSG_NEWRULE));
        assert_eq!(
            msgs[7].nlmsg_flags,
            NLM_F_REQUEST | NLM_F_CREATE | NLM_F_APPEND
        );

        // BATCH_END
        assert_eq!(msgs[8].nlmsg_type, NFNL_MSG_BATCH_END);
        assert_eq!(msgs[8].family, NFPROTO_UNSPEC);
        assert_eq!(msgs[8].res_id_wire, 10u16.to_be_bytes());
        assert_eq!(msgs[8].nlmsg_flags, NLM_F_REQUEST | NLM_F_ACK);
    }

    #[test]
    fn nla_alignment_and_nested_flag_on_unaligned_strings() {
        // 3-byte NUL string ("lo\0") tests unaligned nla_len=7 padded to 8 inside nested containers.
        let rule = RuleBuilder::new(ChainHook::Input)
            .iifname("lo")
            .unwrap()
            .accept();
        let (batch, _) = build_replace_table_batch("vpn_sidecar", &[rule]).unwrap();
        let msgs = parse_batch(&batch);
        let rule_attrs = parse_attrs(msgs[7].attrs);
        assert_eq!(rule_attrs[2].nla_type, NFTA_RULE_EXPRESSIONS);
        assert!(rule_attrs[2].nested);

        let exprs = parse_attrs(rule_attrs[2].payload);
        assert_eq!(exprs.len(), 3); // meta, cmp, immediate
        assert!(exprs
            .iter()
            .all(|e| e.nla_type == NFTA_LIST_ELEM && e.nested));

        // Cmp expression (index 1)
        let cmp_fields = parse_attrs(exprs[1].payload);
        assert_eq!(cmp_fields[0].payload, b"cmp\0");
        assert!(cmp_fields[1].nested);
        let cmp_data_attrs = parse_attrs(cmp_fields[1].payload);
        assert_eq!(cmp_data_attrs[2].nla_type, NFTA_CMP_DATA);
        assert!(cmp_data_attrs[2].nested);
        let val_attrs = parse_attrs(cmp_data_attrs[2].payload);
        assert_eq!(val_attrs[0].nla_type, NFTA_DATA_VALUE);
        assert_eq!(val_attrs[0].payload, b"lo\0");
    }

    #[test]
    fn meta_mark_and_ct_state_use_host_endian_data_and_be_header_fields() {
        let rule = RuleBuilder::new(ChainHook::Output)
            .mark(0x1234_5678)
            .ct_state(CT_STATE_ESTABLISHED | CT_STATE_RELATED)
            .accept();
        let (batch, _) = build_replace_table_batch("t", &[rule]).unwrap();
        let msgs = parse_batch(&batch);
        let rule_attrs = parse_attrs(msgs[7].attrs);
        let exprs = parse_attrs(rule_attrs[2].payload);
        // meta(mark), cmp(mark), ct(state), bitwise, cmp(state), immediate
        assert_eq!(exprs.len(), 6);

        // meta key is big-endian NFT_META_MARK (3)
        let meta_data = parse_attrs(parse_attrs(exprs[0].payload)[1].payload);
        assert_eq!(meta_data[0].payload, NFT_REG_1.to_be_bytes());
        assert_eq!(meta_data[1].payload, NFT_META_MARK.to_be_bytes());

        // cmp data for mark is host-endian
        let mark_cmp = parse_attrs(parse_attrs(exprs[1].payload)[1].payload);
        let mark_val = parse_attrs(mark_cmp[2].payload);
        assert_eq!(mark_val[0].nla_type, NFTA_DATA_VALUE);
        assert_eq!(mark_val[0].payload, 0x1234_5678u32.to_ne_bytes());

        // bitwise mask for ct state is host-endian (ESTABLISHED | RELATED = 6)
        let bw_data = parse_attrs(parse_attrs(exprs[3].payload)[1].payload);
        assert_eq!(bw_data[2].payload, 4u32.to_be_bytes()); // NFTA_BITWISE_LEN = BE 4
        assert_eq!(bw_data[3].payload, NFT_BITWISE_MASK_XOR.to_be_bytes());
        let mask_val = parse_attrs(bw_data[4].payload);
        assert_eq!(mask_val[0].nla_type, NFTA_DATA_VALUE);
        assert_eq!(mask_val[0].payload, 6u32.to_ne_bytes());
    }

    #[test]
    fn cidr_masking_normalizes_host_bits_and_skips_bitwise_for_slash_32() {
        let cidr20 = Ipv4Cidr {
            addr: Ipv4Addr::new(172, 16, 99, 42),
            prefix: 12,
        };
        let rule20 = RuleBuilder::new(ChainHook::Input)
            .saddr_cidr_v4(cidr20)
            .unwrap()
            .accept();
        // meta(nfproto), cmp(ipv4), payload(saddr), bitwise, cmp, immediate = 6
        assert_eq!(rule20.exprs.len(), 6);
        assert_eq!(
            rule20.exprs[3],
            Expr::BitwiseMaskXor {
                len: 4,
                mask: [255, 240, 0, 0],
                xor: [0, 0, 0, 0],
            }
        );
        assert_eq!(
            rule20.exprs[4],
            Expr::Cmp {
                op: NFT_CMP_EQ,
                data: vec![172, 16, 0, 0],
            }
        );

        let cidr32 = Ipv4Cidr {
            addr: Ipv4Addr::new(192, 168, 1, 5),
            prefix: 32,
        };
        let rule32 = RuleBuilder::new(ChainHook::Input)
            .saddr_cidr_v4(cidr32)
            .unwrap()
            .accept();
        // meta(nfproto), cmp(ipv4), payload(saddr), cmp, immediate = 5
        assert_eq!(rule32.exprs.len(), 5);
        assert_eq!(
            rule32.exprs[3],
            Expr::Cmp {
                op: NFT_CMP_EQ,
                data: vec![192, 168, 1, 5],
            }
        );
    }

    #[test]
    fn multi_message_ack_and_errno_parsing() {
        let mut ack_datagram = Vec::new();
        ack_datagram.extend_from_slice(&mk_nlmsg_error(2, 0));
        ack_datagram.extend_from_slice(&mk_nlmsg_error(8, 0));
        assert_eq!(
            process_reply_datagram(&ack_datagram, 8).unwrap(),
            ReplyStatus::Done
        );

        let partial = mk_nlmsg_error(2, 0);
        assert_eq!(
            process_reply_datagram(&partial, 8).unwrap(),
            ReplyStatus::NeedMore
        );

        let mut err_datagram = Vec::new();
        err_datagram.extend_from_slice(&mk_nlmsg_error(2, 0));
        err_datagram.extend_from_slice(&mk_nlmsg_error(5, -libc::EPERM));
        err_datagram.extend_from_slice(&mk_nlmsg_error(8, 0));
        let err = process_reply_datagram(&err_datagram, 8).unwrap_err();
        assert_eq!(
            err,
            FirewallError::NetlinkErrno {
                seq: 5,
                errno: libc::EPERM,
            }
        );
        let msg = err.to_string();
        assert!(msg.contains(&libc::EPERM.to_string()), "{msg}");
    }
}
