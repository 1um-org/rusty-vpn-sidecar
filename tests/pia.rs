//! Privileged end-to-end test for PIA NextGen bootstrap, WireGuard kernel
//! tunnel, port forwarding (`getSignature`/`bindPort`), and fail-closed
//! nftables enforcement against an isolated Fake-PIA peer network namespace.
//!
//! Run with: `cargo run -p priv-runner --locked -- pia`

#![cfg(target_os = "linux")]

mod common;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use common::pki::{
    encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der, SanEntry,
};
use common::{expected_bootstrap_ruleset, expected_drop_all_ruleset, expected_runtime_ruleset};
use futures::channel::{mpsc, oneshot};
use futures::{SinkExt as _, StreamExt as _, TryStreamExt as _};
use rtnetlink::packet_route::route::RouteAttribute;
use rtnetlink::packet_route::rule::RuleAttribute;
use rtnetlink::{LinkUnspec, LinkVeth, LinkWireguard, RouteMessageBuilder};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use vpn_sidecar::config::IpCidr;
use vpn_sidecar::env::Ipv4Cidr;
use vpn_sidecar::firewall::{self, RuntimeFirewallConfig, TABLE};
use vpn_sidecar::net::{self, Nl, REPLY_RULE_PRIORITY, REPLY_TABLE, WG_RULE_PRIORITY, WG_TABLE};
use vpn_sidecar::pia;
use vpn_sidecar::run;
use vpn_sidecar::startup::{startup, LinuxSteps};
use vpn_sidecar::tunnel::kernel::WG_FWMARK;
use vpn_sidecar::tunnel::{HandshakeStatus, KernelTunnel};
use wireguard_uapi::linux::set::{AllowedIp, Device as SetDevice, Peer as SetPeer, WgDeviceF};
use wireguard_uapi::{DeviceInterface, WgSocket};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};

static TEST_LOCK: AtomicBool = AtomicBool::new(false);

struct AsyncTestGuard;

impl AsyncTestGuard {
    async fn acquire() -> Self {
        while TEST_LOCK
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self
    }
}

impl Drop for AsyncTestGuard {
    fn drop(&mut self) {
        TEST_LOCK.store(false, Ordering::Release);
    }
}

const OUTER_IFACE: &str = "pia0";
const PEER_IFACE: &str = "pia-peer";
const WG_SRV_IFACE: &str = "wg-srv";

const CLIENT_OUTER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const GW_OUTER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const META_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

const META_PORT: u16 = 443;
const WG_API_PORT: u16 = 1337;
const WG_LISTEN_PORT: u16 = 51820;
const PF_PORT: u16 = 19999;

const SERVER_VIP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
const PEER_TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);
const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 53);

const META_CN: &str = "meta.pia.test";
const SERVER_CN: &str = "wg.pia.test";

const TEST_USER: &str = "piauser";
const TEST_PASS: &str = "piapass";
const TEST_TOKEN: &str = "tok+e2e/1=";

const PF_PORT_1: u16 = 41234;
const PF_PORT_2: u16 = 41235;
const RPC_PORT: u16 = 9091;

const ENV_KEYS: &[&str] = &[
    "VPN_MODE",
    "OUTER_IFACE",
    "WG_CONFIG_PATH",
    "RPC_PORTS",
    "RPC_ALLOW_CIDR",
    "PIA_SERVER_IP",
    "PIA_SERVER_CN",
    "PIA_META_IP",
    "PIA_META_CN",
    "PIA_AUTH_PORT",
    "PIA_WG_API_PORT",
    "PIA_PF_ENABLED",
    "PIA_PF_PORT",
    "PIA_PORT_FILE",
    "PIA_PF_KEEPALIVE_SECS",
    "PIA_CA_CERT",
    "PIA_USER",
    "PIA_PASS",
    "PIA_TOKEN",
    "PIA_DNS",
];

fn table_listing() -> String {
    let out = Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .output()
        .expect("run nft (test-only)");
    assert!(
        out.status.success(),
        "nft list table inet {TABLE} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

struct EnvGuard {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
}

impl EnvGuard {
    fn capture() -> Self {
        let saved = ENV_KEYS.iter().map(|&k| (k, std::env::var_os(k))).collect();
        for &k in ENV_KEYS {
            std::env::remove_var(k);
        }
        Self { saved }
    }

    fn clear_all(&self) {
        for &k in ENV_KEYS {
            std::env::remove_var(k);
        }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, v) in &self.saved {
            match v {
                Some(val) => std::env::set_var(k, val),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FakePfMode {
    AcquireP1,
    RotateToP2,
    FailAll,
}

struct AddKeyBarrier {
    arrived_tx: Mutex<Option<oneshot::Sender<()>>>,
    release_rx: Mutex<Option<oneshot::Receiver<()>>>,
}

struct FakePiaState {
    mode: FakePfMode,
    get_sig_count: usize,
    bind_port_count: usize,
    sig1_payload: String,
    sig1_sig: String,
    sig2_payload: String,
    sig2_sig: String,
}

impl FakePiaState {
    fn new() -> Self {
        let exp = format_future_rfc3339(48 * 3600);
        let p1_json = format!(r#"{{"port":{PF_PORT_1},"expires_at":"{exp}"}}"#);
        let p2_json = format!(r#"{{"port":{PF_PORT_2},"expires_at":"{exp}"}}"#);
        Self {
            mode: FakePfMode::AcquireP1,
            get_sig_count: 0,
            bind_port_count: 0,
            sig1_payload: STANDARD.encode(p1_json.as_bytes()),
            sig1_sig: "fake-sig-p1+==".to_string(),
            sig2_payload: STANDARD.encode(p2_json.as_bytes()),
            sig2_sig: "fake-sig-p2+==".to_string(),
        }
    }
}

fn format_future_rfc3339(offset_secs: u64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + offset_secs;
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Howard Hinnant civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn percent_decode(raw: &str) -> Vec<u8> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn parse_query_params(target: &str) -> (&str, HashMap<String, String>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let k_dec = String::from_utf8(percent_decode(k)).unwrap();
        let v_dec = String::from_utf8(percent_decode(v)).unwrap();
        map.insert(k_dec, v_dec);
    }
    (path, map)
}

async fn read_http_head<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

async fn write_http_json<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    body: &str,
) -> std::io::Result<()> {
    let reason = if status == 200 { "OK" } else { "ERR" };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

enum PeerProbeCmd {
    Tcp {
        port: u16,
        reply: oneshot::Sender<Result<Vec<u8>, String>>,
    },
    Udp {
        port: u16,
        reply: oneshot::Sender<Result<Vec<u8>, String>>,
    },
}

struct PeerNetnsHandle {
    pf_state: Arc<Mutex<FakePiaState>>,
    add_key_barrier: Arc<Mutex<Option<Arc<AddKeyBarrier>>>>,
    probe_tx: mpsc::Sender<PeerProbeCmd>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for PeerNetnsHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn open_current_thread_netns() -> OwnedFd {
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    let thread_path = format!("/proc/{}/task/{tid}/ns/net", std::process::id());
    let file = File::open(&thread_path)
        .or_else(|_| File::open("/proc/thread-self/ns/net"))
        .unwrap_or_else(|e| panic!("open thread netns ({thread_path}): {e}"));
    unsafe { OwnedFd::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(file)) }
}

fn configure_wg_srv(srv_priv: &[u8; 32], client_pub: Option<&[u8; 32]>) -> Result<(), String> {
    let mut device = SetDevice::from_ifname(WG_SRV_IFACE)
        .flags(vec![WgDeviceF::ReplacePeers])
        .private_key(srv_priv)
        .listen_port(WG_LISTEN_PORT);

    if let Some(cpub) = client_pub {
        let allowed = vec![AllowedIp {
            ipaddr: &IpAddr::V4(PEER_TUN_IP),
            cidr_mask: Some(32),
        }];
        let peer = SetPeer::from_public_key(cpub).allowed_ips(allowed);
        device = device.peers(vec![peer]);
    }

    let mut wg = WgSocket::connect().map_err(|e| format!("wg-srv socket: {e}"))?;
    wg.set_device(device)
        .map_err(|e| format!("wg-srv set_device: {e}"))
}

fn build_tls_acceptor(
    leaf_cert: rustls_pki_types::CertificateDer<'static>,
    leaf_key: &p256::ecdsa::SigningKey,
) -> TlsAcceptor {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert], pkcs8_key_der(leaf_key))
        .unwrap();
    TlsAcceptor::from(Arc::new(cfg))
}

async fn spawn_peer_netns(
    ca_key: p256::ecdsa::SigningKey,
    ca_cn: String,
    main_nl: &Nl,
) -> PeerNetnsHandle {
    let (ns_tx, ns_rx) = std::sync::mpsc::sync_channel::<OwnedFd>(1);
    let (veth_ready_tx, veth_ready_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (srv_up_tx, srv_up_rx) = std::sync::mpsc::sync_channel::<()>(1);

    let pf_state = Arc::new(Mutex::new(FakePiaState::new()));
    let add_key_barrier: Arc<Mutex<Option<Arc<AddKeyBarrier>>>> = Arc::new(Mutex::new(None));
    let (probe_tx, mut probe_rx) = mpsc::channel::<PeerProbeCmd>(16);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let pf_state_srv = pf_state.clone();
    let barrier_srv = add_key_barrier.clone();

    let join = std::thread::Builder::new()
        .name("fake-pia-peer-netns".into())
        .spawn(move || {
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNET) };
            assert_eq!(
                rc,
                0,
                "unshare(CLONE_NEWNET) failed: {}",
                std::io::Error::last_os_error()
            );
            let fd = open_current_thread_netns();
            ns_tx.send(fd).expect("send peer netns fd");
            veth_ready_rx.recv().expect("wait for veth move");

            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("peer tokio runtime");

            rt.block_on(async move {
                let nl = Nl::connect().expect("peer netlink");
                let h = nl.handle();

                let lo_idx = nl.require_link_index("lo").await.expect("peer lo");
                h.link()
                    .set(LinkUnspec::new_with_index(lo_idx).up().build())
                    .execute()
                    .await
                    .expect("peer lo up");

                let peer_idx = nl
                    .require_link_index(PEER_IFACE)
                    .await
                    .expect("pia-peer in peer netns");
                h.link()
                    .set(LinkUnspec::new_with_index(peer_idx).up().build())
                    .execute()
                    .await
                    .expect("pia-peer up");

                // SERVER_IP (198.51.100.20/24) MUST be added first so it is the
                // primary IPv4 address on pia-peer and wg-srv replies with saddr 198.51.100.20.
                net::add_addresses(
                    h,
                    PEER_IFACE,
                    &[
                        IpCidr {
                            addr: IpAddr::V4(SERVER_IP),
                            prefix: 24,
                        },
                        IpCidr {
                            addr: IpAddr::V4(GW_OUTER_IP),
                            prefix: 24,
                        },
                        IpCidr {
                            addr: IpAddr::V4(META_IP),
                            prefix: 32,
                        },
                    ],
                )
                .await
                .expect("add peer veth addrs");

                // Ephemeral WireGuard server keypair & interface wg-srv
                let mut wg_seed = [0u8; 32];
                getrandom::getrandom(&mut wg_seed).expect("getrandom wg-srv");
                let wg_secret = X25519Secret::from(wg_seed);
                let wg_pub = X25519Public::from(&wg_secret);
                let srv_priv_bytes = wg_secret.to_bytes();
                let srv_pub_b64 = STANDARD.encode(wg_pub.as_bytes());

                h.link()
                    .add(LinkWireguard::new(WG_SRV_IFACE).build())
                    .execute()
                    .await
                    .expect("add wg-srv");
                configure_wg_srv(&srv_priv_bytes, None).expect("init wg-srv");
                let wg_srv_idx = nl.require_link_index(WG_SRV_IFACE).await.unwrap();
                h.link()
                    .set(LinkUnspec::new_with_index(wg_srv_idx).up().build())
                    .execute()
                    .await
                    .expect("wg-srv up");
                net::add_addresses(
                    h,
                    WG_SRV_IFACE,
                    &[IpCidr {
                        addr: IpAddr::V4(SERVER_VIP),
                        prefix: 24,
                    }],
                )
                .await
                .expect("wg-srv add 10.200.0.1/24");

                // Ephemeral leaf certs + TLS acceptors
                let meta_key = key_from_seed(51);
                let meta_cert = make_leaf_cert(
                    &ca_cn,
                    &ca_key,
                    &[META_CN],
                    &meta_key,
                    Some(&[SanEntry::Dns(META_CN)]),
                    b"400101000000Z",
                );
                let meta_acc = build_tls_acceptor(meta_cert, &meta_key);

                let wg_cert_key = key_from_seed(52);
                // CN-only cert (no SAN) matching real PIA WireGuard API servers
                let wg_cert = make_leaf_cert(
                    &ca_cn,
                    &ca_key,
                    &[SERVER_CN],
                    &wg_cert_key,
                    None,
                    b"400101000000Z",
                );
                let wg_acc = build_tls_acceptor(wg_cert, &wg_cert_key);

                let meta_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
                    META_IP, META_PORT,
                )))
                .await
                .expect("bind meta 443");
                let wg_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
                    SERVER_IP,
                    WG_API_PORT,
                )))
                .await
                .expect("bind wg api 1337");
                let pf_listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(
                    SERVER_VIP, PF_PORT,
                )))
                .await
                .expect("bind pf 19999");

                // 1) Meta auth server (/authv3/generateToken)
                let expected_basic =
                    format!("Authorization: Basic {}", STANDARD.encode(format!("{TEST_USER}:{TEST_PASS}")));
                let meta_task = tokio::spawn(async move {
                    loop {
                        let Ok((sock, _)) = meta_listener.accept().await else {
                            break;
                        };
                        let acc = meta_acc.clone();
                        let auth_hdr = expected_basic.clone();
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(sock).await else {
                                return;
                            };
                            let Ok(req) = read_http_head(&mut tls).await else {
                                return;
                            };
                            let first = req.lines().next().unwrap_or("");
                            if first.starts_with("GET /authv3/generateToken ")
                                && req.lines().any(|l| l == auth_hdr)
                            {
                                let body = format!(r#"{{"token":"{TEST_TOKEN}"}}"#);
                                let _ = write_http_json(&mut tls, 200, &body).await;
                            } else {
                                let _ = write_http_json(&mut tls, 401, r#"{"status":"ERR"}"#).await;
                            }
                        });
                    }
                });

                // 2) WG registration server (/addKey)
                let wg_acc_api = wg_acc.clone();
                let wg_task = tokio::spawn(async move {
                    loop {
                        let Ok((sock, _)) = wg_listener.accept().await else {
                            break;
                        };
                        let acc = wg_acc_api.clone();
                        let bar_holder = barrier_srv.clone();
                        let srv_pub = srv_pub_b64.clone();
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(sock).await else {
                                return;
                            };
                            let Ok(req) = read_http_head(&mut tls).await else {
                                return;
                            };
                            let target = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("");
                            let (path, params) = parse_query_params(target);
                            if path != "/addKey"
                                || params.get("pt").map(String::as_str) != Some(TEST_TOKEN)
                            {
                                let _ = write_http_json(&mut tls, 400, r#"{"status":"ERR"}"#).await;
                                return;
                            }
                            let Some(pub_b64) = params.get("pubkey") else {
                                let _ = write_http_json(&mut tls, 400, r#"{"status":"ERR"}"#).await;
                                return;
                            };
                            let Ok(pub_vec) = STANDARD.decode(pub_b64) else {
                                let _ = write_http_json(&mut tls, 400, r#"{"status":"ERR"}"#).await;
                                return;
                            };
                            let Ok(client_pub): Result<[u8; 32], _> = pub_vec.try_into() else {
                                let _ = write_http_json(&mut tls, 400, r#"{"status":"ERR"}"#).await;
                                return;
                            };

                            let barrier = bar_holder.lock().unwrap().take();
                            if let Some(b) = barrier {
                                if let Some(tx) = b.arrived_tx.lock().unwrap().take() {
                                    let _ = tx.send(());
                                }
                                let rx = b.release_rx.lock().unwrap().take();
                                if let Some(rx) = rx {
                                    let _ = rx.await;
                                }
                            }

                            if configure_wg_srv(&srv_priv_bytes, Some(&client_pub)).is_err() {
                                let _ = write_http_json(&mut tls, 500, r#"{"status":"ERR"}"#).await;
                                return;
                            }
                            let body = format!(
                                r#"{{"status":"OK","server_ip":"203.0.113.99","server_key":"{srv_pub}","server_port":{WG_LISTEN_PORT},"peer_ip":"{PEER_TUN_IP}","server_vip":"{SERVER_VIP}","dns_servers":["{DNS_IP}"]}}"#
                            );
                            let _ = write_http_json(&mut tls, 200, &body).await;
                        });
                    }
                });

                // 3) PF server over tunnel (10.200.0.1:19999)
                let pf_task = tokio::spawn(async move {
                    loop {
                        let Ok((sock, _)) = pf_listener.accept().await else {
                            break;
                        };
                        let acc = wg_acc.clone();
                        let st = pf_state_srv.clone();
                        tokio::spawn(async move {
                            let Ok(mut tls) = acc.accept(sock).await else {
                                return;
                            };
                            let Ok(req) = read_http_head(&mut tls).await else {
                                return;
                            };
                            let target = req
                                .lines()
                                .next()
                                .and_then(|l| l.split_whitespace().nth(1))
                                .unwrap_or("");
                            let (path, params) = parse_query_params(target);
                            let (code, body) = {
                                let mut guard = st.lock().unwrap();
                                match path {
                                    "/getSignature" => {
                                        guard.get_sig_count += 1;
                                        if params.get("token").map(String::as_str) != Some(TEST_TOKEN) {
                                            (401, r#"{"status":"ERR","payload":"","signature":""}"#.into())
                                        } else {
                                            match guard.mode {
                                                FakePfMode::AcquireP1 => (
                                                    200,
                                                    format!(
                                                        r#"{{"status":"OK","payload":"{}","signature":"{}"}}"#,
                                                        guard.sig1_payload, guard.sig1_sig
                                                    ),
                                                ),
                                                FakePfMode::RotateToP2 => (
                                                    200,
                                                    format!(
                                                        r#"{{"status":"OK","payload":"{}","signature":"{}"}}"#,
                                                        guard.sig2_payload, guard.sig2_sig
                                                    ),
                                                ),
                                                FakePfMode::FailAll => (
                                                    200,
                                                    r#"{"status":"ERR","payload":"","signature":""}"#.into(),
                                                ),
                                            }
                                        }
                                    }
                                    "/bindPort" => {
                                        guard.bind_port_count += 1;
                                        let pay = params.get("payload").map(String::as_str).unwrap_or("");
                                        let sig = params.get("signature").map(String::as_str).unwrap_or("");
                                        let ok = match guard.mode {
                                            FakePfMode::AcquireP1 => {
                                                pay == guard.sig1_payload && sig == guard.sig1_sig
                                            }
                                            FakePfMode::RotateToP2 => {
                                                pay == guard.sig2_payload && sig == guard.sig2_sig
                                            }
                                            FakePfMode::FailAll => false,
                                        };
                                        if ok {
                                            (200, r#"{"status":"OK"}"#.into())
                                        } else {
                                            (200, r#"{"status":"ERR"}"#.into())
                                        }
                                    }
                                    _ => (404, r#"{"status":"ERR"}"#.into()),
                                }
                            };
                            let _ = write_http_json(&mut tls, code, &body).await;
                        });
                    }
                });

                // 4) Probe worker running inside peer netns
                let probe_task = tokio::spawn(async move {
                    let mut used_udp_sports: HashSet<u16> = HashSet::new();
                    while let Some(cmd) = probe_rx.next().await {
                        match cmd {
                            PeerProbeCmd::Tcp { port, reply } => {
                                let dst = SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, port));
                                let res = tokio::time::timeout(Duration::from_millis(600), async {
                                    let mut s = TcpStream::connect(dst).await.map_err(|e| e.to_string())?;
                                    s.write_all(b"ping-tcp").await.map_err(|e| e.to_string())?;
                                    let mut buf = [0u8; 16];
                                    let n = s.read(&mut buf).await.map_err(|e| e.to_string())?;
                                    Ok::<Vec<u8>, String>(buf[..n].to_vec())
                                })
                                .await
                                .map_err(|_| "tcp probe timed out".to_string())
                                .and_then(|r| r);
                                let _ = reply.send(res);
                            }
                            PeerProbeCmd::Udp { port, reply } => {
                                let dst = SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, port));
                                let res = tokio::time::timeout(Duration::from_millis(600), async {
                                    // Avoid reusing any previously used source port so
                                    // closed-port probes always test fresh NEW conntrack state.
                                    let mut held = Vec::new();
                                    let sock = loop {
                                        let candidate = UdpSocket::bind(SocketAddr::V4(
                                            SocketAddrV4::new(SERVER_VIP, 0),
                                        ))
                                        .await
                                        .map_err(|e| e.to_string())?;
                                        let sport = candidate
                                            .local_addr()
                                            .map_err(|e| e.to_string())?
                                            .port();
                                        if used_udp_sports.insert(sport) {
                                            break candidate;
                                        }
                                        if held.len() >= 64 {
                                            return Err(
                                                "exhausted retries finding fresh UDP source port"
                                                    .to_string(),
                                            );
                                        }
                                        held.push(candidate);
                                    };
                                    drop(held);
                                    sock.send_to(b"ping-udp", dst)
                                        .await
                                        .map_err(|e| e.to_string())?;
                                    let mut buf = [0u8; 16];
                                    let (n, _) =
                                        sock.recv_from(&mut buf).await.map_err(|e| e.to_string())?;
                                    Ok::<Vec<u8>, String>(buf[..n].to_vec())
                                })
                                .await
                                .map_err(|_| "udp probe timed out".to_string())
                                .and_then(|r| r);
                                let _ = reply.send(res);
                            }
                        }
                    }
                });

                srv_up_tx.send(()).expect("signal servers up");
                let _ = shutdown_rx.await;

                meta_task.abort();
                wg_task.abort();
                pf_task.abort();
                probe_task.abort();
            });
        })
        .expect("spawn peer netns thread");

    let peer_ns_fd = ns_rx.recv().expect("recv peer netns fd");
    let h = main_nl.handle();

    // Clean any leftovers from interrupted runs before creating pia0/pia-peer.
    for stale in [OUTER_IFACE, PEER_IFACE, "wg0"] {
        if let Some(idx) = main_nl.link_index(stale).await.unwrap() {
            let _ = h.link().del(idx).execute().await;
        }
    }

    h.link()
        .add(LinkVeth::new(OUTER_IFACE, PEER_IFACE).build())
        .execute()
        .await
        .expect("create pia0/pia-peer veth");
    let pia0_idx = main_nl.require_link_index(OUTER_IFACE).await.unwrap();
    let peer_idx = main_nl.require_link_index(PEER_IFACE).await.unwrap();

    h.link()
        .set(
            LinkUnspec::new_with_index(peer_idx)
                .setns_by_fd(peer_ns_fd.as_raw_fd())
                .build(),
        )
        .execute()
        .await
        .expect("move pia-peer into peer netns");
    drop(peer_ns_fd);

    h.link()
        .set(LinkUnspec::new_with_index(pia0_idx).up().build())
        .execute()
        .await
        .expect("pia0 up");
    net::add_addresses(
        h,
        OUTER_IFACE,
        &[IpCidr {
            addr: IpAddr::V4(CLIENT_OUTER_IP),
            prefix: 24,
        }],
    )
    .await
    .expect("pia0 address");

    let pia0_def = RouteMessageBuilder::<Ipv4Addr>::new()
        .gateway(GW_OUTER_IP)
        .output_interface(pia0_idx)
        .priority(500)
        .build();
    h.route()
        .add(pia0_def)
        .replace()
        .execute()
        .await
        .expect("pia0 default route");

    veth_ready_tx.send(()).expect("notify peer netns");
    srv_up_rx.recv().expect("wait for peer servers up");

    PeerNetnsHandle {
        pf_state,
        add_key_barrier,
        probe_tx,
        shutdown_tx: Some(shutdown_tx),
        join: Some(join),
    }
}

async fn probe_tcp(tx: &mpsc::Sender<PeerProbeCmd>, port: u16) -> Result<Vec<u8>, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.clone()
        .send(PeerProbeCmd::Tcp {
            port,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "peer probe channel closed".to_string())?;
    reply_rx
        .await
        .map_err(|_| "peer probe reply dropped".to_string())?
}

async fn probe_udp(tx: &mpsc::Sender<PeerProbeCmd>, port: u16) -> Result<Vec<u8>, String> {
    let (reply_tx, reply_rx) = oneshot::channel();
    tx.clone()
        .send(PeerProbeCmd::Udp {
            port,
            reply: reply_tx,
        })
        .await
        .map_err(|_| "peer probe channel closed".to_string())?;
    reply_rx
        .await
        .map_err(|_| "peer probe reply dropped".to_string())?
}

async fn spawn_tcp_echo(bind_addr: SocketAddr, accepted: Arc<AtomicUsize>) {
    let listener = TcpListener::bind(bind_addr).await.expect("bind tcp echo");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            accepted.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    if n > 0 {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                }
            });
        }
    });
}

async fn spawn_udp_echo(bind_addr: SocketAddr, received: Arc<AtomicUsize>) {
    let sock = UdpSocket::bind(bind_addr).await.expect("bind udp echo");
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            received.fetch_add(1, Ordering::Relaxed);
            let _ = sock.send_to(&buf[..n], from).await;
        }
    });
}

async fn cleanup_host_net(saved_resolv: Option<&[u8]>) {
    let _ = KernelTunnel::new("wg0").down().await;
    if let Ok(nl) = Nl::connect() {
        let h = nl.handle();
        let _ = net::clear_tunnel_routing(h).await;

        if let Ok(rules) = common::ipv4_rules(h).await {
            for r in rules {
                let prio = r.attributes.iter().find_map(|a| match a {
                    RuleAttribute::Priority(p) => Some(*p),
                    _ => None,
                });
                let tbl = r
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        RuleAttribute::Table(t) => Some(*t),
                        _ => None,
                    })
                    .unwrap_or(r.header.table as u32);
                if prio == Some(REPLY_RULE_PRIORITY)
                    || tbl == REPLY_TABLE
                    || prio == Some(WG_RULE_PRIORITY)
                    || tbl == WG_TABLE
                {
                    let _ = h.rule().del(r).execute().await;
                }
            }
        }

        for tbl in [WG_TABLE, REPLY_TABLE] {
            if let Ok(routes) = h
                .route()
                .get(RouteMessageBuilder::<Ipv4Addr>::new().table_id(tbl).build())
                .execute()
                .try_collect::<Vec<_>>()
                .await
            {
                for r in routes {
                    let rt_tbl = r
                        .attributes
                        .iter()
                        .find_map(|a| match a {
                            RouteAttribute::Table(t) => Some(*t),
                            _ => None,
                        })
                        .unwrap_or(r.header.table as u32);
                    if rt_tbl == tbl {
                        let _ = h.route().del(r).execute().await;
                    }
                }
            }
        }

        if let Ok(Some(idx)) = nl.link_index(OUTER_IFACE).await {
            let _ = h.link().del(idx).execute().await;
        }
    }
    let _ = firewall::apply_drop_all();
    if let Some(orig) = saved_resolv {
        let _ = std::fs::write("/etc/resolv.conf", orig);
    }
}

struct HostNetGuard {
    saved_resolv: Option<Vec<u8>>,
    cleaned: bool,
}

impl HostNetGuard {
    fn new(saved_resolv: Option<Vec<u8>>) -> Self {
        Self {
            saved_resolv,
            cleaned: false,
        }
    }

    async fn cleanup(mut self) {
        self.cleaned = true;
        cleanup_host_net(self.saved_resolv.as_deref()).await;
    }
}

impl Drop for HostNetGuard {
    fn drop(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        let saved_resolv = self.saved_resolv.take();
        let spawned = std::thread::Builder::new()
            .name("pia-e2e-host-cleanup".into())
            .spawn(move || {
                if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    rt.block_on(cleanup_host_net(saved_resolv.as_deref()));
                } else {
                    let _ = firewall::apply_drop_all();
                }
            });
        match spawned {
            Ok(j) => {
                let _ = j.join();
            }
            Err(_) => {
                let _ = firewall::apply_drop_all();
            }
        }
    }
}

struct TempCleanup {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

impl Drop for TempCleanup {
    fn drop(&mut self) {
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
        for d in self.dirs.iter().rev() {
            let _ = std::fs::remove_dir(d);
        }
    }
}

fn set_common_pia_env(ca_path: &Path, port_file: &Path, server_cn: &str) {
    std::env::set_var("VPN_MODE", "pia");
    std::env::set_var("OUTER_IFACE", OUTER_IFACE);
    std::env::set_var("RPC_PORTS", RPC_PORT.to_string());
    std::env::set_var("RPC_ALLOW_CIDR", "198.51.100.0/24");
    std::env::set_var("PIA_SERVER_IP", SERVER_IP.to_string());
    std::env::set_var("PIA_SERVER_CN", server_cn);
    std::env::set_var("PIA_META_IP", META_IP.to_string());
    std::env::set_var("PIA_META_CN", META_CN);
    std::env::set_var("PIA_AUTH_PORT", META_PORT.to_string());
    std::env::set_var("PIA_WG_API_PORT", WG_API_PORT.to_string());
    std::env::set_var("PIA_PF_ENABLED", "true");
    std::env::set_var("PIA_PF_PORT", PF_PORT.to_string());
    std::env::set_var("PIA_PORT_FILE", port_file.as_os_str());
    std::env::set_var("PIA_PF_KEEPALIVE_SECS", "1");
    std::env::set_var("PIA_CA_CERT", ca_path.as_os_str());
    std::env::set_var("PIA_USER", TEST_USER);
    std::env::set_var("PIA_PASS", TEST_PASS);
    std::env::remove_var("PIA_TOKEN");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- pia"]
async fn fake_pia_tls_bootstrap_pf_lifecycle_and_fail_closed_e2e() {
    let _lock = AsyncTestGuard::acquire().await;
    let env_guard = EnvGuard::capture();
    let saved_resolv = std::fs::read("/etc/resolv.conf").ok();

    let tmp_dir = std::env::temp_dir().join(format!("vpn-sidecar-pia-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let good_ca_path = tmp_dir.join("good_ca.crt");
    let bad_ca_path = tmp_dir.join("bad_ca.crt");
    let port_file = tmp_dir.join("forwarded_port");
    let _tmp_guard = TempCleanup {
        files: vec![good_ca_path.clone(), bad_ca_path.clone(), port_file.clone()],
        dirs: vec![tmp_dir.clone()],
    };

    let ca_key = key_from_seed(61);
    let ca_der = make_ca_cert("Fake PIA CA", &ca_key);
    std::fs::write(&good_ca_path, encode_pem_cert(ca_der.as_ref())).expect("write good CA");

    let wrong_ca_key = key_from_seed(62);
    let wrong_ca_der = make_ca_cert("Wrong PIA CA", &wrong_ca_key);
    std::fs::write(&bad_ca_path, encode_pem_cert(wrong_ca_der.as_ref())).expect("write bad CA");

    let main_nl = Nl::connect().expect("main netlink");
    let host_guard = HostNetGuard::new(saved_resolv);
    let peer = spawn_peer_netns(ca_key, "Fake PIA CA".to_string(), &main_nl).await;

    // 1. Bad CA cert fails closed during startup and keeps drop-all + no wg0.
    env_guard.clear_all();
    set_common_pia_env(&bad_ca_path, &port_file, SERVER_CN);
    {
        let mut steps = LinuxSteps::from_env();
        let mut logs = Vec::new();
        let mut log = |l: &str| logs.push(l.to_string());
        let err = startup(&mut steps, &mut log)
            .await
            .expect_err("wrong CA cert must fail startup");
        assert!(
            err.contains("TLS") || err.contains("tls") || err.contains("Certificate"),
            "{err}"
        );
        assert_eq!(table_listing(), expected_drop_all_ruleset());
        assert_eq!(main_nl.link_index("wg0").await.unwrap(), None);
        assert!(steps.take_pf_config().is_none());
    }

    // 2. Bad PIA_SERVER_CN fails closed during startup and keeps drop-all + no wg0.
    env_guard.clear_all();
    set_common_pia_env(&good_ca_path, &port_file, "wrong.pia.test");
    {
        let mut steps = LinuxSteps::from_env();
        let mut log = |_l: &str| {};
        let err = startup(&mut steps, &mut log)
            .await
            .expect_err("wrong PIA_SERVER_CN must fail startup");
        assert!(err.contains("TLS") || err.contains("Certificate"), "{err}");
        assert_eq!(table_listing(), expected_drop_all_ruleset());
        assert_eq!(main_nl.link_index("wg0").await.unwrap(), None);
        assert!(steps.take_pf_config().is_none());
    }

    // 3. Valid PIA bootstrap paused at /addKey barrier -> inspect bootstrap firewall -> unblock.
    env_guard.clear_all();
    set_common_pia_env(&good_ca_path, &port_file, SERVER_CN);

    let (arrived_tx, arrived_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    let barrier = Arc::new(AddKeyBarrier {
        arrived_tx: Mutex::new(Some(arrived_tx)),
        release_rx: Mutex::new(Some(release_rx)),
    });
    *peer.add_key_barrier.lock().unwrap() = Some(barrier);

    let mut steps = LinuxSteps::from_env();
    let cfg = {
        let mut log = |l: &str| eprintln!("pia-e2e startup: {l}");
        let startup_fut = startup(&mut steps, &mut log);
        let observer_fut = async {
            arrived_rx.await.expect("addKey arrived signal");
            let boot_tbl = table_listing();
            assert_eq!(
                boot_tbl,
                expected_bootstrap_ruleset(
                    OUTER_IFACE,
                    &[(META_IP, META_PORT), (SERVER_IP, WG_API_PORT)],
                )
            );
            assert!(!boot_tbl.contains("wg0"));
            assert!(!boot_tbl.contains(&RPC_PORT.to_string()));
            assert!(!boot_tbl.contains("udp"));
            let _ = release_tx.send(());
        };
        let (res, ()) = tokio::join!(startup_fut, observer_fut);
        res.expect("valid PIA startup must succeed")
    };

    let base_fw_cfg = RuntimeFirewallConfig {
        outer_iface: OUTER_IFACE.to_string(),
        endpoint_ip: SERVER_IP,
        endpoint_port: WG_LISTEN_PORT,
        wg_fwmark: WG_FWMARK,
        rpc_ports: vec![RPC_PORT],
        rpc_allow_cidrs: vec![Ipv4Cidr {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            prefix: 24,
        }],
        forwarded_port: None,
    };
    let rt_tbl = table_listing();
    assert_eq!(rt_tbl, expected_runtime_ruleset(&base_fw_cfg));
    assert!(
        !rt_tbl.contains(&META_IP.to_string()),
        "bootstrap IP leaked into runtime"
    );

    let tunnel = KernelTunnel::new("wg0");
    assert_eq!(tunnel.fwmark().await.unwrap(), Some(WG_FWMARK));

    let wg0_dev = WgSocket::connect()
        .expect("wg0 uapi")
        .get_device(DeviceInterface::from_name("wg0"))
        .expect("get wg0 device");
    assert_eq!(wg0_dev.fwmark, WG_FWMARK);
    assert_eq!(wg0_dev.peers.len(), 1);
    assert_eq!(
        wg0_dev.peers[0].endpoint,
        Some(SocketAddr::V4(SocketAddrV4::new(SERVER_IP, WG_LISTEN_PORT)))
    );
    assert_eq!(wg0_dev.peers[0].persistent_keepalive_interval, 25);

    let wg0_idx = main_nl.require_link_index("wg0").await.unwrap();
    assert_eq!(
        net::ipv4_addresses(main_nl.handle(), wg0_idx)
            .await
            .unwrap(),
        vec![(PEER_TUN_IP, 32)]
    );
    assert_eq!(
        std::fs::read_to_string("/etc/resolv.conf").unwrap(),
        format!(
            "{}\nnameserver {DNS_IP}\n",
            vpn_sidecar::net::resolv::MANAGED_HEADER
        )
    );

    let next_hop = steps.next_hop().expect("next_hop");
    let outer_iface = steps.outer_iface().expect("outer_iface").to_string();
    let pf_cfg = steps.take_pf_config().expect("pf_config");
    assert_eq!(steps.port_file(), Some(port_file.as_path()));

    // 4. Bind TCP/UDP echo servers on wg0 (10.200.0.2) for P1, P2, and RPC 9091.
    let acc_p1_tcp = Arc::new(AtomicUsize::new(0));
    let acc_p1_udp = Arc::new(AtomicUsize::new(0));
    let acc_p2_tcp = Arc::new(AtomicUsize::new(0));
    let acc_p2_udp = Arc::new(AtomicUsize::new(0));
    let acc_rpc_tcp = Arc::new(AtomicUsize::new(0));

    spawn_tcp_echo(
        SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, PF_PORT_1)),
        acc_p1_tcp.clone(),
    )
    .await;
    spawn_udp_echo(
        SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, PF_PORT_1)),
        acc_p1_udp.clone(),
    )
    .await;
    spawn_tcp_echo(
        SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, PF_PORT_2)),
        acc_p2_tcp.clone(),
    )
    .await;
    spawn_udp_echo(
        SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, PF_PORT_2)),
        acc_p2_udp.clone(),
    )
    .await;
    spawn_tcp_echo(
        SocketAddr::V4(SocketAddrV4::new(PEER_TUN_IP, RPC_PORT)),
        acc_rpc_tcp.clone(),
    )
    .await;

    // 5. Run `run::run` concurrently with E2E lifecycle assertions.
    let mut run_log = |l: &str| eprintln!("pia-e2e run: {l}");
    let run_fut = run::run(&cfg, next_hop, &outer_iface, Some(pf_cfg), &mut run_log);

    let driver_fut = async {
        // Phase A: Wait for P1 acquisition (getSignature + bindPort over wg0)
        let want_p1_fw = expected_runtime_ruleset(&RuntimeFirewallConfig {
            forwarded_port: Some(PF_PORT_1),
            ..base_fw_cfg.clone()
        });
        let want_p1_file = format!("{PF_PORT_1}\n");
        let mut p1_ready = false;
        for _ in 0..200 {
            if std::fs::read_to_string(&port_file).ok().as_deref() == Some(&want_p1_file)
                && table_listing() == want_p1_fw
            {
                p1_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(p1_ready, "PF P1 did not activate in time");

        assert!(
            matches!(
                KernelTunnel::new("wg0").handshake_status().await.unwrap(),
                HandshakeStatus::At(_)
            ),
            "wg0 handshake must be established"
        );

        // Inbound TCP & UDP to P1 over wg0 succeed; inbound TCP to 9091 over wg0 is BLOCKED.
        assert_eq!(
            probe_tcp(&peer.probe_tx, PF_PORT_1)
                .await
                .expect("TCP P1 open"),
            b"ping-tcp"
        );
        assert_eq!(
            probe_udp(&peer.probe_tx, PF_PORT_1)
                .await
                .expect("UDP P1 open"),
            b"ping-udp"
        );
        assert!(
            probe_tcp(&peer.probe_tx, RPC_PORT).await.is_err(),
            "TCP 9091 over wg0 must be blocked"
        );
        assert_eq!(acc_rpc_tcp.load(Ordering::Relaxed), 0);

        // Wait up to 5s for keepalive bindPort without redundant getSignature.
        let mut keepalive_ready = false;
        for _ in 0..100 {
            if peer.pf_state.lock().unwrap().bind_port_count >= 2 {
                keepalive_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        {
            let st = peer.pf_state.lock().unwrap();
            assert_eq!(
                st.get_sig_count, 1,
                "keepalive must not re-fetch getSignature"
            );
            assert!(
                keepalive_ready && st.bind_port_count >= 2,
                "keepalive bindPort must run: {}",
                st.bind_port_count
            );
        }

        // Phase B: Rotate port P1 -> P2
        peer.pf_state.lock().unwrap().mode = FakePfMode::RotateToP2;
        let want_p2_fw = expected_runtime_ruleset(&RuntimeFirewallConfig {
            forwarded_port: Some(PF_PORT_2),
            ..base_fw_cfg.clone()
        });
        let want_p2_file = format!("{PF_PORT_2}\n");
        let mut p2_ready = false;
        for _ in 0..200 {
            if std::fs::read_to_string(&port_file).ok().as_deref() == Some(&want_p2_file)
                && table_listing() == want_p2_fw
            {
                p2_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(p2_ready, "PF rotation P1->P2 did not complete in time");

        let p1_tcp_before = acc_p1_tcp.load(Ordering::Relaxed);
        let p1_udp_before = acc_p1_udp.load(Ordering::Relaxed);

        assert_eq!(
            probe_tcp(&peer.probe_tx, PF_PORT_2)
                .await
                .expect("TCP P2 open"),
            b"ping-tcp"
        );
        assert_eq!(
            probe_udp(&peer.probe_tx, PF_PORT_2)
                .await
                .expect("UDP P2 open"),
            b"ping-udp"
        );
        assert!(
            probe_tcp(&peer.probe_tx, PF_PORT_1).await.is_err(),
            "TCP P1 must be closed after rotation"
        );
        assert!(
            probe_udp(&peer.probe_tx, PF_PORT_1).await.is_err(),
            "UDP P1 must be closed after rotation"
        );
        assert_eq!(acc_p1_tcp.load(Ordering::Relaxed), p1_tcp_before);
        assert_eq!(acc_p1_udp.load(Ordering::Relaxed), p1_udp_before);

        // Phase C: Total PF failure -> closes wg0 port & removes port file
        peer.pf_state.lock().unwrap().mode = FakePfMode::FailAll;
        let want_closed_fw = expected_runtime_ruleset(&base_fw_cfg);
        let mut closed_ready = false;
        for _ in 0..200 {
            let file_absent = matches!(
                std::fs::symlink_metadata(&port_file),
                Err(e) if e.kind() == ErrorKind::NotFound
            );
            if file_absent && table_listing() == want_closed_fw {
                closed_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(closed_ready, "PF failure did not fail closed in time");

        let p2_tcp_before = acc_p2_tcp.load(Ordering::Relaxed);
        assert!(
            probe_tcp(&peer.probe_tx, PF_PORT_2).await.is_err(),
            "TCP P2 must be blocked after PF failure"
        );
        assert_eq!(acc_p2_tcp.load(Ordering::Relaxed), p2_tcp_before);

        // Phase D: Recover P2 before shutdown so shutdown cleanup removes an active port file.
        peer.pf_state.lock().unwrap().mode = FakePfMode::RotateToP2;
        let mut recovered = false;
        for _ in 0..200 {
            if std::fs::read_to_string(&port_file).ok().as_deref() == Some(&want_p2_file)
                && table_listing() == want_p2_fw
            {
                recovered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(recovered, "PF recovery to P2 did not complete in time");
    };

    tokio::select! {
        res = run_fut => panic!("run::run exited unexpectedly: {res:?}"),
        () = driver_fut => {}
    }

    // 6. Verify shutdown cleanup mirrors main.rs and removes the active port file.
    assert!(port_file.exists());
    pia::pf::remove_port_file(&port_file).expect("remove_port_file");
    KernelTunnel::new("wg0").down().await.expect("wg0 down");
    firewall::apply_drop_all().expect("apply_drop_all");

    assert_eq!(table_listing(), expected_drop_all_ruleset());
    assert_eq!(main_nl.link_index("wg0").await.unwrap(), None);
    assert!(!port_file.exists());

    // 7. Clean up peer netns, outer veth, routing tables, and /etc/resolv.conf.
    drop(peer);
    host_guard.cleanup().await;
}
