//! Pure-Rust Private Internet Access (PIA) NextGen port-forwarding client,
//! atomic `PIA_PORT_FILE` lifecycle manager, and RFC 3339 expiration validator.
//!
//! All `getSignature` and `bindPort` calls run over direct-IP TLS directly to
//! `server_vip:pf_port` (pinned CA + `server_cn`) inside the WireGuard tunnel.
//! Tokens, encoded payloads, and signatures stay in redacted zeroizing buffers
//! and are never printed in logs or error messages.

use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls_pki_types::TrustAnchor;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::pia::config::RedactedString;
use crate::pia::{http, tls};

/// Lead time before signature expiration when `PfManager` proactively renews
/// via `getSignature` (24 hours).
pub const RENEWAL_LEAD_TIME: Duration = Duration::from_secs(86_400);

/// Maximum permitted decoded byte size of a base64 PF payload (16 KiB).
pub const MAX_PF_PAYLOAD_BYTES: usize = 16_384;

/// Upper bound on retry interval while port forwarding is unacquired or
/// recovering from a transient failure.
pub const MAX_UNACQUIRED_RETRY_INTERVAL: Duration = Duration::from_secs(15);

/// Errors produced by PIA port-forwarding validation, RPC calls, or lifecycle updates.
#[derive(Debug)]
pub enum PfError {
    Tls(tls::TlsError),
    Http(http::HttpError),
    Response(&'static str),
    Timestamp(&'static str),
    Firewall(String),
    PortFile(String),
}

impl fmt::Display for PfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PfError::Tls(e) => write!(f, "PIA PF TLS error: {e}"),
            PfError::Http(e) => write!(f, "PIA PF HTTP error: {e}"),
            PfError::Response(msg) => write!(f, "PIA PF API response error: {msg}"),
            PfError::Timestamp(msg) => write!(f, "PIA PF timestamp error: {msg}"),
            PfError::Firewall(msg) => write!(f, "PIA PF firewall update failed: {msg}"),
            PfError::PortFile(msg) => write!(f, "PIA PF port file error: {msg}"),
        }
    }
}

impl std::error::Error for PfError {}

impl From<tls::TlsError> for PfError {
    fn from(e: tls::TlsError) -> Self {
        PfError::Tls(e)
    }
}

impl From<http::HttpError> for PfError {
    fn from(e: http::HttpError) -> Self {
        PfError::Http(e)
    }
}

/// Full failure report from [`PfManager::step`] / [`PfManager::step_with`],
/// preserving the primary [`PfError`] alongside any fail-closed rollback
/// errors (`apply_fw(None)` or `remove_port_file`).
#[derive(Debug)]
pub struct PfStepFailure {
    pub cause: PfError,
    pub fw_err: Option<String>,
    pub file_err: Option<String>,
}

impl fmt::Display for PfStepFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.cause)?;
        if let Some(fw) = &self.fw_err {
            write!(f, "; firewall rollback failed: {fw}")?;
        }
        if let Some(file) = &self.file_err {
            write!(f, "; port file removal failed: {file}")?;
        }
        Ok(())
    }
}

impl std::error::Error for PfStepFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

/// Active signed port-forwarding lease returned by `getSignature`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PfSignature {
    pub payload_b64: RedactedString,
    pub signature_b64: RedactedString,
    pub port: u16,
    #[zeroize(skip)]
    pub expires_at: SystemTime,
}

impl fmt::Debug for PfSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PfSignature")
            .field("payload_b64", &self.payload_b64)
            .field("signature_b64", &self.signature_b64)
            .field("port", &self.port)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Runtime configuration required by [`PfManager`] to maintain port forwarding.
#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
pub struct PfConfig {
    pub server_vip: Ipv4Addr,
    pub server_cn: String,
    pub pf_port: u16,
    pub port_file: PathBuf,
    pub keepalive_interval: Duration,
    pub token: RedactedString,
    pub anchor: TrustAnchor<'static>,
    pub base_fw_cfg: crate::firewall::RuntimeFirewallConfig,
    pub http_timeout: Duration,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct PfPayloadJson {
    port: u16,
    expires_at: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct GetSignatureResponse {
    status: String,
    payload: String,
    signature: String,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct BindPortResponse {
    status: String,
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, PfError> {
    if bytes.is_empty() || !bytes.bytes_ascii_digits() {
        return Err(PfError::Timestamp("invalid numeric field"));
    }
    let mut val: u32 = 0;
    for &b in bytes {
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or(PfError::Timestamp("numeric field overflow"))?;
    }
    Ok(val)
}

trait ByteDigitsExt {
    fn bytes_ascii_digits(&self) -> bool;
}

impl ByteDigitsExt for [u8] {
    fn bytes_ascii_digits(&self) -> bool {
        self.iter().all(u8::is_ascii_digit)
    }
}

fn is_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_in_month(year: u32, month: u32) -> Option<u32> {
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    Some(days)
}

/// Converts proleptic Gregorian `(y, m, d)` to days since `1970-01-01`.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Strictly parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`),
/// validating leap years, month lengths, and field bounds, returning `UNIX_EPOCH + Duration`.
pub fn parse_rfc3339_utc(raw: &str) -> Result<SystemTime, PfError> {
    if !raw.is_ascii() || raw.len() < 20 {
        return Err(PfError::Timestamp("invalid RFC 3339 timestamp length"));
    }
    let b = raw.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(PfError::Timestamp("invalid RFC 3339 delimiter"));
    }

    let year = parse_ascii_digits(&b[0..4])?;
    let month = parse_ascii_digits(&b[5..7])?;
    let day = parse_ascii_digits(&b[8..10])?;
    let hour = parse_ascii_digits(&b[11..13])?;
    let minute = parse_ascii_digits(&b[14..16])?;
    let second = parse_ascii_digits(&b[17..19])?;

    let max_day = days_in_month(year, month).ok_or(PfError::Timestamp("month out of range"))?;
    if !(1..=max_day).contains(&day) {
        return Err(PfError::Timestamp("day out of range"));
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err(PfError::Timestamp("time component out of range"));
    }

    let mut rest = &b[19..];
    let mut nanos: u32 = 0;
    if rest.first() == Some(&b'.') {
        rest = &rest[1..];
        let frac_len = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 18 {
            return Err(PfError::Timestamp("invalid RFC 3339 fractional seconds"));
        }
        let mut scale: u32 = 100_000_000;
        for &digit in &rest[..frac_len.min(9)] {
            nanos += u32::from(digit - b'0') * scale;
            scale /= 10;
        }
        rest = &rest[frac_len..];
    }

    let offset_secs: i64 = match rest {
        [b'Z'] | [b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let tz_hh = parse_ascii_digits(&[*h1, *h2])?;
            let tz_mm = parse_ascii_digits(&[*m1, *m2])?;
            if tz_hh > 23 || tz_mm > 59 {
                return Err(PfError::Timestamp("timezone offset out of range"));
            }
            let mag = i64::from(tz_hh) * 3_600 + i64::from(tz_mm) * 60;
            if *sign == b'+' {
                mag
            } else {
                -mag
            }
        }
        _ => return Err(PfError::Timestamp("invalid RFC 3339 timezone suffix")),
    };

    let days = days_from_civil(i64::from(year), month, day);
    let utc_secs = days
        .checked_mul(86_400)
        .and_then(|s| {
            s.checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
        })
        .and_then(|s| s.checked_sub(offset_secs))
        .ok_or(PfError::Timestamp("timestamp arithmetic overflow"))?;
    if utc_secs < 0 {
        return Err(PfError::Timestamp("timestamp precedes UNIX epoch"));
    }

    UNIX_EPOCH
        .checked_add(Duration::new(utc_secs as u64, nanos))
        .ok_or(PfError::Timestamp("timestamp exceeds SystemTime range"))
}

/// Decodes and validates a base64 PIA port-forwarding payload inside a zeroized
/// buffer, rejecting oversized payloads, `port == 0`, RPC port collisions, and
/// invalid timestamps.
pub fn decode_pf_payload(
    payload_b64: &str,
    rpc_ports: &[u16],
) -> Result<(u16, SystemTime), PfError> {
    // ceil(16384 / 3) * 4 = 21848 base64 characters for MAX_PF_PAYLOAD_BYTES.
    const MAX_B64_LEN: usize = 21_848;
    if payload_b64.is_empty() || payload_b64.len() > MAX_B64_LEN {
        return Err(PfError::Response("PF payload missing or oversized"));
    }
    let mut decoded = Zeroizing::new(Vec::with_capacity(payload_b64.len()));
    STANDARD
        .decode_vec(payload_b64.as_bytes(), &mut decoded)
        .map_err(|_| PfError::Response("PF payload is not valid base64"))?;
    if decoded.len() > MAX_PF_PAYLOAD_BYTES {
        return Err(PfError::Response("PF payload exceeds 16 KiB limit"));
    }

    let parsed: PfPayloadJson = serde_json::from_slice(&decoded)
        .map_err(|_| PfError::Response("PF payload is not valid JSON"))?;
    if parsed.port == 0 {
        return Err(PfError::Response("PF payload port must not be 0"));
    }
    if rpc_ports.contains(&parsed.port) {
        return Err(PfError::Response(
            "PF port collides with configured RPC port",
        ));
    }
    let expires_at = parse_rfc3339_utc(&parsed.expires_at)?;
    Ok((parsed.port, expires_at))
}

fn validate_wire_field(value: &str, err_msg: &'static str) -> Result<(), PfError> {
    if value.is_empty() || value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
        return Err(PfError::Response(err_msg));
    }
    Ok(())
}

fn build_get_signature_path(token: &str) -> Zeroizing<String> {
    const PREFIX: &str = "/getSignature?token=";
    let pct_token = http::percent_encode_query(token);
    let total = PREFIX.len() + pct_token.len();
    let mut path = Zeroizing::new(String::with_capacity(total));
    path.push_str(PREFIX);
    path.push_str(&pct_token);
    debug_assert_eq!(path.len(), total);
    debug_assert_eq!(path.capacity(), total);
    path
}

fn build_bind_port_path(payload_b64: &str, signature_b64: &str) -> Zeroizing<String> {
    const PREFIX: &str = "/bindPort?payload=";
    const SIG_PARAM: &str = "&signature=";
    let pct_payload = http::percent_encode_query(payload_b64);
    let pct_sig = http::percent_encode_query(signature_b64);
    let total = PREFIX.len() + pct_payload.len() + SIG_PARAM.len() + pct_sig.len();
    let mut path = Zeroizing::new(String::with_capacity(total));
    path.push_str(PREFIX);
    path.push_str(&pct_payload);
    path.push_str(SIG_PARAM);
    path.push_str(&pct_sig);
    debug_assert_eq!(path.len(), total);
    debug_assert_eq!(path.capacity(), total);
    path
}

fn parse_get_signature_response(body: &[u8], rpc_ports: &[u16]) -> Result<PfSignature, PfError> {
    let mut parsed: GetSignatureResponse = serde_json::from_slice(body)
        .map_err(|_| PfError::Response("invalid JSON in getSignature response"))?;
    if parsed.status != "OK" {
        return Err(PfError::Response("getSignature status is not OK"));
    }
    validate_wire_field(&parsed.payload, "getSignature payload is invalid")?;
    validate_wire_field(&parsed.signature, "getSignature signature is invalid")?;

    let (port, expires_at) = decode_pf_payload(&parsed.payload, rpc_ports)?;
    Ok(PfSignature {
        payload_b64: RedactedString::new(std::mem::take(&mut parsed.payload)),
        signature_b64: RedactedString::new(std::mem::take(&mut parsed.signature)),
        port,
        expires_at,
    })
}

fn parse_bind_port_response(body: &[u8]) -> Result<(), PfError> {
    let parsed: BindPortResponse = serde_json::from_slice(body)
        .map_err(|_| PfError::Response("invalid JSON in bindPort response"))?;
    if parsed.status != "OK" {
        return Err(PfError::Response("bindPort status is not OK"));
    }
    Ok(())
}

/// Atomically writes `"{port}\n"` to `dest` with `0o644` permissions.
/// Refuses symlinks, directories, FIFOs, and non-regular files at `dest`, and
/// cleans up its unique temporary sibling file on any failure after creation.
pub fn write_port_file(dest: &Path, port: u16) -> Result<(), String> {
    write_port_file_with(dest, port, |from, to| std::fs::rename(from, to))
}

fn write_port_file_with<R>(dest: &Path, port: u16, rename_fn: R) -> Result<(), String>
where
    R: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    if port == 0 {
        return Err("port file port must not be 0".to_string());
    }
    crate::runfile::write_atomic_with(dest, format!("{port}\n").as_bytes(), "port file", rename_fn)
}

/// Safely removes `dest` only if it is absent or a regular file.
/// Never removes symlinks, directories, FIFOs, or other non-regular entries.
pub fn remove_port_file(dest: &Path) -> Result<(), String> {
    crate::runfile::remove_regular(dest, "port file")
}

/// True when a PF failure indicates the in-tunnel transport/data plane to the
/// PIA gateway is unreachable (as opposed to an HTTP status reply from PIA).
pub(crate) fn is_data_plane_pf_error(err: &PfError) -> bool {
    matches!(
        err,
        PfError::Http(
            http::HttpError::TimedOut
                | http::HttpError::Connect(_)
                | http::HttpError::TlsHandshake(_)
                | http::HttpError::Io(_),
        )
    )
}

fn is_transient_pf_error(err: &PfError) -> bool {
    is_data_plane_pf_error(err)
        || matches!(
            err,
            PfError::Http(http::HttpError::UnexpectedStatus(code)) if (500..600).contains(code)
        )
}

/// Stateful PIA port-forwarding lifecycle manager.
pub struct PfManager {
    server_vip: Ipv4Addr,
    server_cn: String,
    pf_port: u16,
    port_file: PathBuf,
    keepalive_interval: Duration,
    token: RedactedString,
    anchor: TrustAnchor<'static>,
    rpc_ports: Vec<u16>,
    http_timeout: Duration,
    #[cfg(target_os = "linux")]
    base_fw_cfg: Option<crate::firewall::RuntimeFirewallConfig>,
    tls_cfg: Option<Arc<rustls::ClientConfig>>,
    sig: Option<PfSignature>,
    active_port: Option<u16>,
    retry_soon: bool,
}

impl fmt::Debug for PfManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PfManager")
            .field("server_vip", &self.server_vip)
            .field("server_cn", &self.server_cn)
            .field("pf_port", &self.pf_port)
            .field("port_file", &self.port_file)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("token", &self.token)
            .field("sig", &self.sig)
            .field("active_port", &self.active_port)
            .finish()
    }
}

impl PfManager {
    /// Constructs a production [`PfManager`] from a validated [`PfConfig`].
    #[cfg(target_os = "linux")]
    pub fn new(mut cfg: PfConfig) -> Self {
        cfg.base_fw_cfg.forwarded_port = None;
        let rpc_ports = cfg.base_fw_cfg.rpc_ports.clone();
        Self {
            server_vip: cfg.server_vip,
            server_cn: cfg.server_cn,
            pf_port: cfg.pf_port,
            port_file: cfg.port_file,
            keepalive_interval: cfg.keepalive_interval,
            token: cfg.token,
            anchor: cfg.anchor,
            rpc_ports,
            http_timeout: cfg.http_timeout,
            base_fw_cfg: Some(cfg.base_fw_cfg),
            tls_cfg: None,
            sig: None,
            active_port: None,
            retry_soon: false,
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    fn new_for_test(
        server_vip: Ipv4Addr,
        server_cn: String,
        pf_port: u16,
        port_file: PathBuf,
        keepalive_interval: Duration,
        token: RedactedString,
        anchor: TrustAnchor<'static>,
        rpc_ports: Vec<u16>,
        http_timeout: Duration,
    ) -> Self {
        Self {
            server_vip,
            server_cn,
            pf_port,
            port_file,
            keepalive_interval,
            token,
            anchor,
            rpc_ports,
            http_timeout,
            #[cfg(target_os = "linux")]
            base_fw_cfg: None,
            tls_cfg: None,
            sig: None,
            active_port: None,
            retry_soon: false,
        }
    }

    /// Currently active forwarded port on `wg0`, if any.
    pub fn active_port(&self) -> Option<u16> {
        self.active_port
    }

    /// Delay until the next scheduled PF lifecycle tick.
    pub fn next_interval(&self) -> Duration {
        if self.active_port.is_some() && !self.retry_soon {
            self.keepalive_interval
        } else {
            self.keepalive_interval.min(MAX_UNACQUIRED_RETRY_INTERVAL)
        }
    }

    /// Clears in-memory lease state and removes `port_file` (used when the
    /// tunnel watchdog fails closed with `apply_drop_all`).
    pub fn clear_and_remove_port_file(&mut self) -> Result<(), String> {
        self.sig = None;
        self.active_port = None;
        self.retry_soon = false;
        remove_port_file(&self.port_file)
    }

    /// Runs one acquisition/keepalive/renewal cycle, updating the kernel
    /// firewall and `PIA_PORT_FILE` atomically on state transitions.
    #[cfg(target_os = "linux")]
    pub async fn step(&mut self) -> Result<Option<u16>, PfStepFailure> {
        let mut fw_cfg = self.base_fw_cfg.clone().ok_or_else(|| PfStepFailure {
            cause: PfError::Firewall("missing base firewall config".into()),
            fw_err: None,
            file_err: None,
        })?;
        self.step_with(SystemTime::now(), move |forwarded_port| {
            fw_cfg.forwarded_port = forwarded_port;
            crate::firewall::apply_runtime(&fw_cfg).map_err(|e| e.to_string())
        })
        .await
    }

    /// Testable core state-machine step parameterized by clock and firewall hook.
    pub async fn step_with<F>(
        &mut self,
        now: SystemTime,
        mut apply_fw: F,
    ) -> Result<Option<u16>, PfStepFailure>
    where
        F: FnMut(Option<u16>) -> Result<(), String>,
    {
        let tls_cfg = match self.tls_config() {
            Ok(cfg) => cfg,
            Err(e) => return Err(self.fail_closed(e, &mut apply_fw)),
        };

        let (has_unexpired_sig, needs_sig) = match &self.sig {
            None => (false, true),
            Some(s) if s.expires_at <= now => {
                // Expired lease must be dropped before attempting re-acquisition.
                self.sig = None;
                (false, true)
            }
            Some(s) => {
                let near_expiry = now
                    .checked_add(RENEWAL_LEAD_TIME)
                    .is_none_or(|t| t >= s.expires_at);
                (true, near_expiry)
            }
        };

        if needs_sig {
            match self.acquire_and_bind(now, &tls_cfg).await {
                Ok(new_sig) => {
                    self.sig = Some(new_sig);
                }
                Err(e) if has_unexpired_sig && is_transient_pf_error(&e) => {
                    self.retry_soon = true;
                    return Err(PfStepFailure {
                        cause: e,
                        fw_err: None,
                        file_err: None,
                    });
                }
                Err(e) => return Err(self.fail_closed(e, &mut apply_fw)),
            }
        } else {
            let bind_res = {
                let existing = self.sig.as_ref().expect("sig is Some");
                self.send_bind_port(&tls_cfg, existing).await
            };
            if let Err(first_err) = bind_res {
                if is_transient_pf_error(&first_err) {
                    // Transient bindPort failure: keep the unexpired signature and
                    // active port, and retry bindPort within MAX_UNACQUIRED_RETRY_INTERVAL.
                    self.retry_soon = true;
                    return Err(PfStepFailure {
                        cause: first_err,
                        fw_err: None,
                        file_err: None,
                    });
                }
                // Explicit PIA refusal (HTTP 4xx / non-OK bindPort status): drop
                // cached lease and acquire a fresh signature + bindPort.
                self.sig = None;
                let new_sig = match self.acquire_and_bind(now, &tls_cfg).await {
                    Ok(s) => s,
                    Err(e) => return Err(self.fail_closed(e, &mut apply_fw)),
                };
                self.sig = Some(new_sig);
            }
        }

        let port = self.sig.as_ref().expect("sig populated").port;
        if self.active_port != Some(port) {
            if let Err(msg) = apply_fw(Some(port)) {
                return Err(self.fail_closed(PfError::Firewall(msg), &mut apply_fw));
            }
            if let Err(msg) = write_port_file(&self.port_file, port) {
                return Err(self.fail_closed(PfError::PortFile(msg), &mut apply_fw));
            }
            self.active_port = Some(port);
        }
        self.retry_soon = false;

        Ok(self.active_port)
    }

    fn tls_config(&mut self) -> Result<Arc<rustls::ClientConfig>, PfError> {
        if let Some(cfg) = &self.tls_cfg {
            return Ok(cfg.clone());
        }
        let cfg = tls::build_client_config(self.anchor.clone(), &self.server_cn)?;
        self.tls_cfg = Some(cfg.clone());
        Ok(cfg)
    }

    async fn acquire_and_bind(
        &self,
        now: SystemTime,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<PfSignature, PfError> {
        let new_sig = self.fetch_signature(tls_cfg).await?;
        if new_sig.expires_at <= now {
            return Err(PfError::Response("PF signature is already expired"));
        }
        self.send_bind_port(tls_cfg, &new_sig).await?;
        Ok(new_sig)
    }

    async fn fetch_signature(
        &self,
        tls_cfg: &Arc<rustls::ClientConfig>,
    ) -> Result<PfSignature, PfError> {
        let path_and_query = build_get_signature_path(self.token.as_str());
        let body = http::get_with_timeout(
            self.server_vip,
            self.pf_port,
            &self.server_cn,
            tls_cfg.clone(),
            &path_and_query,
            None,
            self.http_timeout,
        )
        .await?;
        parse_get_signature_response(&body, &self.rpc_ports)
    }

    async fn send_bind_port(
        &self,
        tls_cfg: &Arc<rustls::ClientConfig>,
        sig: &PfSignature,
    ) -> Result<(), PfError> {
        let path_and_query =
            build_bind_port_path(sig.payload_b64.as_str(), sig.signature_b64.as_str());
        let body = http::get_with_timeout(
            self.server_vip,
            self.pf_port,
            &self.server_cn,
            tls_cfg.clone(),
            &path_and_query,
            None,
            self.http_timeout,
        )
        .await?;
        parse_bind_port_response(&body)
    }

    fn fail_closed<F>(&mut self, cause: PfError, apply_fw: &mut F) -> PfStepFailure
    where
        F: FnMut(Option<u16>) -> Result<(), String>,
    {
        self.sig = None;
        self.active_port = None;
        self.retry_soon = false;
        let fw_err = apply_fw(None).err();
        let file_err = remove_port_file(&self.port_file).err();
        PfStepFailure {
            cause,
            fw_err,
            file_err,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    use crate::pia::tls::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der,
    };

    #[test]
    fn parse_rfc3339_utc_validates_offsets_leap_years_and_bounds() {
        assert_eq!(
            parse_rfc3339_utc("1970-01-01T00:00:00Z").unwrap(),
            UNIX_EPOCH
        );
        assert_eq!(
            parse_rfc3339_utc("1970-01-01T00:00:01.250z").unwrap(),
            UNIX_EPOCH + Duration::new(1, 250_000_000)
        );
        // Offset conversion: +02:30 local -> subtract 2h30m to UTC
        assert_eq!(
            parse_rfc3339_utc("1970-01-01T02:30:00+02:30").unwrap(),
            UNIX_EPOCH
        );
        // -05:00 local -> add 5h to UTC
        assert_eq!(
            parse_rfc3339_utc("1969-12-31T19:00:00-05:00").unwrap(),
            UNIX_EPOCH
        );
        // Leap years: 2000 & 2024 valid, 1900 & 2025 invalid
        assert!(parse_rfc3339_utc("2000-02-29T12:00:00Z").is_ok());
        assert!(parse_rfc3339_utc("2024-02-29T23:59:59.123456789Z").is_ok());
        assert!(parse_rfc3339_utc("1900-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2025-02-29T00:00:00Z").is_err());

        // Known UTC epoch sanity check: 2026-06-15T12:00:00Z
        let st = parse_rfc3339_utc("2026-06-15T12:00:00Z").unwrap();
        assert_eq!(
            st.duration_since(UNIX_EPOCH).unwrap().as_secs(),
            1_781_524_800
        );

        for bad in [
            "",
            "2026-06-15 12:00:00Z",
            "2026-06-15T12:00:00",
            "2026-06-15T12:00:00.Z",
            "2026-00-15T12:00:00Z",
            "2026-13-15T12:00:00Z",
            "2026-04-31T12:00:00Z",
            "2026-06-15T24:00:00Z",
            "2026-06-15T12:60:00Z",
            "2026-06-15T12:00:60Z",
            "2026-06-15T12:00:00+24:00",
            "2026-06-15T12:00:00+01:60",
            "2026-06-15T12:00:00Ztrailing",
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00+01:00",
        ] {
            assert!(parse_rfc3339_utc(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn decode_pf_payload_enforces_port_rpc_collision_size_and_json() {
        let valid_json =
            br#"{"token":"tok_abc","port":51413,"created_at":"2026-01-01T00:00:00Z","expires_at":"2026-03-01T00:00:00Z"}"#;
        let b64 = STANDARD.encode(valid_json);
        let (port, exp) = decode_pf_payload(&b64, &[9091, 8080]).unwrap();
        assert_eq!(port, 51413);
        assert_eq!(exp, parse_rfc3339_utc("2026-03-01T00:00:00Z").unwrap());

        // port == 0 rejected
        let zero_b64 = STANDARD.encode(br#"{"port":0,"expires_at":"2026-03-01T00:00:00Z"}"#);
        assert!(decode_pf_payload(&zero_b64, &[9091]).is_err());

        // RPC collision rejected (so wg0 never exposes 9091 or other RPC port)
        let rpc_b64 = STANDARD.encode(br#"{"port":9091,"expires_at":"2026-03-01T00:00:00Z"}"#);
        assert!(decode_pf_payload(&rpc_b64, &[9091, 8080]).is_err());

        // Oversized (> 16 KiB) rejected
        let pad = "a".repeat(MAX_PF_PAYLOAD_BYTES + 32);
        let big_json =
            format!(r#"{{"port":51413,"expires_at":"2026-03-01T00:00:00Z","pad":"{pad}"}}"#);
        let big_b64 = STANDARD.encode(big_json.as_bytes());
        assert!(decode_pf_payload(&big_b64, &[9091]).is_err());

        // Malformed base64 / JSON / timestamp rejected
        assert!(decode_pf_payload("", &[9091]).is_err());
        assert!(decode_pf_payload("!!!not-base64!!!", &[9091]).is_err());
        assert!(decode_pf_payload(&STANDARD.encode(b"not json"), &[9091]).is_err());
        assert!(decode_pf_payload(
            &STANDARD.encode(br#"{"port":51413,"expires_at":"bad"}"#),
            &[9091]
        )
        .is_err());
    }

    #[test]
    fn path_builders_preallocate_exact_capacity_and_signature_debug_redacts() {
        for tok in ["", "tok", "tok+1/2=&? "] {
            let p = build_get_signature_path(tok);
            assert_eq!(p.capacity(), p.len());
            assert!(p.starts_with("/getSignature?token="));
        }
        for (pay, sig) in [
            ("abc+1/2=", "sig+3/4="),
            ("x".repeat(200).as_str(), "y".repeat(200).as_str()),
        ] {
            let p = build_bind_port_path(pay, sig);
            assert_eq!(p.capacity(), p.len());
            assert!(p.starts_with("/bindPort?payload="));
            assert!(p.contains("&signature="));
        }

        let pf_sig = PfSignature {
            payload_b64: RedactedString::new("SECRET_PAYLOAD_B64".into()),
            signature_b64: RedactedString::new("SECRET_SIGNATURE_B64".into()),
            port: 51413,
            expires_at: UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        };
        let dbg = format!("{pf_sig:?}");
        assert!(!dbg.contains("SECRET_PAYLOAD_B64"));
        assert!(!dbg.contains("SECRET_SIGNATURE_B64"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("51413"));
    }

    fn test_temp_dir(name: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "vpn-sidecar-pf-test-{}-{seq}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn write_and_remove_port_file_atomic_mode_and_symlink_safety() {
        let dir = test_temp_dir("atomic");
        let dest = dir.join("nested").join("forwarded_port");

        // Creates parent dir and writes `<port>\n` with 0644 permissions
        write_port_file(&dest, 41234).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "41234\n");
        let mode = std::fs::symlink_metadata(&dest)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644);

        // Atomic replace leaves no leftover temp files
        write_port_file(&dest, 41235).unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "41235\n");
        let entries: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["forwarded_port"]);

        // Failure during rename cleans up temp sibling file
        let err = write_port_file_with(&dest, 41236, |_tmp, _dst| {
            Err(std::io::Error::other("simulated rename failure"))
        })
        .unwrap_err();
        assert!(err.contains("simulated rename failure"), "{err}");
        let entries_after_fail: Vec<_> = std::fs::read_dir(dest.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries_after_fail, vec!["forwarded_port"]);
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "41235\n");

        // remove_port_file deletes regular file and is idempotent on NotFound
        remove_port_file(&dest).unwrap();
        assert!(!dest.exists());
        remove_port_file(&dest).unwrap();

        // Rejects symlink at dest (existing target AND dangling) without touching target
        let target = dir.join("real_target");
        std::fs::write(&target, "untouched\n").unwrap();
        let link = dir.join("sym_port");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_port_file(&link, 50000).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");
        assert!(remove_port_file(&link).is_err());
        assert!(std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

        let dangling = dir.join("dangling_port");
        std::os::unix::fs::symlink(dir.join("missing_target"), &dangling).unwrap();
        assert!(write_port_file(&dangling, 50000).is_err());
        assert!(remove_port_file(&dangling).is_err());

        // Rejects directory at dest
        let subdir = dir.join("subdir");
        std::fs::create_dir_all(&subdir).unwrap();
        assert!(write_port_file(&subdir, 50000).is_err());
        assert!(remove_port_file(&subdir).is_err());

        // Cleanup test files explicitly
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_file(&dangling);
        let _ = std::fs::remove_file(&target);
        let _ = std::fs::remove_dir(&subdir);
        let _ = std::fs::remove_dir(dest.parent().unwrap());
        let _ = std::fs::remove_dir(&dir);
    }

    #[derive(Clone, Debug)]
    enum MockReply {
        Json(String),
        Status(u16, String),
        Timeout(Duration),
        DropConnection,
    }

    #[derive(Default)]
    struct MockServerState {
        get_sig_calls: usize,
        bind_port_calls: usize,
        requests: Vec<String>,
        get_sig_replies: VecDeque<MockReply>,
        bind_port_replies: VecDeque<MockReply>,
    }

    fn make_sig_json(port: u16, expires_rfc3339: &str, sig: &str) -> String {
        let payload = format!(r#"{{"port":{port},"expires_at":"{expires_rfc3339}"}}"#);
        let payload_b64 = STANDARD.encode(payload.as_bytes());
        format!(r#"{{"status":"OK","payload":"{payload_b64}","signature":"{sig}"}}"#)
    }

    async fn spawn_mock_pf_server() -> (
        u16,
        TrustAnchor<'static>,
        Arc<Mutex<MockServerState>>,
        tokio::task::JoinHandle<()>,
    ) {
        let ca_key = key_from_seed(71);
        let ca_der = make_ca_cert("PF Loopback CA", &ca_key);
        let leaf_key = key_from_seed(72);
        let leaf_der = make_leaf_cert(
            "PF Loopback CA",
            &ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            None,
            b"400101000000Z",
        );
        let anchor = tls::load_trust_anchor_from_pem(&encode_pem_cert(ca_der.as_ref())).unwrap();

        let provider = Arc::new(rustls_rustcrypto::provider());
        let srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], pkcs8_key_der(&leaf_key))
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(srv_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pf_port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(MockServerState::default()));

        let srv_state = state.clone();
        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let st = srv_state.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(sock).await else {
                        return;
                    };
                    let mut req = Vec::new();
                    let mut buf = [0u8; 2048];
                    loop {
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        req.extend_from_slice(&buf[..n]);
                        if req.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_line = std::str::from_utf8(&req)
                        .unwrap()
                        .lines()
                        .next()
                        .unwrap()
                        .to_string();
                    let reply = {
                        let mut guard = st.lock().unwrap();
                        guard.requests.push(req_line.clone());
                        if req_line.starts_with("GET /getSignature?") {
                            guard.get_sig_calls += 1;
                            guard
                                .get_sig_replies
                                .pop_front()
                                .expect("getSignature reply")
                        } else if req_line.starts_with("GET /bindPort?") {
                            guard.bind_port_calls += 1;
                            guard.bind_port_replies.pop_front().expect("bindPort reply")
                        } else {
                            MockReply::Status(404, "not found".into())
                        }
                    };
                    let (code, reason, body) = match reply {
                        MockReply::Json(b) => (200, "OK", b),
                        MockReply::Status(c, b) => (c, "ERR", b),
                        MockReply::Timeout(d) => {
                            tokio::time::sleep(d).await;
                            return;
                        }
                        MockReply::DropConnection => {
                            // Drop TLS stream without close_notify to trigger I/O UnexpectedEof.
                            drop(tls);
                            return;
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = tls.write_all(resp.as_bytes()).await;
                    let _ = tls.write_all(body.as_bytes()).await;
                    let _ = tls.shutdown().await;
                });
            }
        });

        (pf_port, anchor, state, srv_task)
    }

    #[tokio::test]
    async fn pf_manager_loopback_tls_lifecycle() {
        let (pf_port, anchor, state, srv_task) = spawn_mock_pf_server().await;
        {
            let mut st = state.lock().unwrap();
            // 1. Initial acquire P1=41001 (expires in 48h from t0)
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41001,
                "2030-01-03T00:00:00Z",
                "sig1",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // 2. Keepalive bindPort for P1 (no getSignature)
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // 3. Within-24h expiry refresh -> rotates P1 -> P2=41002 (expires in 48h from t2)
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41002,
                "2030-01-05T00:00:00Z",
                "sig2",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // 4. bindPort rejects sig2 -> triggers fresh getSignature -> P3=41003 + bindPort OK
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"ERR"}"#.into()));
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41003,
                "2030-01-08T00:00:00Z",
                "sig3",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // 5a. Transient HTTP 500 on bindPort -> keeps sig3 & P3, zero getSignature calls
            st.bind_port_replies
                .push_back(MockReply::Status(500, "err".into()));
            // 5b. Recovery bindPort reuses sig3 -> OK
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // 5c. Explicit refusal (403) on bindPort + refusal on getSignature -> fails closed
            st.bind_port_replies
                .push_back(MockReply::Status(403, "refused".into()));
            st.get_sig_replies.push_back(MockReply::Json(
                r#"{"status":"ERR","payload":"","signature":""}"#.into(),
            ));
            // 6. Recovery on next cycle -> P4=41004
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41004,
                "2030-01-12T00:00:00Z",
                "sig4",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
        }

        let dir = test_temp_dir("mgr");
        let port_file = dir.join("forwarded_port");
        let mut mgr = PfManager::new_for_test(
            Ipv4Addr::LOCALHOST,
            "lon401.privacy.network".into(),
            pf_port,
            port_file.clone(),
            Duration::from_secs(900),
            RedactedString::new("tok+1/2=".into()),
            anchor,
            vec![9091],
            Duration::from_secs(5),
        );
        // Unacquired retry interval is capped at 15s
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));

        let fw_log: Arc<Mutex<Vec<Option<u16>>>> = Arc::new(Mutex::new(Vec::new()));
        let record_fw = |log: &Arc<Mutex<Vec<Option<u16>>>>| {
            let l = log.clone();
            move |p: Option<u16>| {
                l.lock().unwrap().push(p);
                Ok(())
            }
        };

        let t0 = parse_rfc3339_utc("2030-01-01T00:00:00Z").unwrap();

        // 1. Initial acquire -> P1=41001
        assert_eq!(
            mgr.step_with(t0, record_fw(&fw_log)).await.unwrap(),
            Some(41001)
        );
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "41001\n");
        assert_eq!(*fw_log.lock().unwrap(), vec![Some(41001)]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 1);
            assert_eq!(st.bind_port_calls, 1);
            assert!(st.requests[0].contains("token=tok%2B1%2F2%3D"));
        }

        // 2. Keepalive 1h later -> bindPort only (no redundant getSignature, no redundant fw write)
        let t1 = parse_rfc3339_utc("2030-01-01T01:00:00Z").unwrap();
        assert_eq!(
            mgr.step_with(t1, record_fw(&fw_log)).await.unwrap(),
            Some(41001)
        );
        assert_eq!(*fw_log.lock().unwrap(), vec![Some(41001)]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 1);
            assert_eq!(st.bind_port_calls, 2);
        }

        // 3. Within 24h of expiry (2030-01-02T00:00:00Z + 24h == 2030-01-03T00:00:00Z) -> refresh & rotate P1->P2
        let t2 = parse_rfc3339_utc("2030-01-02T00:00:00Z").unwrap();
        assert_eq!(
            mgr.step_with(t2, record_fw(&fw_log)).await.unwrap(),
            Some(41002)
        );
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "41002\n");
        assert_eq!(*fw_log.lock().unwrap(), vec![Some(41001), Some(41002)]);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 2);
            assert_eq!(st.bind_port_calls, 3);
        }

        // 4. bindPort rejects sig2 -> re-fetches getSignature + retries bindPort -> P3=41003
        let t3 = parse_rfc3339_utc("2030-01-02T00:15:00Z").unwrap();
        assert_eq!(
            mgr.step_with(t3, record_fw(&fw_log)).await.unwrap(),
            Some(41003)
        );
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "41003\n");
        assert_eq!(
            *fw_log.lock().unwrap(),
            vec![Some(41001), Some(41002), Some(41003)]
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 3);
            assert_eq!(st.bind_port_calls, 5);
        }

        // 5a. Transient HTTP 500 on bindPort preserves sig3, active_port P3, port_file, and retries in <=15s
        let t4 = parse_rfc3339_utc("2030-01-02T00:30:00Z").unwrap();
        let err5a = mgr.step_with(t4, record_fw(&fw_log)).await.unwrap_err();
        assert!(
            matches!(
                err5a.cause,
                PfError::Http(http::HttpError::UnexpectedStatus(500))
            ),
            "{err5a:?}"
        );
        assert!(err5a.fw_err.is_none(), "{err5a:?}");
        assert!(err5a.file_err.is_none(), "{err5a:?}");
        assert_eq!(mgr.active_port(), Some(41003));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "41003\n");
        assert_eq!(
            *fw_log.lock().unwrap(),
            vec![Some(41001), Some(41002), Some(41003)]
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 3);
            assert_eq!(st.bind_port_calls, 6);
        }

        // 5b. Next tick succeeds with same sig3 and restores 900s cadence (0 getSignature calls)
        let t4b = parse_rfc3339_utc("2030-01-02T00:30:15Z").unwrap();
        assert_eq!(
            mgr.step_with(t4b, record_fw(&fw_log)).await.unwrap(),
            Some(41003)
        );
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 3);
            assert_eq!(st.bind_port_calls, 7);
            assert!(st.requests.last().unwrap().contains("signature=sig3"));
        }

        // 5c. Explicit PIA refusal (403 on bindPort + ERR on getSignature) -> fails closed
        let t4c = parse_rfc3339_utc("2030-01-02T00:45:15Z").unwrap();
        let err5 = mgr.step_with(t4c, record_fw(&fw_log)).await.unwrap_err();
        assert!(err5.fw_err.is_none(), "{err5:?}");
        assert!(err5.file_err.is_none(), "{err5:?}");
        assert_eq!(mgr.active_port(), None);
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));
        assert!(!port_file.exists());
        assert_eq!(
            *fw_log.lock().unwrap(),
            vec![Some(41001), Some(41002), Some(41003), None]
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.get_sig_calls, 4);
            assert_eq!(st.bind_port_calls, 8);
        }

        // 6. Recovery on next cycle -> P4=41004
        let t5 = parse_rfc3339_utc("2030-01-02T00:45:30Z").unwrap();
        assert_eq!(
            mgr.step_with(t5, record_fw(&fw_log)).await.unwrap(),
            Some(41004)
        );
        assert_eq!(mgr.active_port(), Some(41004));
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "41004\n");
        assert_eq!(
            *fw_log.lock().unwrap(),
            vec![Some(41001), Some(41002), Some(41003), None, Some(41004)]
        );

        // 7. File-write failure rolls back firewall to None and surfaces file_err warning
        let dir_conflict = dir.join("dir_conflict");
        std::fs::create_dir_all(&dir_conflict).unwrap();
        mgr.port_file = dir_conflict.clone();
        // Force immediate re-acquire on next step with symlink/dir write failure
        {
            let mut st = state.lock().unwrap();
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"ERR"}"#.into()));
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41005,
                "2030-01-20T00:00:00Z",
                "sig5",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
        }
        let err = mgr.step_with(t5, record_fw(&fw_log)).await.unwrap_err();
        assert!(matches!(err.cause, PfError::PortFile(_)), "{err:?}");
        assert!(err.fw_err.is_none(), "{err:?}");
        assert!(err.file_err.is_some(), "{err:?}");
        assert_eq!(mgr.active_port(), None);
        assert_eq!(fw_log.lock().unwrap().last().copied().flatten(), None);

        // 8. Firewall rollback failure during fail_closed is surfaced in PfStepFailure.fw_err
        let port_file_rb = dir.join("forwarded_port_rb");
        mgr.port_file = port_file_rb.clone();
        {
            let mut st = state.lock().unwrap();
            // First acquire P5=41006 cleanly
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                41006,
                "2030-01-25T00:00:00Z",
                "sig6",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // Explicit bindPort refusal + retry getSignature ERR so fail_closed runs with active_port=Some(41006)
            st.bind_port_replies
                .push_back(MockReply::Status(403, "refused".into()));
            st.get_sig_replies.push_back(MockReply::Json(
                r#"{"status":"ERR","payload":"","signature":""}"#.into(),
            ));
        }
        assert_eq!(
            mgr.step_with(t5, record_fw(&fw_log)).await.unwrap(),
            Some(41006)
        );
        assert!(port_file_rb.exists());
        let rb_err = mgr
            .step_with(t5, |p| match p {
                None => Err("simulated nft rollback failure".to_string()),
                Some(_) => Ok(()),
            })
            .await
            .unwrap_err();
        assert!(matches!(rb_err.cause, PfError::Response(_)), "{rb_err:?}");
        assert_eq!(
            rb_err.fw_err.as_deref(),
            Some("simulated nft rollback failure")
        );
        assert!(rb_err.file_err.is_none(), "{rb_err:?}");
        assert_eq!(mgr.active_port(), None);
        assert!(!port_file_rb.exists());
        assert!(rb_err
            .to_string()
            .contains("firewall rollback failed: simulated nft rollback failure"));

        srv_task.abort();
        let _ = std::fs::remove_file(&port_file);
        let _ = std::fs::remove_file(&port_file_rb);
        let _ = std::fs::remove_dir(&dir_conflict);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn pf_manager_transient_bind_failures_preserve_lease_and_retry_fast() {
        let (pf_port, anchor, state, srv_task) = spawn_mock_pf_server().await;
        {
            let mut st = state.lock().unwrap();
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                42001,
                "2030-01-05T00:00:00Z",
                "sig_keep",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // Transient failures: timeout, unexpected EOF (I/O), HTTP 503
            st.bind_port_replies
                .push_back(MockReply::Timeout(Duration::from_millis(250)));
            st.bind_port_replies.push_back(MockReply::DropConnection);
            st.bind_port_replies
                .push_back(MockReply::Status(503, "busy".into()));
            // Recovery bindPort succeeds with the original signature
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
        }

        let dir = test_temp_dir("transient");
        let port_file = dir.join("forwarded_port");
        let mut mgr = PfManager::new_for_test(
            Ipv4Addr::LOCALHOST,
            "lon401.privacy.network".into(),
            pf_port,
            port_file.clone(),
            Duration::from_secs(900),
            RedactedString::new("tok".into()),
            anchor,
            vec![9091],
            Duration::from_millis(60),
        );
        let fw_calls = Arc::new(Mutex::new(Vec::new()));
        let fw = |p: Option<u16>| {
            fw_calls.lock().unwrap().push(p);
            Ok(())
        };

        let t0 = parse_rfc3339_utc("2030-01-01T00:00:00Z").unwrap();
        assert_eq!(mgr.step_with(t0, fw).await.unwrap(), Some(42001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));

        // 1. Timeout -> preserves sig & active_port, zero getSignature calls, <=15s retry
        let err_to = mgr
            .step_with(t0 + Duration::from_secs(900), fw)
            .await
            .unwrap_err();
        assert!(
            matches!(err_to.cause, PfError::Http(http::HttpError::TimedOut)),
            "{err_to:?}"
        );
        assert_eq!(mgr.active_port(), Some(42001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "42001\n");

        // 2. DropConnection (TLS/HTTP I/O) -> still preserves sig & active_port
        let err_io = mgr
            .step_with(t0 + Duration::from_secs(915), fw)
            .await
            .unwrap_err();
        assert!(
            matches!(err_io.cause, PfError::Http(http::HttpError::Io(_))),
            "{err_io:?}"
        );
        assert_eq!(mgr.active_port(), Some(42001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));

        // 3. HTTP 503 -> still preserves sig & active_port
        let err_503 = mgr
            .step_with(t0 + Duration::from_secs(930), fw)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err_503.cause,
                PfError::Http(http::HttpError::UnexpectedStatus(503))
            ),
            "{err_503:?}"
        );
        assert_eq!(mgr.active_port(), Some(42001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));

        // 4. Connect error (closed listener) -> still preserves sig & active_port
        srv_task.abort();
        let closed_port = {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        let mut mgr_conn = PfManager::new_for_test(
            Ipv4Addr::LOCALHOST,
            "lon401.privacy.network".into(),
            pf_port,
            port_file.clone(),
            Duration::from_secs(900),
            RedactedString::new("tok".into()),
            mgr.anchor.clone(),
            vec![9091],
            Duration::from_millis(60),
        );
        mgr_conn.sig = mgr.sig.clone();
        mgr_conn.active_port = mgr.active_port;
        mgr_conn.pf_port = closed_port;
        let err_conn = mgr_conn
            .step_with(t0 + Duration::from_secs(940), fw)
            .await
            .unwrap_err();
        assert!(
            matches!(err_conn.cause, PfError::Http(http::HttpError::Connect(_))),
            "{err_conn:?}"
        );
        assert_eq!(mgr_conn.active_port(), Some(42001));
        assert_eq!(mgr_conn.next_interval(), Duration::from_secs(15));

        // 5. Recovery on original listener reuses sig_keep with zero new getSignature calls
        let (pf_port2, anchor2, state2, srv_task2) = spawn_mock_pf_server().await;
        {
            let mut st = state2.lock().unwrap();
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
        }
        mgr.pf_port = pf_port2;
        mgr.anchor = anchor2;
        mgr.tls_cfg = None;
        assert_eq!(
            mgr.step_with(t0 + Duration::from_secs(945), fw)
                .await
                .unwrap(),
            Some(42001)
        );
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));
        assert_eq!(*fw_calls.lock().unwrap(), vec![Some(42001)]);
        assert_eq!(state.lock().unwrap().get_sig_calls, 1);
        assert_eq!(state.lock().unwrap().bind_port_calls, 4);
        assert_eq!(state2.lock().unwrap().get_sig_calls, 0);
        assert_eq!(state2.lock().unwrap().bind_port_calls, 1);
        assert!(state2.lock().unwrap().requests[0].contains("signature=sig_keep"));

        srv_task2.abort();
        let _ = std::fs::remove_file(&port_file);
        let _ = std::fs::remove_dir(&dir);
    }

    #[tokio::test]
    async fn pf_manager_proactive_renewal_preserves_valid_lease_on_transient_error_and_drops_on_expiry(
    ) {
        let (pf_port, anchor, state, srv_task) = spawn_mock_pf_server().await;
        {
            let mut st = state.lock().unwrap();
            // Acquire P1=43001 expiring 2030-01-03T00:00:00Z
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                43001,
                "2030-01-03T00:00:00Z",
                "sig1",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // Proactive renewal at -12h hits transient 503 then timeout
            st.get_sig_replies
                .push_back(MockReply::Status(503, "busy".into()));
            st.get_sig_replies
                .push_back(MockReply::Timeout(Duration::from_millis(250)));
            // Next tick succeeds with P2=43002 expiring 2030-01-05T00:00:00Z
            st.get_sig_replies.push_back(MockReply::Json(make_sig_json(
                43002,
                "2030-01-05T00:00:00Z",
                "sig2",
            )));
            st.bind_port_replies
                .push_back(MockReply::Json(r#"{"status":"OK"}"#.into()));
            // At actual expiry (>= 2030-01-05T00:00:00Z), transient 503 MUST fail closed
            st.get_sig_replies
                .push_back(MockReply::Status(503, "busy".into()));
        }

        let dir = test_temp_dir("proactive");
        let port_file = dir.join("forwarded_port");
        let mut mgr = PfManager::new_for_test(
            Ipv4Addr::LOCALHOST,
            "lon401.privacy.network".into(),
            pf_port,
            port_file.clone(),
            Duration::from_secs(900),
            RedactedString::new("tok".into()),
            anchor,
            vec![9091],
            Duration::from_millis(60),
        );
        let fw_calls = Arc::new(Mutex::new(Vec::new()));
        let fw = |p: Option<u16>| {
            fw_calls.lock().unwrap().push(p);
            Ok(())
        };

        let t0 = parse_rfc3339_utc("2030-01-01T00:00:00Z").unwrap();
        assert_eq!(mgr.step_with(t0, fw).await.unwrap(), Some(43001));

        // Within 24h renewal window, still unexpired: transient errors keep sig1 & P1
        let t_renew = parse_rfc3339_utc("2030-01-02T12:00:00Z").unwrap();
        assert!(mgr.step_with(t_renew, fw).await.is_err());
        assert_eq!(mgr.active_port(), Some(43001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "43001\n");

        assert!(mgr
            .step_with(t_renew + Duration::from_secs(15), fw)
            .await
            .is_err());
        assert_eq!(mgr.active_port(), Some(43001));
        assert_eq!(mgr.next_interval(), Duration::from_secs(15));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "43001\n");

        // Renewal succeeds -> rotates cleanly P1 -> P2
        assert_eq!(
            mgr.step_with(t_renew + Duration::from_secs(30), fw)
                .await
                .unwrap(),
            Some(43002)
        );
        assert_eq!(mgr.next_interval(), Duration::from_secs(900));
        assert_eq!(std::fs::read_to_string(&port_file).unwrap(), "43002\n");

        // Once expired, transient failure must NOT keep an expired lease -> fails closed
        let t_expired = parse_rfc3339_utc("2030-01-05T00:00:00Z").unwrap();
        let err_exp = mgr.step_with(t_expired, fw).await.unwrap_err();
        assert!(
            matches!(
                err_exp.cause,
                PfError::Http(http::HttpError::UnexpectedStatus(503))
            ),
            "{err_exp:?}"
        );
        assert_eq!(mgr.active_port(), None);
        assert!(!port_file.exists());
        assert_eq!(
            *fw_calls.lock().unwrap(),
            vec![Some(43001), Some(43002), None]
        );

        srv_task.abort();
        let _ = std::fs::remove_file(&port_file);
        let _ = std::fs::remove_dir(&dir);
    }
}
