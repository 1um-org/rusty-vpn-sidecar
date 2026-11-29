//! Transmission RPC client, executed as `curl` inside the `lan-client` container, or over loopback
//! from `capture` via `Rpc::loopback`. DESIGN.md section 4.
use crate::docker::Compose;
use crate::Result;
use base64::Engine;
use serde_json::Value;

const LAN_CLIENT: &str = "lan-client";
const SID_HEADER: &str = "X-Transmission-Session-Id";

pub struct Rpc<'a> {
    pub compose: &'a Compose,
    /// e.g. `http://10.231.0.10:9091/transmission/rpc`
    pub url: String,
    /// Compose service that runs the `curl` (`lan-client` or `capture`).
    pub via: &'static str,
}

/// Parsed `curl -i` response: (status, headers, body).
type HttpResponse = (u16, Vec<(String, String)>, String);

/// Splits raw `curl -i` output into (status, headers, body).
fn split_http_response(raw: &str) -> Result<HttpResponse> {
    let crlf = raw.find("\r\n\r\n").map(|i| (i, 4));
    let lf = raw.find("\n\n").map(|i| (i, 2));
    let (i, n) = match (crlf, lf) {
        (Some(a), Some(b)) => {
            if a.0 <= b.0 {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return Err(format!("malformed HTTP response, no blank line: {raw:?}")),
    };
    let head = &raw[..i];
    let body = raw[i + n..].to_string();
    let mut lines = head.lines().map(|l| l.trim_end_matches('\r'));
    let first = lines.next().unwrap_or("");
    let status = first
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {first:?}"))?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Ok((status, headers, body))
}

/// Case-insensitive header lookup.
fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

impl<'a> Rpc<'a> {
    pub fn new(compose: &'a Compose, host: &str) -> Rpc<'a> {
        Rpc {
            compose,
            url: format!("http://{host}:9091/transmission/rpc"),
            via: LAN_CLIENT,
        }
    }

    /// RPC over loopback from `capture` (sidecar namespace): adds no frame on eth0. Used for the T2/T3 stall baseline inside the leak window.
    pub fn loopback(compose: &'a Compose) -> Rpc<'a> {
        Rpc {
            compose,
            url: "http://127.0.0.1:9091/transmission/rpc".to_string(),
            via: "capture",
        }
    }

    /// One POST with the given session id header, run inside `self.via`.
    fn post(&self, sid: &str, body: &str) -> Result<HttpResponse> {
        let hdr = format!("{SID_HEADER}: {sid}");
        let args = [
            "curl",
            "-s",
            "-i",
            "--max-time",
            "10",
            "-H",
            hdr.as_str(),
            "-d",
            body,
            self.url.as_str(),
        ];
        let out = self.compose.exec(self.via, &args)?;
        if out.code != 0 {
            return Err(format!("curl exit {}: {}", out.code, out.stderr.trim()));
        }
        split_http_response(&out.stdout)
    }

    /// Handles the 409 + X-Transmission-Session-Id handshake; returns `arguments` when result is "success".
    pub fn call(&self, method: &str, args: Value) -> Result<Value> {
        let body = serde_json::json!({ "method": method, "arguments": args }).to_string();
        let (mut status, headers, mut text) = self.post("", &body)?;
        if status == 409 {
            let sid = header_value(&headers, SID_HEADER)
                .ok_or_else(|| "409 without X-Transmission-Session-Id header".to_string())?
                .to_string();
            let (s2, _, t2) = self.post(&sid, &body)?;
            status = s2;
            text = t2;
        }
        if status != 200 {
            return Err(format!("rpc {method}: HTTP {status}"));
        }
        let v: Value =
            serde_json::from_str(&text).map_err(|e| format!("rpc {method}: bad JSON: {e}"))?;
        let result = v.get("result").and_then(Value::as_str).unwrap_or("");
        if result != "success" {
            return Err(format!("rpc {method}: result {result:?}"));
        }
        Ok(v.get("arguments").cloned().unwrap_or(Value::Null))
    }
    /// HTTP status of a plain GET to the RPC URL (any status means reachable); Err if no response in 5 s.
    pub fn http_status(&self) -> Result<u16> {
        let args = [
            "curl",
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "5",
            self.url.as_str(),
        ];
        let out = self.compose.exec(self.via, &args)?;
        if out.code != 0 {
            return Err(format!("curl exit {}: {}", out.code, out.stderr.trim()));
        }
        let code: u16 = out
            .stdout
            .trim()
            .parse()
            .map_err(|_| format!("bad http code {:?}", out.stdout.trim()))?;
        if code == 0 {
            return Err("no HTTP response".to_string());
        }
        Ok(code)
    }
    /// torrent-add with base64 metainfo; returns the torrent id (added or duplicate).
    pub fn add_torrent(&self, metainfo: &[u8]) -> Result<i64> {
        let b64 = base64::engine::general_purpose::STANDARD.encode(metainfo);
        let v = self.call(
            "torrent-add",
            serde_json::json!({ "metainfo": b64, "paused": false }),
        )?;
        for key in ["torrent-added", "torrent-duplicate"] {
            if let Some(id) = v.get(key).and_then(|t| t.get("id")).and_then(Value::as_i64) {
                return Ok(id);
            }
        }
        Err("torrent-add: no id in response".to_string())
    }
    /// session-set speed-limit-down (KiB/s), or disable the limit when None.
    pub fn limit_down(&self, kib: Option<u32>) -> Result<()> {
        let args = match kib {
            Some(k) => {
                serde_json::json!({ "speed-limit-down": k, "speed-limit-down-enabled": true })
            }
            None => serde_json::json!({ "speed-limit-down-enabled": false }),
        };
        self.call("session-set", args).map(|_| ())
    }
    /// torrent-get percentDone and haveValid for the id.
    pub fn progress(&self, id: i64) -> Result<(f64, u64)> {
        let v = self.call(
            "torrent-get",
            serde_json::json!({ "ids": [id], "fields": ["percentDone", "haveValid"] }),
        )?;
        let t = v
            .get("torrents")
            .and_then(|t| t.get(0))
            .ok_or_else(|| "torrent-get: torrent not found".to_string())?;
        let pct = t
            .get("percentDone")
            .and_then(Value::as_f64)
            .ok_or_else(|| "torrent-get: no percentDone".to_string())?;
        let have = t
            .get("haveValid")
            .and_then(Value::as_u64)
            .ok_or_else(|| "torrent-get: no haveValid".to_string())?;
        Ok((pct, have))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn url_building() {
        let c = Compose::for_test("t", PathBuf::from("/x"));
        assert_eq!(
            Rpc::new(&c, "10.231.0.10").url,
            "http://10.231.0.10:9091/transmission/rpc"
        );
        assert_eq!(
            Rpc::new(&c, "10.231.0.11").url,
            "http://10.231.0.11:9091/transmission/rpc"
        );
    }

    #[test]
    fn loopback_and_lan_client_vias() {
        let c = Compose::for_test("t", PathBuf::from("/x"));
        let lo = Rpc::loopback(&c);
        assert_eq!(lo.url, "http://127.0.0.1:9091/transmission/rpc");
        assert_eq!(lo.via, "capture");
        assert_eq!(Rpc::new(&c, "10.231.0.10").via, "lan-client");
    }

    #[test]
    fn split_crlf_409_with_session_id() {
        let raw = "HTTP/1.1 409 Conflict\r\nServer: x\r\nx-transmission-session-id: abc123\r\nContent-Length: 0\r\n\r\n";
        let (status, headers, body) = split_http_response(raw).unwrap();
        assert_eq!(status, 409);
        assert_eq!(
            header_value(&headers, "X-Transmission-Session-Id"),
            Some("abc123")
        );
        assert_eq!(body, "");
    }

    #[test]
    fn split_lf_200_body() {
        let raw = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"result\":\"success\"}";
        let (status, headers, body) = split_http_response(raw).unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            header_value(&headers, "content-type"),
            Some("application/json")
        );
        assert_eq!(body, "{\"result\":\"success\"}");
    }

    #[test]
    fn split_rejects_missing_separator() {
        assert!(split_http_response("HTTP/1.1 200 OK\r\nServer: x\r\n").is_err());
    }

    #[test]
    fn header_lookup_missing() {
        let (_, headers, _) = split_http_response("HTTP/1.1 200 OK\r\n\r\n").unwrap();
        assert_eq!(header_value(&headers, SID_HEADER), None);
    }
}
