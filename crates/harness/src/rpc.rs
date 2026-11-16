//! Transmission RPC client, executed as `curl` inside the `lan-client` container. DESIGN.md section 4.
use crate::docker::Compose;
use crate::Result;
use serde_json::Value;

pub struct Rpc<'a> {
    pub compose: &'a Compose,
    /// e.g. `http://10.231.0.10:9091/transmission/rpc`
    pub url: String,
}

impl<'a> Rpc<'a> {
    pub fn new(compose: &'a Compose, host: &str) -> Rpc<'a> {
        Rpc { compose, url: format!("http://{host}:9091/transmission/rpc") }
    }
    /// Handles the 409 + X-Transmission-Session-Id handshake; returns `arguments` when result is "success".
    pub fn call(&self, _method: &str, _args: Value) -> Result<Value> {
        unimplemented!()
    }
    /// HTTP status of a plain GET to the RPC URL (any status means reachable); Err if no response in 5 s.
    pub fn http_status(&self) -> Result<u16> {
        unimplemented!()
    }
    /// torrent-add with base64 metainfo; returns the torrent id (added or duplicate).
    pub fn add_torrent(&self, _metainfo: &[u8]) -> Result<i64> {
        unimplemented!()
    }
    /// session-set speed-limit-down (KiB/s), or disable the limit when None.
    pub fn limit_down(&self, _kib: Option<u32>) -> Result<()> {
        unimplemented!()
    }
    /// torrent-get percentDone and haveValid for the id.
    pub fn progress(&self, _id: i64) -> Result<(f64, u64)> {
        unimplemented!()
    }
}
