//! Test harness for SPEC section 6. Design: tests/harness/DESIGN.md.
pub type Result<T> = std::result::Result<T, String>;

pub mod boundary;
pub mod docker;
pub mod keys;
pub mod payload;
pub mod pcap;
pub mod rpc;
pub mod scenario;
pub mod tests;

/// Progress output: stderr only, prefixed `[harness]`.
pub fn log(msg: &str) {
    eprintln!("[harness] {msg}");
}
