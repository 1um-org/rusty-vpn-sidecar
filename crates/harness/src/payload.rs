//! Payload and seeding. DESIGN.md section 4.
use crate::docker::Compose;
use crate::Result;
use std::path::Path;

pub const PAYLOAD_SIZE: usize = 32 * 1024 * 1024;

/// Writes PAYLOAD_SIZE deterministic bytes (xorshift64, seed 1) to `path`.
pub fn write_payload(_path: &Path) -> Result<()> {
    unimplemented!()
}

/// With `seeder` running and `<run>/seed/payload.bin` written: creates the torrent in the seeder,
/// copies it into /watch, waits (60 s) until the seeder reports 100% and seeding, and returns the
/// torrent bytes read from `<run>/torrents/payload.torrent`.
pub fn seed(_compose: &Compose) -> Result<Vec<u8>> {
    unimplemented!()
}
