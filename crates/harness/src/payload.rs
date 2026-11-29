//! Payload and seeding. DESIGN.md section 4.
use crate::docker::Compose;
use crate::Result;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

pub const PAYLOAD_SIZE: usize = 32 * 1024 * 1024;

const SEEDER: &str = "seeder";
const CREATE: &[&str] = &[
    "transmission-create",
    "-p",
    "-t",
    "http://10.232.0.10:8000/announce",
    "-o",
    "/torrents/payload.torrent",
    "/downloads/complete/payload.bin",
];

/// PAYLOAD_SIZE bytes from xorshift64 (seed 1), little-endian u64 chunks.
fn payload_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(PAYLOAD_SIZE);
    let mut x: u64 = 1;
    while out.len() < PAYLOAD_SIZE {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.extend_from_slice(&x.to_le_bytes());
    }
    out
}

/// Writes PAYLOAD_SIZE deterministic bytes (xorshift64, seed 1) to `path`.
pub fn write_payload(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }
    std::fs::write(path, payload_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
    // The seeder runs as uid 1000 and must be able to read the payload.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

/// With `seeder` running and `<run>/seed/payload.bin` written: creates the torrent in the seeder,
/// adds it over RPC, waits (60 s) until the seeder reports 100% and seeding, and returns the
/// torrent bytes read from `<run>/torrents/payload.torrent`.
pub fn seed(compose: &Compose) -> Result<Vec<u8>> {
    // The seeder may need a few seconds after start before exec works; an existing torrent is fine.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let out = compose.exec(SEEDER, CREATE)?;
        if out.code == 0 {
            break;
        }
        if compose
            .exec(SEEDER, &["test", "-f", "/torrents/payload.torrent"])?
            .code
            == 0
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "transmission-create failed (exit {}): {}",
                out.code,
                out.stderr.trim()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    // The torrent is written by the seeder (uid 1000); make it readable by the runner's uid.
    let chmod = compose.exec(SEEDER, &["chmod", "0644", "/torrents/payload.torrent"])?;
    if chmod.code != 0 {
        return Err(format!("chmod torrent failed: {}", chmod.stderr.trim()));
    }

    // Add the torrent over RPC: Transmission's watch dir is not reliable on every host (on Linux
    // it logs "Couldn't watch '/watch'"). Retry until the RPC answers.
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let add = compose.exec(
            SEEDER,
            &[
                "transmission-remote",
                "localhost:9091",
                "-w",
                "/downloads/complete",
                "-a",
                "/torrents/payload.torrent",
            ],
        )?;
        if add.code == 0 {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "add torrent over RPC failed: {}",
                add.stderr.trim()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let out = compose.exec(SEEDER, &["transmission-remote", "localhost:9091", "-l"])?;
        let seeding = out.code == 0
            && out
                .stdout
                .lines()
                .any(|l| l.contains("100%") && (l.contains("Seeding") || l.contains("Idle")));
        if seeding {
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "seeder not seeding within 60 s; last list: {}",
                out.stdout.trim()
            ));
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    let path = compose.run_dir.join("torrents").join("payload.torrent");
    std::fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_is_deterministic_and_sized() {
        let b = payload_bytes();
        assert_eq!(b.len(), PAYLOAD_SIZE);
        // xorshift64 from seed 1: 1 -> 8193 -> 8257 -> 1082269761
        assert_eq!(&b[..8], &1082269761u64.to_le_bytes());
        assert_eq!(payload_bytes(), b);
    }
}
