//! Ephemeral per-run WireGuard keypair and config generation for the test harness.
use crate::Result;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Generates a fresh X25519 keypair, returning `(private_b64, public_b64)`.
fn generate_x25519_keypair() -> Result<(Zeroizing<String>, String)> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed).map_err(|e| format!("getrandom failed: {e}"))?;
    let secret = StaticSecret::from(*seed);
    let public = PublicKey::from(&secret);
    let priv_bytes = Zeroizing::new(secret.to_bytes());
    if *priv_bytes == [0u8; 32] {
        return Err("generated all-zero X25519 key".to_string());
    }
    Ok((
        Zeroizing::new(STANDARD.encode(*priv_bytes)),
        STANDARD.encode(public.as_bytes()),
    ))
}

pub(crate) fn ensure_dir_mode(path: &Path, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!("{} is not a real directory", path.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|err| format!("mkdir {}: {err}", parent.display()))?;
            }
            fs::DirBuilder::new()
                .mode(mode)
                .create(path)
                .map_err(|err| format!("mkdir {}: {err}", path.display()))?;
        }
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))
}

pub(crate) fn write_file_checked(path: &Path, content: &str, mode: u32) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to overwrite non-regular file {}",
                    path.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", path.display())),
    }
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true).mode(mode);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    f.write_all(content.as_bytes())
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Generates ephemeral per-run client & server X25519 keypairs and WireGuard configs
/// inside `keys_dir` (`0700` dir, `0600` secrets/configs, `0644` public keys).
pub fn generate(keys_dir: &Path) -> Result<()> {
    ensure_dir_mode(keys_dir, 0o700)?;
    let (client_priv, client_pub) = generate_x25519_keypair()?;
    let (server_priv, server_pub) = generate_x25519_keypair()?;

    let client_key = Zeroizing::new(format!("{}\n", client_priv.as_str()));
    let server_key = Zeroizing::new(format!("{}\n", server_priv.as_str()));
    let server_conf = Zeroizing::new(format!(
        "[Interface]\n\
         Address = 10.233.0.1/24\n\
         ListenPort = 51820\n\
         PrivateKey = {}\n\
         PostUp = iptables -t nat -A POSTROUTING -s 10.233.0.0/24 ! -o wg0 -j MASQUERADE\n\
         \n\
         [Peer]\n\
         PublicKey = {client_pub}\n\
         AllowedIPs = 10.233.0.2/32\n",
        server_priv.as_str()
    ));
    let wg0_conf = Zeroizing::new(format!(
        "[Interface]\n\
         Address = 10.233.0.2/32\n\
         DNS = 10.232.0.10\n\
         PrivateKey = {}\n\
         \n\
         [Peer]\n\
         PublicKey = {server_pub}\n\
         Endpoint = 10.231.0.2:51820\n\
         AllowedIPs = 0.0.0.0/0\n\
         PersistentKeepalive = 25\n",
        client_priv.as_str()
    ));

    write_file_checked(&keys_dir.join("client.key"), &client_key, 0o600)?;
    write_file_checked(
        &keys_dir.join("client.pub"),
        &format!("{client_pub}\n"),
        0o644,
    )?;
    write_file_checked(&keys_dir.join("server.key"), &server_key, 0o600)?;
    write_file_checked(
        &keys_dir.join("server.pub"),
        &format!("{server_pub}\n"),
        0o644,
    )?;
    write_file_checked(&keys_dir.join("server.conf"), &server_conf, 0o600)?;
    write_file_checked(&keys_dir.join("wg0.conf"), &wg0_conf, 0o600)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_ephemeral_keys_and_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "rmbx-keys-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let keys_dir = dir.join("keys");
        generate(&keys_dir).unwrap();

        let dir_mode = fs::metadata(&keys_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);

        for secret in ["client.key", "server.key", "server.conf", "wg0.conf"] {
            let mode = fs::metadata(keys_dir.join(secret))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{secret} mode");
        }
        for public in ["client.pub", "server.pub"] {
            let mode = fs::metadata(keys_dir.join(public))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o644, "{public} mode");
        }

        let client_pub = fs::read_to_string(keys_dir.join("client.pub")).unwrap();
        let server_pub = fs::read_to_string(keys_dir.join("server.pub")).unwrap();
        let server_conf = fs::read_to_string(keys_dir.join("server.conf")).unwrap();
        let wg0_conf = fs::read_to_string(keys_dir.join("wg0.conf")).unwrap();
        assert_ne!(client_pub.trim(), server_pub.trim());
        assert!(server_conf.contains(&format!("PublicKey = {}", client_pub.trim())));
        assert!(wg0_conf.contains(&format!("PublicKey = {}", server_pub.trim())));
        assert!(wg0_conf.contains("Endpoint = 10.231.0.2:51820"));

        // Regenerating produces distinct ephemeral keys.
        generate(&keys_dir).unwrap();
        let client_pub2 = fs::read_to_string(keys_dir.join("client.pub")).unwrap();
        assert_ne!(client_pub, client_pub2);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn dir_and_file_helpers_reject_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "rmbx-symlink-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_dir = dir.join("real");
        let real_file = dir.join("target.txt");
        ensure_dir_mode(&real_dir, 0o700).unwrap();
        write_file_checked(&real_file, "keep", 0o600).unwrap();

        let sym_dir = dir.join("sym_dir");
        let sym_file = dir.join("sym_file");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        std::os::unix::fs::symlink(&real_file, &sym_file).unwrap();

        assert!(ensure_dir_mode(&sym_dir, 0o700).is_err());
        assert!(write_file_checked(&sym_file, "clobber", 0o666).is_err());
        assert_eq!(fs::read_to_string(&real_file).unwrap(), "keep");

        fs::remove_dir_all(&dir).unwrap();
    }
}
