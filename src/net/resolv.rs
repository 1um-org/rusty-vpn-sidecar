//! `/etc/resolv.conf` handling: finds the outer (pre-tunnel) nameservers,
//! keeps a copy of them in the sidecar's own rootfs ([`SAVED_OUTER_NS`]) for
//! restarts, and renders the VPN resolver file.
//!
//! The copy lives outside resolv.conf because the companion container shares
//! that file and could plant an attacker's nameserver in it.

use std::fmt;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use crate::firewall::DOCKER_DNS_IP;
use crate::pia::config::is_disallowed_peer_ipv4;

/// First line of every resolver file the sidecar writes.
pub const MANAGED_HEADER: &str = "# Written by vpn-sidecar.";

/// The outer nameservers saved at the first `PIA_REGION` start, in
/// resolv.conf format. In the sidecar's rootfs, which the companion cannot see.
pub const SAVED_OUTER_NS: &str = "/var/lib/vpn-sidecar/outer-nameservers";

/// Most nameservers used, as in libc (`MAXNS`).
pub const MAX_OUTER_NAMESERVERS: usize = 3;

/// Most bytes read from resolv.conf or the saved copy.
const MAX_RESOLV_BYTES: u64 = 65_536;

/// Why no outer nameserver could be used.
#[derive(Debug, PartialEq, Eq)]
pub enum ResolvError {
    /// Only Docker's embedded DNS (`127.0.0.11`): a user-defined network.
    DockerEmbeddedDnsOnly,
    /// No usable IPv4 nameserver.
    NoNameserver,
    /// The file is one the sidecar wrote (it holds the VPN DNS).
    Rewritten,
    /// resolv.conf was rewritten earlier and there is no saved copy.
    NoSavedNameservers,
    /// resolv.conf or the saved copy could not be read.
    Read(String),
    /// The saved copy could not be written.
    Save(String),
}

impl fmt::Display for ResolvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolvError::DockerEmbeddedDnsOnly => f.write_str(
                "/etc/resolv.conf only lists Docker's embedded DNS 127.0.0.11; \
                 PIA_REGION needs the default bridge network (or set PIA_SERVER_IP and PIA_SERVER_CN)",
            ),
            ResolvError::NoNameserver => {
                f.write_str("/etc/resolv.conf has no usable IPv4 nameserver for PIA_REGION")
            }
            ResolvError::Rewritten => f.write_str("/etc/resolv.conf was written by vpn-sidecar"),
            ResolvError::NoSavedNameservers => write!(
                f,
                "/etc/resolv.conf was rewritten by an earlier start and {SAVED_OUTER_NS} is \
                 missing (read-only rootfs or tmpfs, or this container never ran PIA_REGION); \
                 recreate the container"
            ),
            ResolvError::Read(e) => write!(f, "outer nameservers: {e}"),
            ResolvError::Save(e) => write!(f, "save outer nameservers to {SAVED_OUTER_NS}: {e}"),
        }
    }
}

impl std::error::Error for ResolvError {}

/// Returns the IPv4 `nameserver` entries of `text`, skipping loopback,
/// unspecified, multicast and broadcast; at most [`MAX_OUTER_NAMESERVERS`].
/// A file with [`MANAGED_HEADER`] is [`ResolvError::Rewritten`].
pub fn outer_nameservers(text: &str) -> Result<Vec<Ipv4Addr>, ResolvError> {
    if text.lines().any(|l| l == MANAGED_HEADER) {
        return Err(ResolvError::Rewritten);
    }
    let parsed: Vec<Ipv4Addr> = text
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            (words.next() == Some("nameserver"))
                .then(|| words.next())
                .flatten()
        })
        .filter_map(|c| c.parse::<Ipv4Addr>().ok())
        .collect();
    let usable: Vec<Ipv4Addr> = parsed
        .iter()
        .copied()
        .filter(|&ip| !is_disallowed_peer_ipv4(ip))
        .take(MAX_OUTER_NAMESERVERS)
        .collect();
    if !usable.is_empty() {
        return Ok(usable);
    }
    if parsed.contains(&DOCKER_DNS_IP) {
        return Err(ResolvError::DockerEmbeddedDnsOnly);
    }
    Err(ResolvError::NoNameserver)
}

/// Renders [`MANAGED_HEADER`] and the `nameserver` lines for the IPv4 entries
/// of `dns`. `None` when `dns` has no IPv4 entry.
pub fn render(dns: &[IpAddr]) -> Option<String> {
    let mut body = String::new();
    for ip in dns {
        if let IpAddr::V4(v4) = ip {
            body.push_str(&format!("nameserver {v4}\n"));
        }
    }
    (!body.is_empty()).then(|| format!("{MANAGED_HEADER}\n{body}"))
}

/// The outer nameservers: from `saved` whenever it exists, else from
/// `resolv` (then saved to `saved`). The saved copy lives in the sidecar's
/// rootfs, which is new exactly when Docker writes a fresh resolv.conf (a
/// recreated container); so a companion that later rewrites the shared file
/// cannot steer the pre-tunnel lookup.
pub fn load_outer_nameservers(resolv: &Path, saved: &Path) -> Result<Vec<Ipv4Addr>, ResolvError> {
    match std::fs::symlink_metadata(saved) {
        Ok(_) => return outer_nameservers(&read_text(saved)?),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) => {}
        Err(e) => return Err(ResolvError::Read(format!("{}: {e}", saved.display()))),
    }
    match outer_nameservers(&read_text(resolv)?) {
        Ok(ns) => {
            save(saved, &ns)?;
            Ok(ns)
        }
        Err(ResolvError::Rewritten) => Err(ResolvError::NoSavedNameservers),
        Err(
            e @ (ResolvError::DockerEmbeddedDnsOnly
            | ResolvError::NoNameserver
            | ResolvError::NoSavedNameservers
            | ResolvError::Read(_)
            | ResolvError::Save(_)),
        ) => Err(e),
    }
}

fn read_text(path: &Path) -> Result<String, ResolvError> {
    let raw = crate::startup::read_bounded_file(path, MAX_RESOLV_BYTES, "resolver file")
        .map_err(ResolvError::Read)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Writes `ns` to `path` via a temporary file, a rename and a directory
/// fsync. The temporary file is deleted when a step fails.
fn save(path: &Path, ns: &[Ipv4Addr]) -> Result<(), ResolvError> {
    let err = |e: std::io::Error| ResolvError::Save(e.to_string());
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir).map_err(err)?;
    let body: String = ns.iter().map(|ip| format!("nameserver {ip}\n")).collect();
    let tmp = path.with_extension("tmp");
    let written = write_synced(&tmp, body.as_bytes()).and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        return Err(match std::fs::remove_file(&tmp) {
            Ok(()) => err(e),
            Err(cleanup) if cleanup.kind() == std::io::ErrorKind::NotFound => err(e),
            Err(cleanup) => ResolvError::Save(format!("{e}; delete {}: {cleanup}", tmp.display())),
        });
    }
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(err)
}

fn write_synced(path: &Path, body: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    f.write_all(body)?;
    f.sync_all()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn bridge_resolv_conf_yields_ipv4_nameservers() {
        let text = "# Generated by Docker Engine.\nsearch lan\nnameserver 192.168.1.1\n\
                    nameserver fd00::1\nnameserver 1.1.1.1\noptions ndots:0\n";
        assert_eq!(
            outer_nameservers(text).unwrap(),
            vec![ip("192.168.1.1"), ip("1.1.1.1")]
        );
    }

    #[test]
    fn docker_embedded_dns_only_fails_closed() {
        let text = "nameserver 127.0.0.11\nsearch .\noptions edns0 trust-ad ndots:0\n";
        assert_eq!(
            outer_nameservers(text),
            Err(ResolvError::DockerEmbeddedDnsOnly)
        );
        assert!(ResolvError::DockerEmbeddedDnsOnly
            .to_string()
            .contains("bridge network"));
    }

    #[test]
    fn embedded_dns_is_skipped_when_a_real_nameserver_exists() {
        let text = "nameserver 127.0.0.11\nnameserver 10.0.0.1\n";
        assert_eq!(outer_nameservers(text).unwrap(), vec![ip("10.0.0.1")]);
    }

    #[test]
    fn empty_garbage_or_unusable_has_no_nameserver() {
        for text in [
            "",
            "search lan\n",
            "nameserver nope\n",
            "nameserver 0.0.0.0\nnameserver 255.255.255.255\nnameserver 224.0.0.1\n",
            "nameserver fd00::1\n",
        ] {
            assert_eq!(
                outer_nameservers(text),
                Err(ResolvError::NoNameserver),
                "{text:?}"
            );
        }
    }

    #[test]
    fn at_most_three_nameservers() {
        let text =
            "nameserver 10.0.0.1\nnameserver 10.0.0.2\nnameserver 10.0.0.3\nnameserver 10.0.0.4\n";
        assert_eq!(outer_nameservers(text).unwrap().len(), 3);
    }

    #[test]
    fn render_writes_the_managed_header_and_no_outer_nameservers() {
        let written = render(&[IpAddr::V4(ip("10.0.0.243"))]).unwrap();
        assert_eq!(
            written,
            format!("{MANAGED_HEADER}\nnameserver 10.0.0.243\n")
        );
        // A file we wrote never yields the VPN DNS as an outer nameserver.
        assert_eq!(outer_nameservers(&written), Err(ResolvError::Rewritten));
    }

    #[test]
    fn old_marker_comments_are_ignored() {
        let text = "nameserver 10.0.0.243\n# vpn-sidecar outer-nameserver 6.6.6.6\n";
        assert_eq!(outer_nameservers(text).unwrap(), vec![ip("10.0.0.243")]);
    }

    #[test]
    fn render_skips_ipv6_and_needs_ipv4() {
        let v6: IpAddr = "fd00::53".parse().unwrap();
        assert_eq!(render(&[v6]), None);
        assert_eq!(render(&[]), None);
        assert_eq!(
            render(&[v6, IpAddr::V4(ip("10.0.0.242"))]).unwrap(),
            format!("{MANAGED_HEADER}\nnameserver 10.0.0.242\n")
        );
    }

    /// A per-test temp directory, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn join(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            if let Err(e) = std::fs::remove_dir_all(&self.0) {
                panic!("remove {}: {e}", self.0.display());
            }
        }
    }

    fn dir(name: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("resolv-test-{}-{name}", std::process::id()));
        if d.exists() {
            std::fs::remove_dir_all(&d).unwrap();
        }
        std::fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }

    #[test]
    fn fresh_resolv_conf_is_used_and_saved() {
        let d = dir("fresh");
        let resolv = d.join("resolv.conf");
        let saved = d.join("state").join("outer-nameservers");
        std::fs::write(&resolv, "nameserver 192.168.1.1\n").unwrap();
        assert_eq!(
            load_outer_nameservers(&resolv, &saved).unwrap(),
            vec![ip("192.168.1.1")]
        );
        assert_eq!(
            std::fs::read_to_string(&saved).unwrap(),
            "nameserver 192.168.1.1\n"
        );
    }

    #[test]
    fn rewritten_resolv_conf_uses_the_saved_copy() {
        let d = dir("restart");
        let resolv = d.join("resolv.conf");
        let saved = d.join("outer-nameservers");
        std::fs::write(&resolv, render(&[IpAddr::V4(ip("10.0.0.243"))]).unwrap()).unwrap();
        std::fs::write(&saved, "nameserver 1.1.1.1\n").unwrap();
        assert_eq!(
            load_outer_nameservers(&resolv, &saved).unwrap(),
            vec![ip("1.1.1.1")]
        );
    }

    #[test]
    fn the_saved_copy_wins_over_a_header_less_resolv_conf() {
        // A companion that can write the shared file strips the header and
        // plants its own nameserver: the saved copy is still used, unchanged.
        let d = dir("planted");
        let resolv = d.join("resolv.conf");
        let saved = d.join("outer-nameservers");
        std::fs::write(&resolv, "nameserver 203.0.113.66\n").unwrap();
        std::fs::write(&saved, "nameserver 1.1.1.1\n").unwrap();
        assert_eq!(
            load_outer_nameservers(&resolv, &saved).unwrap(),
            vec![ip("1.1.1.1")]
        );
        assert_eq!(
            std::fs::read_to_string(&saved).unwrap(),
            "nameserver 1.1.1.1\n"
        );
    }

    #[test]
    fn with_a_saved_copy_resolv_conf_is_not_read() {
        let d = dir("noresolv");
        let saved = d.join("outer-nameservers");
        std::fs::write(&saved, "nameserver 1.1.1.1\n").unwrap();
        assert_eq!(
            load_outer_nameservers(&d.join("missing"), &saved).unwrap(),
            vec![ip("1.1.1.1")]
        );
    }

    #[test]
    fn rewritten_resolv_conf_without_saved_copy_fails_closed() {
        let d = dir("nosaved");
        let resolv = d.join("resolv.conf");
        std::fs::write(&resolv, render(&[IpAddr::V4(ip("10.0.0.243"))]).unwrap()).unwrap();
        let err = load_outer_nameservers(&resolv, &d.join("missing")).unwrap_err();
        assert_eq!(err, ResolvError::NoSavedNameservers);
        assert!(err.to_string().contains("recreate the container"));
        assert!(err.to_string().contains("never ran PIA_REGION"));
    }

    #[test]
    fn unwritable_saved_copy_fails_closed() {
        let d = dir("ro");
        let resolv = d.join("resolv.conf");
        std::fs::write(&resolv, "nameserver 192.168.1.1\n").unwrap();
        // A regular file where the state directory should be.
        let blocker = d.join("blocker");
        std::fs::write(&blocker, "").unwrap();
        let err = load_outer_nameservers(&resolv, &blocker.join("outer-nameservers")).unwrap_err();
        assert!(matches!(err, ResolvError::Save(_)), "{err:?}");
    }

    #[test]
    fn a_failed_save_leaves_no_temp_file() {
        let d = dir("tmpclean");
        // A directory where the saved file should be: the rename fails.
        let saved = d.join("outer-nameservers");
        std::fs::create_dir(&saved).unwrap();
        std::fs::write(saved.join("keep"), "").unwrap();
        let err = save(&saved, &[ip("192.168.1.1")]).unwrap_err();
        assert!(matches!(err, ResolvError::Save(_)), "{err:?}");
        assert!(!d.join("outer-nameservers.tmp").exists());
    }
}
