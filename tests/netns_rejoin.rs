//! The `netns` file lifecycle that `rusty-transmission` relies on to rejoin,
//! through the public `vpn_sidecar::netns` API. Needs no Docker or root.
//! Input rejection (bad ids, symlinks, directories) is tested in `src/netns.rs`.

use std::path::Path;

use vpn_sidecar::netns;

fn assert_holds(path: &Path, id: &str) {
    assert_eq!(std::fs::read_to_string(path).unwrap(), format!("{id}\n"));
}

#[test]
fn restart_overwrites_netns_and_shutdown_removes_it() {
    let dir = std::env::temp_dir().join(format!("vpn-sidecar-netns-rejoin-{}", std::process::id()));
    let path = netns::path_beside(&dir.join("forwarded_port")).expect("port file has a parent");
    assert_eq!(path, dir.join(netns::FILE_NAME));

    // First startup.
    netns::write(&path, "net:[4026532001]").unwrap();
    assert_holds(&path, "net:[4026532001]");

    // A plain restart, or a start after an unclean kill, finds the old file and
    // replaces it before PIA login, so the companion sees the new id.
    netns::write(&path, "net:[4026532999]").unwrap();
    assert_holds(&path, "net:[4026532999]");

    // Startup publishes the process's real namespace (Linux only).
    #[cfg(target_os = "linux")]
    {
        let id = netns::publish(&path).unwrap();
        assert_eq!(id, netns::current_id().unwrap());
        assert_holds(&path, &id);
    }

    // Shutdown leaves no stale id, and a second remove is fine.
    netns::remove(&path).unwrap();
    assert!(!path.exists());
    netns::remove(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
}
