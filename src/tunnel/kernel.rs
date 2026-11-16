//! Kernel WireGuard tunnel driven entirely over netlink (rtnetlink for the
//! link, wireguard-uapi for the WireGuard device). No `wg` or `ip` binaries.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures::TryStreamExt;
use rtnetlink::{Handle, LinkUnspec, LinkWireguard};
use wireguard_uapi::linux::set::{AllowedIp, Device, Peer, WgDeviceF};
use wireguard_uapi::{DeviceInterface, WgSocket};

use crate::config::WgConfig;
use crate::tunnel::{Tunnel, TunnelError};

/// Maps the errno returned by a wireguard link-add request to a `TunnelError`.
/// EOPNOTSUPP is what the kernel returns when no `wireguard` link kind is
/// registered (module absent or not loadable); EAFNOSUPPORT is treated the
/// same way.
pub fn classify_link_add_errno(errno: i32) -> TunnelError {
    match errno {
        libc::EOPNOTSUPP | libc::EAFNOSUPPORT => TunnelError::KernelWireGuardMissing,
        other => TunnelError::Netlink(format!(
            "link add wireguard failed: errno {other} ({})",
            std::io::Error::from_raw_os_error(other)
        )),
    }
}

/// Errno of a netlink error reply (the kernel sends it negated).
fn errno_of(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => m.code.map(|c| -c.get()),
        _ => None,
    }
}

fn nl_err(e: rtnetlink::Error) -> TunnelError {
    TunnelError::Netlink(e.to_string())
}

fn wg_err(e: impl std::fmt::Display) -> TunnelError {
    TunnelError::WireGuard(e.to_string())
}

/// A netlink handle whose connection task is aborted when dropped.
struct Nl {
    handle: Handle,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Nl {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn netlink() -> Result<Nl, TunnelError> {
    let (conn, handle, _) =
        rtnetlink::new_connection().map_err(|e| TunnelError::Netlink(e.to_string()))?;
    let task = tokio::spawn(conn);
    Ok(Nl { handle, task })
}

/// Index of the named link, or None if it does not exist.
async fn link_index(h: &Handle, name: &str) -> Result<Option<u32>, TunnelError> {
    match h.link().get().match_name(name.to_string()).execute().try_next().await {
        Ok(Some(m)) => Ok(Some(m.header.index)),
        Ok(None) => Ok(None),
        Err(e) if errno_of(&e) == Some(libc::ENODEV) => Ok(None),
        Err(e) => Err(nl_err(e)),
    }
}

pub struct KernelTunnel {
    ifname: String,
}

impl KernelTunnel {
    pub fn new(ifname: impl Into<String>) -> Self {
        Self { ifname: ifname.into() }
    }

    /// Applies the WireGuard device config (private key, single peer) over
    /// generic netlink. Only the WireGuard device is set; the link is neither
    /// deleted nor re-created, so routes and rules stay in place.
    pub fn reapply(&self, cfg: &WgConfig) -> Result<(), TunnelError> {
        let peer_pub = &cfg.peer.public_key.0;
        let endpoint = cfg.peer.endpoint;
        let allowed: Vec<AllowedIp> = cfg
            .peer
            .allowed_ips
            .iter()
            .map(|c| AllowedIp { ipaddr: &c.addr, cidr_mask: Some(c.prefix) })
            .collect();
        let mut peer = Peer::from_public_key(peer_pub)
            .endpoint(&endpoint)
            .allowed_ips(allowed);
        if let Some(psk) = cfg.peer.preshared_key.as_ref() {
            peer = peer.preshared_key(&psk.0);
        }
        if let Some(k) = cfg.peer.persistent_keepalive {
            peer = peer.persistent_keepalive_interval(k);
        }
        let device = Device::from_ifname(self.ifname.as_str())
            .flags(vec![WgDeviceF::ReplacePeers])
            .private_key(&cfg.interface.private_key.0)
            .peers(vec![peer]);
        let mut wg = WgSocket::connect().map_err(wg_err)?;
        wg.set_device(device).map_err(wg_err)
    }
}

impl Tunnel for KernelTunnel {
    async fn up(&mut self, cfg: &WgConfig) -> Result<(), TunnelError> {
        let nl = netlink()?;
        let h = &nl.handle;

        match h.link().add(LinkWireguard::new(&self.ifname).build()).execute().await {
            Ok(()) => {}
            Err(e) => match errno_of(&e) {
                Some(libc::EEXIST) => {}
                Some(errno) => return Err(classify_link_add_errno(errno)),
                None => return Err(nl_err(e)),
            },
        }

        let idx = link_index(h, &self.ifname)
            .await?
            .ok_or_else(|| TunnelError::Netlink(format!("link {} not found after add", self.ifname)))?;

        if let Some(mtu) = cfg.interface.mtu {
            h.link()
                .set(LinkUnspec::new_with_index(idx).mtu(u32::from(mtu)).build())
                .execute()
                .await
                .map_err(nl_err)?;
        }

        self.reapply(cfg)?;

        h.link()
            .set(LinkUnspec::new_with_index(idx).up().build())
            .execute()
            .await
            .map_err(nl_err)?;
        Ok(())
    }

    async fn down(&mut self) -> Result<(), TunnelError> {
        let nl = netlink()?;
        let h = &nl.handle;
        let Some(idx) = link_index(h, &self.ifname).await? else {
            return Ok(());
        };
        match h.link().del(idx).execute().await {
            Ok(()) => Ok(()),
            Err(e) if errno_of(&e) == Some(libc::ENODEV) => Ok(()),
            Err(e) => Err(nl_err(e)),
        }
    }

    async fn last_handshake(&self) -> Result<Option<SystemTime>, TunnelError> {
        let nl = netlink()?;
        if link_index(&nl.handle, &self.ifname).await?.is_none() {
            return Ok(None);
        }
        let mut wg = WgSocket::connect().map_err(wg_err)?;
        let dev = wg
            .get_device(DeviceInterface::from_name(self.ifname.as_str()))
            .map_err(wg_err)?;
        let latest: Option<Duration> = dev
            .peers
            .iter()
            .map(|p| p.last_handshake_time)
            .filter(|d| !d.is_zero())
            .max();
        Ok(latest.map(|d| UNIX_EPOCH + d))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eopnotsupp_means_kernel_wireguard_missing() {
        assert!(matches!(
            classify_link_add_errno(libc::EOPNOTSUPP),
            TunnelError::KernelWireGuardMissing
        ));
    }

    #[test]
    fn eafnosupport_means_kernel_wireguard_missing() {
        assert!(matches!(
            classify_link_add_errno(libc::EAFNOSUPPORT),
            TunnelError::KernelWireGuardMissing
        ));
    }

    #[test]
    fn other_errno_is_netlink_error_with_errno_text() {
        match classify_link_add_errno(libc::EPERM) {
            TunnelError::Netlink(m) => {
                assert!(m.contains(&format!("errno {}", libc::EPERM)), "{m}");
            }
            other => panic!("expected Netlink, got {other:?}"),
        }
    }
}
