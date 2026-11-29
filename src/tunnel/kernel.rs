//! Kernel WireGuard tunnel driven entirely over netlink (rtnetlink for the
//! link, wireguard-uapi for the WireGuard device). No `wg` or `ip` binaries.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rtnetlink::{LinkUnspec, LinkWireguard};
use wireguard_uapi::linux::set::{AllowedIp, Device, Peer, WgDeviceF};
use wireguard_uapi::{DeviceInterface, WgSocket};

use crate::config::WgConfig;
use crate::net::{NetError, Nl};
use crate::tunnel::{HandshakeStatus, TunnelError};

/// Firewall mark (`51820`) set on the kernel WireGuard socket so encrypted
/// endpoint UDP bypasses tunnel policy routing and passes the outer firewall.
pub const WG_FWMARK: u32 = 0xca6c;

/// Maps the errno returned by a wireguard link-add request to a `TunnelError`.
/// EOPNOTSUPP, EAFNOSUPPORT, and ENOENT are returned by kernels/containers when
/// no `wireguard` link kind is registered (module absent or cannot be loaded).
fn classify_link_add_errno(errno: i32) -> TunnelError {
    match errno {
        libc::EOPNOTSUPP | libc::EAFNOSUPPORT | libc::ENOENT => TunnelError::KernelWireGuardMissing,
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

fn net_err(e: NetError) -> TunnelError {
    TunnelError::Netlink(e.to_string())
}

fn wg_err(e: impl std::fmt::Display) -> TunnelError {
    TunnelError::WireGuard(e.to_string())
}

pub struct KernelTunnel {
    ifname: String,
}

impl KernelTunnel {
    pub fn new(ifname: impl Into<String>) -> Self {
        Self {
            ifname: ifname.into(),
        }
    }

    /// Applies the WireGuard device config (private key, single peer) over
    /// generic netlink. Only the WireGuard device is set; the link is neither
    /// deleted nor re-created, so routes and rules stay in place.
    pub async fn reapply(&self, cfg: &WgConfig) -> Result<(), TunnelError> {
        let ifname = self.ifname.clone();
        let cfg = cfg.clone();
        tokio::task::spawn_blocking(move || reapply_blocking(&ifname, &cfg))
            .await
            .map_err(|e| TunnelError::WireGuard(format!("wireguard task failed: {e}")))?
    }

    pub async fn up(&mut self, cfg: &WgConfig) -> Result<(), TunnelError> {
        let nl = Nl::connect().map_err(net_err)?;
        let h = nl.handle();

        match h
            .link()
            .add(LinkWireguard::new(&self.ifname).build())
            .execute()
            .await
        {
            Ok(()) => {}
            Err(e) => match errno_of(&e) {
                Some(libc::EEXIST) => {}
                Some(errno) => return Err(classify_link_add_errno(errno)),
                None => return Err(nl_err(e)),
            },
        }

        let idx = nl
            .link_index(&self.ifname)
            .await
            .map_err(net_err)?
            .ok_or_else(|| {
                TunnelError::Netlink(format!("link {} not found after add", self.ifname))
            })?;

        if let Some(mtu) = cfg.interface.mtu {
            h.link()
                .set(LinkUnspec::new_with_index(idx).mtu(u32::from(mtu)).build())
                .execute()
                .await
                .map_err(nl_err)?;
        }

        self.reapply(cfg).await?;

        h.link()
            .set(LinkUnspec::new_with_index(idx).up().build())
            .execute()
            .await
            .map_err(nl_err)?;
        Ok(())
    }

    pub async fn down(&mut self) -> Result<(), TunnelError> {
        let nl = Nl::connect().map_err(net_err)?;
        let Some(idx) = nl.link_index(&self.ifname).await.map_err(net_err)? else {
            return Ok(());
        };
        match nl.handle().link().del(idx).execute().await {
            Ok(()) => Ok(()),
            Err(e) if errno_of(&e) == Some(libc::ENODEV) => Ok(()),
            Err(e) => Err(nl_err(e)),
        }
    }

    /// Returns whether the WireGuard interface exists and its latest handshake timestamp.
    pub async fn handshake_status(&self) -> Result<HandshakeStatus, TunnelError> {
        let nl = Nl::connect().map_err(net_err)?;
        if nl
            .link_index(&self.ifname)
            .await
            .map_err(net_err)?
            .is_none()
        {
            return Ok(HandshakeStatus::Missing);
        }
        let ifname = self.ifname.clone();
        let res = tokio::task::spawn_blocking(move || latest_handshake_blocking(&ifname))
            .await
            .map_err(|e| TunnelError::WireGuard(format!("wireguard task failed: {e}")))?;
        match res {
            Ok(Some(d)) => Ok(HandshakeStatus::At(UNIX_EPOCH + d)),
            Ok(None) => Ok(HandshakeStatus::Never),
            Err(e) => {
                if nl
                    .link_index(&self.ifname)
                    .await
                    .map_err(net_err)?
                    .is_none()
                {
                    Ok(HandshakeStatus::Missing)
                } else {
                    Err(e)
                }
            }
        }
    }

    pub async fn last_handshake(&self) -> Result<Option<SystemTime>, TunnelError> {
        match self.handshake_status().await? {
            HandshakeStatus::Missing | HandshakeStatus::Never => Ok(None),
            HandshakeStatus::At(t) => Ok(Some(t)),
        }
    }

    /// Returns the non-zero kernel WireGuard `fwmark` configured on this
    /// interface, or `None` if unset (`0`).
    pub async fn fwmark(&self) -> Result<Option<u32>, TunnelError> {
        let ifname = self.ifname.clone();
        tokio::task::spawn_blocking(move || {
            let dev = get_device_blocking(&ifname)?;
            Ok((dev.fwmark != 0).then_some(dev.fwmark))
        })
        .await
        .map_err(|e| TunnelError::WireGuard(format!("wireguard task failed: {e}")))?
    }
}

fn reapply_blocking(ifname: &str, cfg: &WgConfig) -> Result<(), TunnelError> {
    let peer_pub = &cfg.peer.public_key.0;
    let endpoint = cfg.peer.endpoint;
    let allowed: Vec<AllowedIp> = cfg
        .peer
        .allowed_ips
        .iter()
        .map(|c| AllowedIp {
            ipaddr: &c.addr,
            cidr_mask: Some(c.prefix),
        })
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
    let device = Device::from_ifname(ifname)
        .flags(vec![WgDeviceF::ReplacePeers])
        .private_key(&cfg.interface.private_key.0)
        .fwmark(WG_FWMARK)
        .peers(vec![peer]);
    let mut wg = WgSocket::connect().map_err(wg_err)?;
    wg.set_device(device).map_err(wg_err)
}

fn get_device_blocking(ifname: &str) -> Result<wireguard_uapi::get::Device, TunnelError> {
    let mut wg = WgSocket::connect().map_err(wg_err)?;
    wg.get_device(DeviceInterface::from_name(ifname))
        .map_err(wg_err)
}

fn latest_handshake_blocking(ifname: &str) -> Result<Option<Duration>, TunnelError> {
    let dev = get_device_blocking(ifname)?;
    Ok(dev
        .peers
        .iter()
        .map(|p| p.last_handshake_time)
        .filter(|d| !d.is_zero())
        .max())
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
    fn enoent_means_kernel_wireguard_missing() {
        assert!(matches!(
            classify_link_add_errno(libc::ENOENT),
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

    #[test]
    fn wg_fwmark_matches_51820() {
        assert_eq!(WG_FWMARK, 51820);
        assert_eq!(WG_FWMARK, 0xca6c);
    }
}
