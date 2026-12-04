//! Kernel WireGuard over netlink (Linux only).
//!
//! Needs `CAP_NET_ADMIN` (systemd: `AmbientCapabilities=CAP_NET_ADMIN`).
//! Calls are blocking: from async code, run them in `spawn_blocking`.

use std::collections::BTreeSet;
use std::time::SystemTime;

use defguard_wireguard_rs::key::Key;
use defguard_wireguard_rs::net::IpAddrMask;
use defguard_wireguard_rs::peer::Peer as WgPeer;
use defguard_wireguard_rs::{InterfaceConfiguration, Kernel, WGApi, WireguardInterfaceApi};
use ipnet::IpNet;

use crate::{Backend, BackendError, Peer, PeerStats, Step};

pub struct KernelBackend {
    api: WGApi<Kernel>,
}

fn err(e: impl std::fmt::Display) -> BackendError {
    BackendError::Wireguard(e.to_string())
}

impl KernelBackend {
    /// Create (if needed) and configure the interface: key, port, address, MTU.
    /// Peers are managed separately through [`Backend::apply`].
    pub fn up(
        ifname: &str,
        private_key: [u8; 32],
        listen_port: u16,
        address: IpNet,
        mtu: Option<u32>,
    ) -> Result<Self, BackendError> {
        let mut api = WGApi::<Kernel>::new(ifname).map_err(err)?;
        // Creating an existing interface fails; that's fine on restart.
        if let Err(e) = api.create_interface() {
            tracing::debug!(error = %e, "create_interface (may already exist)");
        }
        let config = InterfaceConfiguration {
            name: ifname.to_owned(),
            prvkey: Key::new(private_key).to_string(),
            addresses: vec![IpAddrMask::new(address.addr(), address.prefix_len())],
            port: listen_port,
            peers: Vec::new(),
            mtu,
            fwmark: None,
        };
        api.configure_interface(&config).map_err(err)?;
        Ok(Self { api })
    }

    /// Delete the interface. For tests and explicit teardown only: the agent
    /// deliberately leaves `wg0` up across restarts, so traffic keeps flowing
    /// while it restarts. (defguard's `remove_interface` also rewrites DNS
    /// config, which orbitae never touches, hence plain `ip link del`.)
    pub fn down(self, ifname: &str) -> Result<(), BackendError> {
        let status = std::process::Command::new("ip")
            .args(["link", "del", ifname])
            .status()
            .map_err(err)?;
        if status.success() {
            Ok(())
        } else {
            Err(err(format!("ip link del {ifname}: {status}")))
        }
    }
}

fn to_wg(p: &Peer) -> WgPeer {
    let mut w = WgPeer::new(Key::new(p.public_key));
    w.endpoint = p.endpoint;
    // 0 disables keepalive; `None` would mean "leave unchanged" to netlink.
    w.persistent_keepalive_interval = Some(p.keepalive.unwrap_or(0));
    // `endpoint: None` is left out of the update, keeping the kernel's value.
    w.allowed_ips = p
        .allowed_ips
        .iter()
        .map(|n| IpAddrMask::new(n.addr(), n.prefix_len()))
        .collect();
    w
}

fn from_wg(w: &WgPeer) -> (Peer, PeerStats) {
    let allowed_ips: BTreeSet<IpNet> = w
        .allowed_ips
        .iter()
        .filter_map(|m| IpNet::new(m.address, m.cidr).ok())
        .collect();
    let peer = Peer {
        public_key: w.public_key.as_array(),
        endpoint: w.endpoint,
        allowed_ips,
        keepalive: w.persistent_keepalive_interval.filter(|&k| k != 0),
    };
    let stats = PeerStats {
        handshake_age_secs: w
            .last_handshake
            .filter(|t| *t != SystemTime::UNIX_EPOCH)
            .and_then(|t| t.elapsed().ok())
            .map(|d| d.as_secs()),
        observed_endpoint: w.endpoint,
    };
    (peer, stats)
}

impl Backend for KernelBackend {
    fn peers(&self) -> Result<Vec<(Peer, PeerStats)>, BackendError> {
        let host = self.api.read_interface_data().map_err(err)?;
        Ok(host.peers.values().map(from_wg).collect())
    }

    fn apply(&mut self, steps: &[Step]) -> Result<(), BackendError> {
        for step in steps {
            match step {
                Step::Upsert(p) => self.api.configure_peer(&to_wg(p)).map_err(err)?,
                Step::Remove(k) => self.api.remove_peer(&Key::new(*k)).map_err(err)?,
            }
        }
        Ok(())
    }
}
