//! Declarative control of `wg0` (roadmap step 3).
//!
//! The agent computes a *desired* peer set; [`plan`] turns the difference with
//! the kernel's *current* peers into ordered steps, and a [`Backend`] applies
//! them. Planning is pure and tested on any OS; only [`linux::KernelBackend`]
//! touches netlink.
//!
//! Invariant: **the same prefix is never claimed by two peers at once.**
//! Kernel WireGuard routes by longest prefix, so `10.100.0.0/16` on one peer and
//! `10.100.0.3/32` on another is fine. But claiming an *identical* prefix
//! silently moves it to whichever peer claimed it last, so path switches
//! (direct ↔ relayed) are ordered: first shrink the peers losing prefixes, then
//! remove peers, then grow the peers gaining prefixes. Between steps a moving
//! prefix falls back to a shorter match (or is dropped), never to a wrong peer.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use ipnet::IpNet;

#[cfg(target_os = "linux")]
pub mod linux;

pub type PublicKey = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub public_key: PublicKey,
    /// `Some`: send to this address. `None`: **no opinion**: keep whatever the
    /// kernel has. Kernel WireGuard updates a peer's endpoint by itself when the
    /// peer roams (authenticated packet from a new address), and it has no way
    /// to clear an endpoint, so "None" must not mean "unset".
    pub endpoint: Option<SocketAddr>,
    pub allowed_ips: BTreeSet<IpNet>,
    /// Seconds; set for peers behind NAT (keeps the mapping open).
    /// `None` = disabled (written to the kernel as 0).
    pub keepalive: Option<u16>,
}

impl Peer {
    /// Does the kernel's `current` state already satisfy `self` (the desired state)?
    pub fn satisfied_by(&self, current: &Peer) -> bool {
        self.public_key == current.public_key
            && self.allowed_ips == current.allowed_ips
            && self.keepalive == current.keepalive
            && (self.endpoint.is_none() || self.endpoint == current.endpoint)
    }
}

/// Runtime state the kernel reports; ignored when diffing configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Seconds since the last handshake, if any.
    pub handshake_age_secs: Option<u64>,
    /// The endpoint the kernel learned from the latest authenticated packet.
    /// On a lighthouse this is the peer's real public (NAT-mapped) address.
    pub observed_endpoint: Option<SocketAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Set a peer's full configuration (endpoint, keepalive, allowed IPs replaced).
    Upsert(Peer),
    Remove(PublicKey),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PlanError {
    #[error("prefix {net} claimed by two desired peers")]
    Overlap { net: IpNet },
    #[error("duplicate peer key in desired state")]
    DuplicatePeer,
}

#[derive(Debug, thiserror::Error)]
pub enum BackendError {
    #[error("wireguard: {0}")]
    Wireguard(String),
}

/// Something that can read and write a WireGuard interface.
pub trait Backend {
    fn peers(&self) -> Result<Vec<(Peer, PeerStats)>, BackendError>;
    /// Apply steps **in order**.
    fn apply(&mut self, steps: &[Step]) -> Result<(), BackendError>;
}

/// Order the changes from `current` to `desired` so the invariant holds after every step.
pub fn plan(current: &[Peer], desired: &[Peer]) -> Result<Vec<Step>, PlanError> {
    let mut want: BTreeMap<PublicKey, &Peer> = BTreeMap::new();
    let mut owner: BTreeMap<IpNet, PublicKey> = BTreeMap::new();
    for p in desired {
        if want.insert(p.public_key, p).is_some() {
            return Err(PlanError::DuplicatePeer);
        }
        for net in &p.allowed_ips {
            if owner.insert(*net, p.public_key).is_some() {
                return Err(PlanError::Overlap { net: *net });
            }
        }
    }
    let have: BTreeMap<PublicKey, &Peer> = current.iter().map(|p| (p.public_key, p)).collect();

    let mut shrink = Vec::new();
    let mut remove = Vec::new();
    let mut grow = Vec::new();

    for (key, cur) in &have {
        match want.get(key) {
            None => remove.push(Step::Remove(*key)),
            Some(des) if !des.satisfied_by(cur) => {
                // Losing addresses → first a pass with only what it keeps,
                // then (if it also gains something) the final configuration.
                let kept: BTreeSet<IpNet> = cur
                    .allowed_ips
                    .intersection(&des.allowed_ips)
                    .copied()
                    .collect();
                let shrunk = Peer {
                    allowed_ips: kept,
                    ..(*des).clone()
                };
                let shrinks = shrunk.allowed_ips != cur.allowed_ips;
                let shrunk_is_final = shrunk == **des;
                if shrinks {
                    shrink.push(Step::Upsert(shrunk));
                }
                if !(shrinks && shrunk_is_final) {
                    grow.push(Step::Upsert((*des).clone()));
                }
            }
            Some(_) => {}
        }
    }
    for (key, des) in &want {
        if !have.contains_key(key) {
            grow.push(Step::Upsert((*des).clone()));
        }
    }

    Ok(shrink.into_iter().chain(remove).chain(grow).collect())
}

/// In-memory backend that enforces the invariant after every step.
/// For tests and for running the agent's control loop off Linux.
#[derive(Debug, Default)]
pub struct FakeBackend {
    pub peers: BTreeMap<PublicKey, Peer>,
    pub stats: BTreeMap<PublicKey, PeerStats>,
    /// Every intermediate state, for assertions.
    pub history: Vec<Vec<Peer>>,
}

impl FakeBackend {
    fn overlap(&self) -> Option<IpNet> {
        let all: Vec<(&PublicKey, &IpNet)> = self
            .peers
            .values()
            .flat_map(|p| p.allowed_ips.iter().map(move |n| (&p.public_key, n)))
            .collect();
        for (i, (ka, a)) in all.iter().enumerate() {
            for (kb, b) in &all[i + 1..] {
                if ka != kb && a == b {
                    return Some(**a);
                }
            }
        }
        None
    }
}

impl Backend for FakeBackend {
    fn peers(&self) -> Result<Vec<(Peer, PeerStats)>, BackendError> {
        Ok(self
            .peers
            .values()
            .map(|p| {
                (
                    p.clone(),
                    self.stats.get(&p.public_key).cloned().unwrap_or_default(),
                )
            })
            .collect())
    }

    fn apply(&mut self, steps: &[Step]) -> Result<(), BackendError> {
        for step in steps {
            match step {
                Step::Upsert(p) => {
                    // Mirror the kernel: no endpoint in the update keeps the old one.
                    let old = self.peers.get(&p.public_key).and_then(|o| o.endpoint);
                    let mut p = p.clone();
                    p.endpoint = p.endpoint.or(old);
                    self.peers.insert(p.public_key, p);
                }
                Step::Remove(k) => {
                    self.peers.remove(k);
                }
            }
            if let Some(net) = self.overlap() {
                return Err(BackendError::Wireguard(format!(
                    "{net} claimed by two peers mid-plan"
                )));
            }
            self.history.push(self.peers.values().cloned().collect());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(k: u8, nets: &[&str]) -> Peer {
        Peer {
            public_key: [k; 32],
            endpoint: None,
            allowed_ips: nets.iter().map(|n| n.parse().unwrap()).collect(),
            keepalive: None,
        }
    }

    fn converge(backend: &mut FakeBackend, desired: &[Peer]) -> Vec<Step> {
        let current: Vec<Peer> = backend
            .peers()
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        let steps = plan(&current, desired).unwrap();
        backend.apply(&steps).unwrap();
        let got: Vec<Peer> = backend
            .peers()
            .unwrap()
            .into_iter()
            .map(|(p, _)| p)
            .collect();
        assert_eq!(got.len(), desired.len());
        for want in desired {
            let have = got
                .iter()
                .find(|p| p.public_key == want.public_key)
                .expect("peer present");
            assert!(
                want.satisfied_by(have),
                "{have:?} does not satisfy {want:?}"
            );
        }
        steps
    }

    #[test]
    fn no_op_when_converged() {
        let mut b = FakeBackend::default();
        let desired = [peer(1, &["10.100.0.1/32"])];
        converge(&mut b, &desired);
        assert!(converge(&mut b, &desired).is_empty());
    }

    #[test]
    fn switch_to_relay_never_double_claims() {
        // Direct: node 3's /32 on its own peer. Relayed: on the lighthouse (1).
        let mut b = FakeBackend::default();
        converge(
            &mut b,
            &[peer(1, &["10.100.0.1/32"]), peer(3, &["10.100.0.3/32"])],
        );
        converge(
            &mut b,
            &[peer(1, &["10.100.0.1/32", "10.100.0.3/32"]), peer(3, &[])],
        );
        // …and back to direct.
        converge(
            &mut b,
            &[peer(1, &["10.100.0.1/32"]), peer(3, &["10.100.0.3/32"])],
        );
    }

    #[test]
    fn relay_catch_all_moves_to_new_hub() {
        let mut b = FakeBackend::default();
        converge(&mut b, &[peer(1, &["10.100.0.0/16"]), peer(2, &[])]);
        converge(&mut b, &[peer(1, &[]), peer(2, &["10.100.0.0/16"])]);
    }

    #[test]
    fn removal_and_addition() {
        let mut b = FakeBackend::default();
        converge(
            &mut b,
            &[peer(1, &["10.100.0.1/32"]), peer(2, &["10.100.0.2/32"])],
        );
        let steps = converge(
            &mut b,
            &[peer(1, &["10.100.0.1/32"]), peer(4, &["10.100.0.2/32"])],
        );
        assert_eq!(steps.first(), Some(&Step::Remove([2; 32])));
    }

    #[test]
    fn several_peers_change_at_once() {
        // One peer only shrinks, another only changes its endpoint: both must converge.
        let mut b = FakeBackend::default();
        converge(
            &mut b,
            &[
                peer(1, &["10.100.0.1/32", "10.100.0.9/32"]),
                peer(2, &["10.100.0.2/32"]),
            ],
        );
        let mut moved = peer(2, &["10.100.0.2/32"]);
        moved.endpoint = Some("198.51.100.4:51820".parse().unwrap());
        converge(&mut b, &[peer(1, &["10.100.0.1/32"]), moved]);
    }

    #[test]
    fn roamed_endpoint_is_left_alone() {
        let mut b = FakeBackend::default();
        converge(&mut b, &[peer(1, &["10.100.0.1/32"])]);
        // The kernel learned a new endpoint from the peer roaming.
        b.peers.get_mut(&[1; 32]).unwrap().endpoint = Some("198.51.100.7:1234".parse().unwrap());
        // Desired state has no opinion on the endpoint: nothing to do.
        assert!(converge(&mut b, &[peer(1, &["10.100.0.1/32"])]).is_empty());
    }

    #[test]
    fn same_prefix_on_two_peers_is_rejected() {
        let err = plan(
            &[],
            &[peer(1, &["10.100.0.5/32"]), peer(2, &["10.100.0.5/32"])],
        )
        .unwrap_err();
        assert!(matches!(err, PlanError::Overlap { .. }));
    }

    #[test]
    fn nested_prefixes_are_allowed() {
        // Longest-prefix match: a catch-all on the hub plus a direct /32 elsewhere.
        let mut b = FakeBackend::default();
        converge(
            &mut b,
            &[peer(1, &["10.100.0.0/16"]), peer(2, &["10.100.0.5/32"])],
        );
    }
}
