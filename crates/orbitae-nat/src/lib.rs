//! Path selection per remote node (roadmap step 4).
//!
//! Pure logic: feed it what the registry says about other nodes and what the
//! kernel says about handshakes, get back the desired WireGuard peer set for
//! [`orbitae_wg::plan`].
//!
//! ```text
//!            no endpoint known
//!   ┌──────────────────────────────► Relayed ◄─────────────┐
//!   │                                  │ retry after backoff │ punch timed out /
//!   │                                  ▼                     │ direct went stale
//! (new) ──endpoint known──► Punching ──fresh handshake──► Direct
//! ```
//!
//! **Punching never costs traffic.** While punching, the remote's /32 stays on
//! the relay; the direct peer is configured with *no* allowed IPs and a
//! keepalive, which makes the kernel initiate handshakes from WireGuard's own
//! port (so the NAT mapping used is the real one). Only once a fresh handshake
//! proves the direct path does the /32 move over.
//!
//! **Relaying is routed** through a lighthouse's `wg0` (it decrypts and
//! re-encrypts). A lighthouse runs its table in [`PathTable::hub`] mode: every
//! node is a peer with its /32 and no endpoint opinion (nodes dial in and keep
//! the NAT mapping alive), so it can forward between any two nodes. A UDP-forwarding relay that keeps end-to-end encryption is a
//! later option; see the README.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, SocketAddr};

use ipnet::{IpNet, Ipv4Net};
use orbitae_wg::{Peer, PeerStats, PublicKey};

#[derive(Debug, Clone)]
pub struct Config {
    /// A handshake younger than this proves a path works.
    /// WireGuard re-handshakes every ~2 min under traffic; keepalive keeps it going.
    pub fresh_handshake_secs: u64,
    /// Give up a punch attempt after this long.
    pub punch_timeout_secs: u64,
    /// First retry delay after a failed punch; doubles up to `max_backoff_secs`.
    pub initial_backoff_secs: u64,
    pub max_backoff_secs: u64,
    pub keepalive_secs: u16,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fresh_handshake_secs: 180,
            punch_timeout_secs: 15,
            initial_backoff_secs: 60,
            max_backoff_secs: 30 * 60,
            keepalive_secs: 25,
        }
    }
}

/// What the registry knows about another node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub public_key: PublicKey,
    pub mesh_ip: Ipv4Addr,
    /// Candidates in preference order: lighthouse-observed public endpoint
    /// first, then self-announced ones (LAN, configured public address).
    pub endpoints: Vec<SocketAddr>,
    /// Lighthouses are always reached directly and can relay.
    pub is_lighthouse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathState {
    Punching {
        endpoint: SocketAddr,
        started: u64,
        failures: u32,
    },
    Direct {
        endpoint: SocketAddr,
    },
    Relayed {
        retry_at: u64,
        failures: u32,
    },
}

pub struct PathTable {
    cfg: Config,
    /// Our own WireGuard key (never a peer of ourselves).
    me: PublicKey,
    /// Mesh prefix, routed via the relay when nothing more specific matches.
    mesh: Ipv4Net,
    states: BTreeMap<PublicKey, PathState>,
    relay: Option<PublicKey>,
    /// Lighthouse: hold a direct /32 to every node, never use a relay.
    hub: bool,
    /// Endpoints punched per remote since its last direct path. A new top
    /// candidate that isn't in here is punched at once instead of waiting out
    /// the backoff (typical: a lighthouse observation arrives after the first
    /// punch used a guess).
    tried: BTreeMap<PublicKey, BTreeSet<SocketAddr>>,
}

impl PathTable {
    pub fn new(cfg: Config, me: PublicKey, mesh: Ipv4Net) -> Self {
        Self {
            cfg,
            me,
            mesh,
            states: BTreeMap::new(),
            relay: None,
            hub: false,
            tried: BTreeMap::new(),
        }
    }

    /// Table for a lighthouse (relay). The kernel must forward `wg0`→`wg0`.
    pub fn hub(cfg: Config, me: PublicKey, mesh: Ipv4Net) -> Self {
        Self {
            hub: true,
            ..Self::new(cfg, me, mesh)
        }
    }

    pub fn is_hub(&self) -> bool {
        self.hub
    }

    pub fn state(&self, key: &PublicKey) -> Option<&PathState> {
        self.states.get(key)
    }

    pub fn relay(&self) -> Option<PublicKey> {
        self.relay
    }

    fn fresh(&self, stats: &BTreeMap<PublicKey, PeerStats>, key: &PublicKey) -> bool {
        stats
            .get(key)
            .and_then(|s| s.handshake_age_secs)
            .is_some_and(|age| age < self.cfg.fresh_handshake_secs)
    }

    fn backoff(&self, failures: u32) -> u64 {
        self.cfg
            .initial_backoff_secs
            .saturating_mul(1u64 << failures.min(16))
            .min(self.cfg.max_backoff_secs)
    }

    /// Advance every path one step and return the desired peer set.
    pub fn tick(
        &mut self,
        now: u64,
        remotes: &[Remote],
        stats: &BTreeMap<PublicKey, PeerStats>,
    ) -> Vec<Peer> {
        let remotes: Vec<&Remote> = remotes.iter().filter(|r| r.public_key != self.me).collect();
        if self.hub {
            return self.desired_hub(&remotes);
        }
        self.pick_relay(&remotes, stats);

        let known: BTreeSet<PublicKey> = remotes.iter().map(|r| r.public_key).collect();
        self.states.retain(|k, _| known.contains(k));
        self.tried.retain(|k, _| known.contains(k));

        for r in remotes.iter().filter(|r| !r.is_lighthouse) {
            let next = self.punch_new_candidate(now, r, self.step(now, r, stats));
            match &next {
                PathState::Punching { endpoint, .. } => {
                    self.tried
                        .entry(r.public_key)
                        .or_default()
                        .insert(*endpoint);
                }
                PathState::Direct { .. } => {
                    self.tried.remove(&r.public_key);
                }
                PathState::Relayed { .. } => {}
            }
            if self.states.get(&r.public_key) != Some(&next) {
                tracing::debug!(peer = %r.mesh_ip, ?next, "path change");
            }
            self.states.insert(r.public_key, next);
        }

        self.desired(&remotes)
    }

    /// Keep the current relay while it's healthy (avoids flapping); otherwise
    /// take the lighthouse with the freshest handshake, then the lowest key.
    fn pick_relay(&mut self, remotes: &[&Remote], stats: &BTreeMap<PublicKey, PeerStats>) {
        let lighthouses: Vec<&&Remote> = remotes.iter().filter(|r| r.is_lighthouse).collect();
        if let Some(cur) = self.relay
            && lighthouses.iter().any(|r| r.public_key == cur)
            && self.fresh(stats, &cur)
        {
            return;
        }
        self.relay = lighthouses
            .iter()
            .min_by_key(|r| {
                let age = stats
                    .get(&r.public_key)
                    .and_then(|s| s.handshake_age_secs)
                    .unwrap_or(u64::MAX);
                (age, r.public_key)
            })
            .map(|r| r.public_key);
    }

    /// Not direct, and the best candidate has never been tried: try it now.
    fn punch_new_candidate(&self, now: u64, r: &Remote, next: PathState) -> PathState {
        let Some(top) = r.endpoints.first().copied() else {
            return next;
        };
        let untried = !self
            .tried
            .get(&r.public_key)
            .is_some_and(|t| t.contains(&top));
        match next {
            PathState::Punching {
                endpoint, failures, ..
            } if endpoint != top && untried => PathState::Punching {
                endpoint: top,
                started: now,
                failures,
            },
            PathState::Relayed { failures, .. } if untried => PathState::Punching {
                endpoint: top,
                started: now,
                failures,
            },
            other => other,
        }
    }

    fn step(&self, now: u64, r: &Remote, stats: &BTreeMap<PublicKey, PeerStats>) -> PathState {
        let fresh = self.fresh(stats, &r.public_key);
        let first_endpoint = r.endpoints.first().copied();
        let relayed = |failures: u32| PathState::Relayed {
            retry_at: now + self.backoff(failures),
            failures,
        };

        match self.states.get(&r.public_key).cloned() {
            None => match first_endpoint {
                Some(endpoint) => PathState::Punching {
                    endpoint,
                    started: now,
                    failures: 0,
                },
                None => PathState::Relayed {
                    retry_at: now,
                    failures: 0,
                },
            },
            Some(PathState::Punching {
                endpoint,
                started,
                failures,
            }) => {
                if fresh {
                    PathState::Direct { endpoint }
                } else if now.saturating_sub(started) >= self.cfg.punch_timeout_secs {
                    relayed(failures)
                } else {
                    PathState::Punching {
                        endpoint,
                        started,
                        failures,
                    }
                }
            }
            Some(PathState::Direct { endpoint }) => {
                if fresh {
                    // The kernel follows roaming on its own; track the newest candidate.
                    PathState::Direct {
                        endpoint: first_endpoint.unwrap_or(endpoint),
                    }
                } else {
                    relayed(0)
                }
            }
            Some(PathState::Relayed { retry_at, failures }) => {
                if now < retry_at {
                    return PathState::Relayed { retry_at, failures };
                }
                match first_endpoint {
                    // Rotate through candidates: attempt n uses candidate n (mod len);
                    // attempt 0 was the first punch, which used candidate 0.
                    Some(_) => {
                        let attempt = failures + 1;
                        let endpoint = r.endpoints[attempt as usize % r.endpoints.len()];
                        PathState::Punching {
                            endpoint,
                            started: now,
                            failures: attempt,
                        }
                    }
                    None => relayed(failures),
                }
            }
        }
    }

    fn desired_hub(&self, remotes: &[&Remote]) -> Vec<Peer> {
        let host = |ip: Ipv4Addr| IpNet::V4(Ipv4Net::new(ip, 32).expect("/32"));
        remotes
            .iter()
            .map(|r| {
                if r.is_lighthouse {
                    // Lighthouses have public endpoints: dial each other.
                    Peer {
                        public_key: r.public_key,
                        endpoint: r.endpoints.first().copied(),
                        allowed_ips: BTreeSet::from([host(r.mesh_ip)]),
                        keepalive: Some(self.cfg.keepalive_secs),
                    }
                } else {
                    // Nodes dial us (they may be behind NAT); the kernel learns
                    // and follows their endpoint from authenticated handshakes.
                    Peer {
                        public_key: r.public_key,
                        endpoint: None,
                        allowed_ips: BTreeSet::from([host(r.mesh_ip)]),
                        keepalive: None,
                    }
                }
            })
            .collect()
    }

    fn desired(&self, remotes: &[&Remote]) -> Vec<Peer> {
        let host = |ip: Ipv4Addr| IpNet::V4(Ipv4Net::new(ip, 32).expect("/32"));
        let mut relayed_ips = BTreeSet::new();
        let mut out = Vec::new();

        for r in remotes.iter().filter(|r| !r.is_lighthouse) {
            let (endpoint, allowed) = match self.states.get(&r.public_key) {
                // Proven path: no endpoint opinion, so the kernel can follow
                // the peer when its NAT mapping changes (roaming).
                Some(PathState::Direct { .. }) => (None, BTreeSet::from([host(r.mesh_ip)])),
                Some(PathState::Punching { endpoint, .. }) => {
                    relayed_ips.insert(host(r.mesh_ip));
                    (Some(*endpoint), BTreeSet::new())
                }
                Some(PathState::Relayed { .. }) | None => {
                    relayed_ips.insert(host(r.mesh_ip));
                    (None, BTreeSet::new())
                }
            };
            // Relayed peers with no endpoint are still listed: they may punch
            // *us*, and an unknown key's handshake would be dropped.
            let direct_or_punching = matches!(
                self.states.get(&r.public_key),
                Some(PathState::Direct { .. } | PathState::Punching { .. })
            );
            out.push(Peer {
                public_key: r.public_key,
                endpoint,
                allowed_ips: allowed,
                keepalive: direct_or_punching.then_some(self.cfg.keepalive_secs),
            });
        }

        for r in remotes.iter().filter(|r| r.is_lighthouse) {
            let mut allowed = BTreeSet::from([host(r.mesh_ip)]);
            if Some(r.public_key) == self.relay {
                // Explicit /32s for relayed nodes, plus the mesh prefix as a
                // catch-all for nodes we don't know about yet.
                allowed.extend(relayed_ips.iter().copied());
                allowed.insert(IpNet::V4(self.mesh));
            }
            out.push(Peer {
                public_key: r.public_key,
                endpoint: r.endpoints.first().copied(),
                allowed_ips: allowed,
                keepalive: Some(self.cfg.keepalive_secs),
            });
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: PublicKey = [0; 32];
    const LH1: PublicKey = [1; 32];
    const LH2: PublicKey = [2; 32];
    const HOME: PublicKey = [9; 32];

    fn remotes(home_endpoints: &[&str]) -> Vec<Remote> {
        vec![
            Remote {
                public_key: LH1,
                mesh_ip: Ipv4Addr::new(10, 100, 0, 1),
                endpoints: vec!["203.0.113.1:51820".parse().unwrap()],
                is_lighthouse: true,
            },
            Remote {
                public_key: LH2,
                mesh_ip: Ipv4Addr::new(10, 100, 0, 2),
                endpoints: vec!["203.0.113.2:51820".parse().unwrap()],
                is_lighthouse: true,
            },
            Remote {
                public_key: HOME,
                mesh_ip: Ipv4Addr::new(10, 100, 0, 9),
                endpoints: home_endpoints.iter().map(|e| e.parse().unwrap()).collect(),
                is_lighthouse: false,
            },
        ]
    }

    fn stats(fresh: &[PublicKey]) -> BTreeMap<PublicKey, PeerStats> {
        fresh
            .iter()
            .map(|k| {
                (
                    *k,
                    PeerStats {
                        handshake_age_secs: Some(5),
                        observed_endpoint: None,
                    },
                )
            })
            .collect()
    }

    fn table() -> PathTable {
        PathTable::new(Config::default(), ME, "10.100.0.0/16".parse().unwrap())
    }

    fn peer(peers: &[Peer], key: PublicKey) -> &Peer {
        peers.iter().find(|p| p.public_key == key).unwrap()
    }

    fn home_ip() -> IpNet {
        "10.100.0.9/32".parse().unwrap()
    }

    #[test]
    fn punch_keeps_traffic_on_relay_until_handshake() {
        let mut t = table();
        let r = remotes(&["198.51.100.9:40000"]);

        let peers = t.tick(0, &r, &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Punching { .. })));
        assert!(
            peer(&peers, HOME).allowed_ips.is_empty(),
            "no traffic on the unproven path"
        );
        assert!(
            peer(&peers, LH1).allowed_ips.contains(&home_ip()),
            "traffic stays on the relay"
        );
        assert_eq!(
            peer(&peers, HOME).keepalive,
            Some(25),
            "keepalive drives the handshake"
        );

        let peers = t.tick(5, &r, &stats(&[LH1, HOME]));
        assert!(matches!(t.state(&HOME), Some(PathState::Direct { .. })));
        assert!(peer(&peers, HOME).allowed_ips.contains(&home_ip()));
        assert!(!peer(&peers, LH1).allowed_ips.contains(&home_ip()));
        orbitae_wg::plan(&[], &peers).expect("never the same prefix on two peers");
    }

    #[test]
    fn failed_punch_falls_back_and_retries_with_backoff() {
        let mut t = table();
        let r = remotes(&["198.51.100.9:40000", "192.168.1.9:51820"]);
        t.tick(0, &r, &stats(&[LH1]));
        t.tick(16, &r, &stats(&[LH1]));
        assert_eq!(
            t.state(&HOME),
            Some(&PathState::Relayed {
                retry_at: 16 + 60,
                failures: 0
            })
        );

        // Too early: stays relayed.
        t.tick(30, &r, &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Relayed { .. })));

        // Retry uses the next candidate endpoint.
        t.tick(76, &r, &stats(&[LH1]));
        assert_eq!(
            t.state(&HOME),
            Some(&PathState::Punching {
                endpoint: "192.168.1.9:51820".parse().unwrap(),
                started: 76,
                failures: 1
            })
        );
        t.tick(92, &r, &stats(&[LH1]));
        assert_eq!(
            t.state(&HOME),
            Some(&PathState::Relayed {
                retry_at: 92 + 120,
                failures: 1
            })
        );
    }

    #[test]
    fn node_without_endpoints_is_relayed_but_still_a_peer() {
        let mut t = table();
        let peers = t.tick(0, &remotes(&[]), &stats(&[LH1]));
        let home = peer(&peers, HOME);
        assert!(home.endpoint.is_none() && home.allowed_ips.is_empty());
        assert!(peer(&peers, LH1).allowed_ips.contains(&home_ip()));
    }

    #[test]
    fn stale_direct_path_falls_back_to_relay() {
        let mut t = table();
        let r = remotes(&["198.51.100.9:40000"]);
        t.tick(0, &r, &stats(&[LH1]));
        t.tick(1, &r, &stats(&[LH1, HOME]));
        assert!(matches!(t.state(&HOME), Some(PathState::Direct { .. })));
        // Stale: traffic goes back to the relay at once. The path is
        // re-punched one time straight away (the NAT mapping may simply have
        // been renewed); punching never carries traffic.
        let peers = t.tick(500, &r, &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Punching { .. })));
        assert!(peer(&peers, LH1).allowed_ips.contains(&home_ip()));
        assert!(peer(&peers, HOME).allowed_ips.is_empty());
        // That fails too: relayed, with backoff.
        t.tick(516, &r, &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Relayed { .. })));
    }

    #[test]
    fn relay_is_sticky_then_fails_over() {
        let mut t = table();
        let r = remotes(&[]);
        t.tick(0, &r, &stats(&[LH1, LH2]));
        assert_eq!(t.relay(), Some(LH1));
        // LH2 is fresher now, but LH1 is still healthy: keep it.
        let mut s = stats(&[LH1, LH2]);
        s.get_mut(&LH2).unwrap().handshake_age_secs = Some(1);
        t.tick(1, &r, &s);
        assert_eq!(t.relay(), Some(LH1));
        // LH1 goes stale: fail over, and the catch-all moves with it.
        let peers = t.tick(2, &r, &stats(&[LH2]));
        assert_eq!(t.relay(), Some(LH2));
        assert!(
            peer(&peers, LH2)
                .allowed_ips
                .contains(&"10.100.0.0/16".parse().unwrap())
        );
        assert!(
            !peer(&peers, LH1)
                .allowed_ips
                .contains(&"10.100.0.0/16".parse().unwrap())
        );
    }

    #[test]
    fn hub_peers_every_node_on_its_host_route() {
        let mut t = PathTable::hub(Config::default(), LH1, "10.100.0.0/16".parse().unwrap());
        let peers = t.tick(0, &remotes(&["198.51.100.9:40000"]), &stats(&[]));
        assert_eq!(peers.len(), 2, "never ourselves");
        let home = peer(&peers, HOME);
        assert_eq!(home.allowed_ips, BTreeSet::from([home_ip()]));
        assert_eq!(home.endpoint, None, "nodes dial in; the kernel roams");
        let lh2 = peer(&peers, LH2);
        assert_eq!(lh2.allowed_ips.len(), 1, "no mesh catch-all on a hub");
        assert!(lh2.endpoint.is_some());
        assert_eq!(t.relay(), None);
        orbitae_wg::plan(&[], &peers).expect("never the same prefix on two peers");
    }

    #[test]
    fn new_top_candidate_is_punched_at_once() {
        let mut t = table();
        // First guess: HTTP source IP + announced port (wrong under port-rewriting NAT).
        let guess = "198.51.100.9:51830";
        t.tick(0, &remotes(&[guess]), &stats(&[LH1]));
        t.tick(16, &remotes(&[guess]), &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Relayed { .. })));

        // A lighthouse observation shows up: the real mapping, ranked first.
        let real = "198.51.100.9:61001";
        t.tick(17, &remotes(&[real, guess]), &stats(&[LH1]));
        assert_eq!(
            t.state(&HOME),
            Some(&PathState::Punching {
                endpoint: real.parse().unwrap(),
                started: 17,
                failures: 0
            }),
            "no 60s backoff for a candidate we never tried"
        );

        // It fails too: back to relayed, and the same candidate is not
        // re-punched until the backoff expires.
        t.tick(33, &remotes(&[real, guess]), &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Relayed { .. })));
        t.tick(34, &remotes(&[real, guess]), &stats(&[LH1]));
        assert!(matches!(t.state(&HOME), Some(PathState::Relayed { .. })));
    }

    #[test]
    fn better_candidate_replaces_an_ongoing_punch() {
        let mut t = table();
        t.tick(0, &remotes(&["198.51.100.9:51830"]), &stats(&[LH1]));
        let real = "198.51.100.9:61001";
        t.tick(3, &remotes(&[real, "198.51.100.9:51830"]), &stats(&[LH1]));
        assert_eq!(
            t.state(&HOME),
            Some(&PathState::Punching {
                endpoint: real.parse().unwrap(),
                started: 3,
                failures: 0
            })
        );
    }
}
