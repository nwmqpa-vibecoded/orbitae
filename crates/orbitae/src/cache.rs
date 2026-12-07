//! The last table the lighthouses served, kept on disk: a node that reboots
//! while no lighthouse answers rejoins the mesh with the peers it knew.
//!
//! Records are stored signed and verified again when read, as of the moment
//! they were saved (their announcement TTL has typically passed by then), but
//! never past their certificate's expiry. The agent keeps them until a
//! lighthouse answers again, as it does with the peers it holds in memory.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use orbitae_core::{ObservationSet, Registry};
use serde::{Deserialize, Serialize};

use crate::api::{
    PeerRecord, PeersResponse, decode_observation, decode_record, encode_observation, encode_record,
};

#[derive(Serialize, Deserialize)]
struct Cache {
    saved_at: i64,
    table: PeersResponse,
}

#[derive(Default)]
pub struct Table {
    pub registry: Registry,
    /// Node name → address a lighthouse saw its announcement come from.
    pub observed: HashMap<String, IpAddr>,
    pub seen: ObservationSet,
}

/// What `save` would write, minus the time: compare to skip needless writes.
pub fn encode(
    registry: &Registry,
    observed: &HashMap<String, IpAddr>,
    seen: &ObservationSet,
) -> PeersResponse {
    let mut peers: Vec<PeerRecord> = registry
        .iter()
        .map(|e| PeerRecord {
            record: encode_record(&e.signed),
            observed_ip: observed.get(&e.announcement.node).copied(),
        })
        .collect();
    peers.sort_by(|a, b| a.record.cmp(&b.record));
    let mut observations: Vec<String> = seen.signed().map(encode_observation).collect();
    observations.sort();
    PeersResponse {
        peers,
        observations,
    }
}

pub fn save(path: &Path, table: PeersResponse, now: i64) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(&Cache {
        saved_at: now,
        table,
    })?;
    crate::state::write_atomic(path, &bytes)
}

/// The saved table, if any. Anything that no longer verifies is left out; an
/// unreadable file is only worth a warning.
pub fn load(path: &Path, ca_pem: &str, now: i64) -> Option<Table> {
    let bytes = std::fs::read(path).ok()?;
    let cache: Cache = match serde_json::from_slice(&bytes) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "ignoring the peer cache");
            return None;
        }
    };
    let mut out = Table::default();
    for p in cache.table.peers {
        let Ok(rec) = decode_record(&p.record) else {
            continue;
        };
        let Ok((cert, ann)) = rec.verify(ca_pem, cache.saved_at) else {
            continue;
        };
        if cert.not_after_unix <= now {
            continue;
        }
        if out.registry.merge(rec, ca_pem, cache.saved_at).is_ok()
            && out.registry.get(&ann.node).is_some()
            && let Some(ip) = p.observed_ip
        {
            out.observed.insert(ann.node, ip);
        }
    }
    for o in cache.table.observations {
        if let Ok(rec) = decode_observation(&o) {
            // Expired or invalid ones are simply not kept.
            let _ = out.seen.merge(rec, ca_pem, cache.saved_at);
        }
    }
    (!out.registry.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use orbitae_core::{
        Announcement, Authority, IssueRequest, NodeCert, NodeKeys, Role, SignedAnnouncement,
    };

    use super::*;

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    fn node(ca: &Authority, name: &str, issued_at: i64) -> (SignedAnnouncement, NodeCert) {
        let keys = NodeKeys::generate();
        let pem = ca
            .issue(&IssueRequest {
                csr_pem: keys.csr_pem(name).unwrap(),
                name: name.into(),
                mesh_ip: "10.100.0.7".parse().unwrap(),
                roles: vec![Role::Worker],
                validity: time::Duration::days(30),
            })
            .unwrap();
        let cert = NodeCert::verify_pem(&pem, ca.cert_pem(), now()).unwrap();
        let ann = Announcement {
            node: name.into(),
            seq: 1,
            issued_at,
            ttl_secs: 300,
            wg_pubkey: keys.wg_public(),
            wg_port: 51830,
            endpoints: vec!["192.0.2.1:51830".parse().unwrap()],
        };
        (SignedAnnouncement::sign(&keys, &cert, &ann).unwrap(), cert)
    }

    #[test]
    fn peers_survive_a_restart_past_their_ttl_but_not_past_their_certificate() {
        let ca = Authority::generate("test CA", "mesh").unwrap();
        let t0 = now();
        let (rec, cert) = node(&ca, "worker-1", t0);
        let mut registry = Registry::new();
        registry.merge(rec, ca.cert_pem(), t0).unwrap();
        let observed = HashMap::from([("worker-1".to_owned(), "198.51.100.4".parse().unwrap())]);

        let dir = std::env::temp_dir().join(format!("orbitae-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peers.json");
        let table = encode(&registry, &observed, &ObservationSet::default());
        save(&path, table, t0).unwrap();

        // An hour later the announcement has long expired: still restored.
        let back = load(&path, ca.cert_pem(), t0 + 3600).expect("restored");
        assert_eq!(back.registry.len(), 1);
        assert_eq!(back.observed, observed);
        // Not once the certificate has.
        assert!(load(&path, ca.cert_pem(), cert.not_after_unix + 1).is_none());
        // Nor under another mesh CA.
        let other = Authority::generate("other CA", "mesh").unwrap();
        assert!(load(&path, other.cert_pem(), t0).is_none());
        // A damaged file is ignored.
        std::fs::write(&path, b"not json").unwrap();
        assert!(load(&path, ca.cert_pem(), t0).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
