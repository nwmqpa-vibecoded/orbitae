//! Roadmap step 1: enrol → certificate → signed announcement → registry.

use std::net::Ipv4Addr;

use orbitae_core::cert::Role;
use orbitae_core::registry::Outcome;
use orbitae_core::{
    Announcement, Authority, IssueRequest, NodeCert, NodeKeys, Registry, SignedAnnouncement,
};
use time::Duration;

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

struct Node {
    keys: NodeKeys,
    cert: NodeCert,
}

fn enrol(ca: &Authority, name: &str, ip: [u8; 4], roles: Vec<Role>) -> Node {
    let keys = NodeKeys::generate();
    let pem = ca
        .issue(&IssueRequest {
            csr_pem: keys.csr_pem(name).unwrap(),
            name: name.into(),
            mesh_ip: Ipv4Addr::from(ip),
            roles,
            validity: Duration::days(30),
        })
        .unwrap();
    let cert = NodeCert::verify_pem(&pem, ca.cert_pem(), now()).unwrap();
    Node { keys, cert }
}

fn announce(node: &Node, seq: u64, ttl: u32) -> SignedAnnouncement {
    let ann = Announcement {
        node: node.cert.name.clone(),
        seq,
        issued_at: now(),
        ttl_secs: ttl,
        wg_pubkey: node.keys.wg_public(),
        wg_port: 51820,
        endpoints: vec!["203.0.113.7:51820".parse().unwrap()],
    };
    SignedAnnouncement::sign(&node.keys, &node.cert, &ann).unwrap()
}

#[test]
fn certificate_carries_all_claims() {
    let ca = Authority::generate("orbitae dev CA", "mesh.nebulis.internal").unwrap();
    let node = enrol(
        &ca,
        "pve",
        [10, 100, 0, 1],
        vec![Role::Lighthouse, Role::K8sServer],
    );

    assert_eq!(node.cert.name, "pve");
    assert_eq!(node.cert.mesh_ip, Ipv4Addr::new(10, 100, 0, 1));
    assert_eq!(node.cert.wg_pubkey, node.keys.wg_public());
    assert_eq!(node.cert.identity_key, node.keys.identity_public());
    assert!(node.cert.has_role(Role::Lighthouse));
    assert!(node.cert.has_role(Role::K8sServer));
    assert!(!node.cert.has_role(Role::Worker));
}

#[test]
fn certificate_from_other_ca_is_rejected() {
    let ca = Authority::generate("orbitae dev CA", "mesh").unwrap();
    let rogue = Authority::generate("orbitae dev CA", "mesh").unwrap(); // same name, different key
    let node = enrol(&rogue, "evil", [10, 100, 0, 9], vec![Role::Worker]);
    let der = node.cert.der.clone();
    assert!(NodeCert::verify_der(&der, ca.cert_pem(), now()).is_err());
}

#[test]
fn expired_certificate_is_rejected() {
    let ca = Authority::generate("orbitae dev CA", "mesh").unwrap();
    let node = enrol(&ca, "old", [10, 100, 0, 2], vec![Role::Worker]);
    let after_expiry = node.cert.not_after_unix + 1;
    assert!(NodeCert::verify_der(&node.cert.der, ca.cert_pem(), after_expiry).is_err());
}

#[test]
fn ca_survives_pem_roundtrip() {
    let ca = Authority::generate("orbitae dev CA", "mesh").unwrap();
    let reloaded = Authority::from_pem(ca.cert_pem(), &ca.key_pem(), "mesh").unwrap();
    let node = enrol(&reloaded, "n", [10, 100, 0, 3], vec![Role::Worker]);
    // Issued by the reloaded CA, verified against the original certificate.
    NodeCert::verify_der(&node.cert.der, ca.cert_pem(), now()).unwrap();
}

#[test]
fn announcement_roundtrip_and_tamper_detection() {
    let ca = Authority::generate("orbitae dev CA", "mesh").unwrap();
    let node = enrol(&ca, "home-1", [10, 100, 0, 10], vec![Role::Worker]);
    let signed = announce(&node, 1, 60);

    let (cert, ann) = signed.verify(ca.cert_pem(), now()).unwrap();
    assert_eq!(cert.name, "home-1");
    assert_eq!(ann.seq, 1);

    // A relaying lighthouse flips one byte of the payload: must fail.
    let mut tampered = signed.clone();
    let last = tampered.payload.len() - 1;
    tampered.payload[last] ^= 1;
    assert!(tampered.verify(ca.cert_pem(), now()).is_err());

    // Someone else's certificate attached to this payload: must fail.
    let other = enrol(&ca, "home-2", [10, 100, 0, 11], vec![Role::Worker]);
    let mut swapped = signed.clone();
    swapped.cert_der = other.cert.der.clone();
    assert!(swapped.verify(ca.cert_pem(), now()).is_err());
}

#[test]
fn registry_keeps_newest_seq_and_expires() {
    let ca = Authority::generate("orbitae dev CA", "mesh").unwrap();
    let node = enrol(&ca, "vps-1", [10, 100, 0, 2], vec![Role::Lighthouse]);
    let mut reg = Registry::new();

    assert_eq!(
        reg.merge(announce(&node, 5, 60), ca.cert_pem(), now())
            .unwrap(),
        Outcome::Inserted
    );
    assert_eq!(
        reg.merge(announce(&node, 4, 60), ca.cert_pem(), now())
            .unwrap(),
        Outcome::Stale
    );
    assert_eq!(
        reg.merge(announce(&node, 5, 60), ca.cert_pem(), now())
            .unwrap(),
        Outcome::Stale
    );
    assert_eq!(
        reg.merge(announce(&node, 6, 60), ca.cert_pem(), now())
            .unwrap(),
        Outcome::Replaced
    );
    assert_eq!(reg.get("vps-1").unwrap().announcement.seq, 6);

    assert_eq!(reg.expire(now() + 61), 1);
    assert!(reg.is_empty());
}

mod observations {
    use super::*;
    use orbitae_core::{Observation, ObservationSet, SignedObservation};

    fn observe(lh: &Node, subject: &Node, ep: &str, at: i64) -> SignedObservation {
        let obs = Observation {
            observer: lh.cert.name.clone(),
            subject: subject.keys.wg_public(),
            endpoint: ep.parse().unwrap(),
            observed_at: at,
            ttl_secs: 120,
        };
        SignedObservation::sign(&lh.keys, &lh.cert, &obs).unwrap()
    }

    #[test]
    fn only_lighthouses_may_observe_and_newest_wins() {
        let ca = Authority::generate("CA", "mesh").unwrap();
        let lh = enrol(&ca, "lh-1", [10, 100, 0, 1], vec![Role::Lighthouse]);
        let lh2 = enrol(&ca, "lh-2", [10, 100, 0, 3], vec![Role::Lighthouse]);
        let node = enrol(&ca, "home", [10, 100, 0, 2], vec![Role::Worker]);
        let t = now();

        let mut set = ObservationSet::default();
        assert!(
            set.merge(
                observe(&lh, &node, "198.51.100.7:40001", t - 10),
                ca.cert_pem(),
                t
            )
            .unwrap()
        );
        // Older from the same observer: ignored. Newer: replaces.
        assert!(
            !set.merge(
                observe(&lh, &node, "198.51.100.7:1", t - 20),
                ca.cert_pem(),
                t
            )
            .unwrap()
        );
        assert!(
            set.merge(
                observe(&lh, &node, "198.51.100.7:40002", t - 5),
                ca.cert_pem(),
                t
            )
            .unwrap()
        );
        // Another lighthouse's (older) view is kept alongside, ordered after.
        assert!(
            set.merge(
                observe(&lh2, &node, "198.51.100.7:40001", t - 8),
                ca.cert_pem(),
                t
            )
            .unwrap()
        );
        assert_eq!(
            set.endpoints_of(&node.keys.wg_public()),
            vec![
                "198.51.100.7:40002".parse().unwrap(),
                "198.51.100.7:40001".parse().unwrap()
            ]
        );

        // A worker can't vouch for anyone's address.
        let forged = observe(&node, &lh, "203.0.113.66:1", t);
        assert!(set.merge(forged, ca.cert_pem(), t).is_err());

        // Expiry.
        set.expire(t + 200);
        assert!(set.is_empty());
    }

    #[test]
    fn observer_must_be_the_signer() {
        let ca = Authority::generate("CA", "mesh").unwrap();
        let lh = enrol(&ca, "lh-1", [10, 100, 0, 1], vec![Role::Lighthouse]);
        let node = enrol(&ca, "home", [10, 100, 0, 2], vec![Role::Worker]);
        let obs = Observation {
            observer: "lh-2".into(),
            subject: node.keys.wg_public(),
            endpoint: "198.51.100.7:40001".parse().unwrap(),
            observed_at: now(),
            ttl_secs: 120,
        };
        let rec = SignedObservation::sign(&lh.keys, &lh.cert, &obs).unwrap();
        assert!(rec.verify(ca.cert_pem(), now()).is_err());
    }
}

#[test]
fn renewal_is_due_with_a_third_of_the_lifetime_left() {
    let ca = Authority::generate("CA", "mesh").unwrap();
    let node = enrol(&ca, "n", [10, 100, 0, 9], vec![Role::Worker]);
    let c = &node.cert;
    let lifetime = c.not_after_unix - c.not_before_unix;
    assert_eq!(c.renew_at(None), c.not_after_unix - lifetime / 3);
    assert!(c.renew_at(None) > now(), "a fresh certificate is not due");
    assert_eq!(c.renew_at(Some(60)), c.not_after_unix - 60);
}
