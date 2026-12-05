//! Signed observations: "I, lighthouse X, receive node Y's WireGuard packets
//! from this address".
//!
//! A node can't see its own NAT mapping. A lighthouse can: the kernel records
//! the source address of every authenticated WireGuard packet, which is the
//! node's public IP **and the port its NAT actually chose**. With a NAT whose
//! mapping doesn't depend on the destination (most home routers, even ones
//! that rewrite ports), that same address works for every other peer, so it
//! is the best punching candidate there is.
//!
//! Same rule as announcements: **sign bytes, ship bytes**. Only a certificate
//! with the `lighthouse` role may sign one, and the API that stores and
//! relays them is not trusted with them.

use std::net::SocketAddr;

use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::cert::{NodeCert, Role};
use crate::identity::NodeKeys;
use crate::{Error, Result};

const CONTEXT: &[u8] = b"orbitae/observation/v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    /// Must equal the signing lighthouse's certificate CN.
    pub observer: String,
    /// WireGuard key of the observed node (what the kernel knows it by).
    pub subject: [u8; 32],
    pub endpoint: SocketAddr,
    /// Unix seconds; newer wins per (observer, subject).
    pub observed_at: i64,
    pub ttl_secs: u32,
}

impl Observation {
    pub fn expires_at(&self) -> i64 {
        self.observed_at + i64::from(self.ttl_secs)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedObservation {
    pub cert_der: Vec<u8>,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedObservation {
    pub fn sign(keys: &NodeKeys, cert: &NodeCert, obs: &Observation) -> Result<Self> {
        let payload = postcard::to_stdvec(obs)?;
        let signature = keys.sign(&signing_input(&payload)).to_vec();
        Ok(Self {
            cert_der: cert.der.clone(),
            payload,
            signature,
        })
    }

    /// Verify the certificate, the lighthouse role, the signature and that the
    /// observer is the signer. Expiry is the caller's business (`expires_at`).
    pub fn verify(&self, ca_pem: &str, now_unix: i64) -> Result<(NodeCert, Observation)> {
        let cert = NodeCert::verify_der(&self.cert_der, ca_pem, now_unix)?;
        if !cert.has_role(Role::Lighthouse) {
            return Err(Error::RecordMismatch(
                "observation not signed by a lighthouse",
            ));
        }
        let sig = Signature::from_slice(&self.signature).map_err(|_| Error::BadRecordSignature)?;
        cert.identity_key
            .verify(&signing_input(&self.payload), &sig)
            .map_err(|_| Error::BadRecordSignature)?;
        let obs: Observation = postcard::from_bytes(&self.payload)?;
        if obs.observer != cert.name {
            return Err(Error::RecordMismatch(
                "observer differs from certificate CN",
            ));
        }
        Ok((cert, obs))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("encoding owned bytes cannot fail")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

fn signing_input(payload: &[u8]) -> Vec<u8> {
    [CONTEXT, payload].concat()
}

/// Latest verified observation per (observer, subject), with expiry. Used by
/// lighthouses (to serve) and nodes (to pick punching candidates).
#[derive(Debug, Default, Clone)]
pub struct ObservationSet {
    /// Value: observation, its signed form, and when the signer's certificate
    /// expires (an observation is no better than the certificate behind it).
    entries: std::collections::HashMap<(String, [u8; 32]), (Observation, SignedObservation, i64)>,
}

impl ObservationSet {
    /// Verify and keep if newer and unexpired. Returns whether it was stored.
    pub fn merge(&mut self, rec: SignedObservation, ca_pem: &str, now_unix: i64) -> Result<bool> {
        let (cert, obs) = rec.verify(ca_pem, now_unix)?;
        if obs.expires_at() <= now_unix {
            return Ok(false);
        }
        let key = (obs.observer.clone(), obs.subject);
        if let Some((cur, _, _)) = self.entries.get(&key)
            && cur.observed_at >= obs.observed_at
        {
            return Ok(false);
        }
        self.entries.insert(key, (obs, rec, cert.not_after_unix));
        Ok(true)
    }

    pub fn expire(&mut self, now_unix: i64) {
        self.entries
            .retain(|_, (o, _, cert_expiry)| o.expires_at() > now_unix && *cert_expiry > now_unix);
    }

    pub fn signed(&self) -> impl Iterator<Item = &SignedObservation> {
        self.entries.values().map(|(_, s, _)| s)
    }

    /// Endpoints seen for `subject`, newest first, without duplicates.
    pub fn endpoints_of(&self, subject: &[u8; 32]) -> Vec<SocketAddr> {
        let mut seen: Vec<&Observation> = self
            .entries
            .values()
            .map(|(o, _, _)| o)
            .filter(|o| &o.subject == subject)
            .collect();
        seen.sort_by_key(|o| std::cmp::Reverse(o.observed_at));
        let mut out = Vec::new();
        for o in seen {
            if !out.contains(&o.endpoint) {
                out.push(o.endpoint);
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
