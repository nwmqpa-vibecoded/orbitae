//! Signed announcements: "where am I right now".
//!
//! Rule: **sign bytes, ship bytes.** The payload is encoded once, signed, and
//! carried as raw bytes next to its signature. Receivers verify the signature
//! over exactly those bytes and only then decode. Nothing is ever re-encoded
//! before verification.

use std::net::SocketAddr;

use ed25519_dalek::{Signature, Verifier};
use serde::{Deserialize, Serialize};

use crate::cert::NodeCert;
use crate::identity::NodeKeys;
use crate::{Error, Result};

/// Domain separation so an announcement signature can't be replayed as
/// something else signed by the same key.
const CONTEXT: &[u8] = b"orbitae/announcement/v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announcement {
    /// Must equal the certificate CN.
    pub node: String,
    /// Strictly increasing per node and persisted across restarts.
    /// Orders records; wall clocks are only used for expiry.
    pub seq: u64,
    /// Unix seconds when issued; with `ttl_secs` gives the expiry.
    pub issued_at: i64,
    pub ttl_secs: u32,
    /// Must equal the WireGuard key bound in the certificate.
    pub wg_pubkey: [u8; 32],
    /// WireGuard listen port. Lighthouses pair it with the source IP they see
    /// (many NATs preserve the port), giving a public candidate for free.
    pub wg_port: u16,
    /// Endpoints this node believes it can be reached at (LAN, public, …).
    /// Lighthouses add the endpoint they *observe* from WireGuard handshakes.
    pub endpoints: Vec<SocketAddr>,
}

impl Announcement {
    pub fn expires_at(&self) -> i64 {
        self.issued_at + i64::from(self.ttl_secs)
    }
}

/// What travels on the wire and between lighthouses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAnnouncement {
    /// DER certificate of the signer, so any receiver can verify standalone.
    pub cert_der: Vec<u8>,
    /// postcard-encoded [`Announcement`]: exactly the bytes that were signed.
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SignedAnnouncement {
    pub fn sign(keys: &NodeKeys, cert: &NodeCert, ann: &Announcement) -> Result<Self> {
        let payload = postcard::to_stdvec(ann)?;
        let signature = keys.sign(&signing_input(&payload)).to_vec();
        Ok(Self {
            cert_der: cert.der.clone(),
            payload,
            signature,
        })
    }

    /// Verify certificate, signature and consistency. Lighthouses relay these
    /// records but are not trusted: a forged or altered record fails here.
    pub fn verify(&self, ca_pem: &str, now_unix: i64) -> Result<(NodeCert, Announcement)> {
        let cert = NodeCert::verify_der(&self.cert_der, ca_pem, now_unix)?;
        let sig = Signature::from_slice(&self.signature).map_err(|_| Error::BadRecordSignature)?;
        cert.identity_key
            .verify(&signing_input(&self.payload), &sig)
            .map_err(|_| Error::BadRecordSignature)?;

        let ann: Announcement = postcard::from_bytes(&self.payload)?;
        if ann.node != cert.name {
            return Err(Error::RecordMismatch(
                "node name differs from certificate CN",
            ));
        }
        if ann.wg_pubkey != cert.wg_pubkey {
            return Err(Error::RecordMismatch(
                "WireGuard key differs from certificate",
            ));
        }
        Ok((cert, ann))
    }
}

impl SignedAnnouncement {
    /// Compact transport form (postcard). Still verified on arrival.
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
