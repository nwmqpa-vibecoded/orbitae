//! Verified view of an enrolment CSR.
//!
//! The CSR is signed by the node's identity key, and it carries the
//! WireGuard public key as a requested extension. Verifying the CSR therefore
//! proves possession of the identity key **and** binds the WireGuard key to it:
//! nobody on the path can swap in a different WireGuard key.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use x509_parser::cri_attributes::ParsedCriAttribute;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::*;

use crate::{Error, Result, ext};

/// Stable identifier of a node identity: `sha256(ed25519 public key)`.
/// This is the idempotency key of IP allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityId(pub [u8; 32]);

impl IdentityId {
    pub fn of(key: &VerifyingKey) -> Self {
        Self(Sha256::digest(key.as_bytes()).into())
    }

    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsrInfo {
    /// Requested name (CN). The CA may still refuse or override it.
    pub name: String,
    pub identity_key: VerifyingKey,
    pub wg_pubkey: [u8; 32],
}

impl CsrInfo {
    pub fn identity_id(&self) -> IdentityId {
        IdentityId::of(&self.identity_key)
    }

    /// DER SubjectPublicKeyInfo of the Ed25519 identity key (RFC 8410).
    pub fn spki_der(&self) -> Vec<u8> {
        const ED25519_SPKI_PREFIX: [u8; 12] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        [&ED25519_SPKI_PREFIX[..], self.identity_key.as_bytes()].concat()
    }

    /// Parse and verify a PEM CSR (self-signature included).
    pub fn verify_pem(csr_pem: &str) -> Result<Self> {
        let (_, pem) =
            parse_x509_pem(csr_pem.as_bytes()).map_err(|e| Error::Parse(e.to_string()))?;
        let (_, csr) = X509CertificationRequest::from_der(&pem.contents)
            .map_err(|e| Error::Parse(e.to_string()))?;
        csr.verify_signature()
            .map_err(|_| Error::BadRecordSignature)?;

        let info = &csr.certification_request_info;
        let name = info
            .subject
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .ok_or(Error::Parse("CSR has no CN".into()))?
            .to_owned();
        let identity_key = VerifyingKey::from_bytes(
            info.subject_pki
                .subject_public_key
                .data
                .as_ref()
                .try_into()
                .map_err(|_| Error::Key("CSR key is not Ed25519".into()))?,
        )
        .map_err(|e| Error::Key(e.to_string()))?;

        let wanted = ext::dotted(&ext::OID_WG_PUBKEY);
        let wg_der = info
            .iter_attributes()
            .find_map(|attr| match attr.parsed_attribute() {
                ParsedCriAttribute::ExtensionRequest(req) => req
                    .extensions
                    .iter()
                    .find(|e| e.oid.to_id_string() == wanted)
                    .map(|e| e.value),
                _ => None,
            })
            .ok_or(Error::MissingExtension("wg-pubkey (CSR)"))?;

        Ok(Self {
            name,
            identity_key,
            wg_pubkey: ext::decode_wg_pubkey(wg_der)?,
        })
    }
}
