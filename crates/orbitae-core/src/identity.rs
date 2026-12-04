//! A node's long-lived keys.
//!
//! - **Ed25519 identity key**: certified by the CA, signs announcements and
//!   proves possession during enrolment (via the CSR).
//! - **X25519 WireGuard key**: what kernel WireGuard actually uses. WireGuard has
//!   no certificates, so the CA binds this key to the identity in an extension.

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as WgPublicKey, StaticSecret as WgSecret};
use zeroize::Zeroizing;

use crate::{Error, Result};

pub struct NodeKeys {
    identity: SigningKey,
    wg: WgSecret,
}

impl NodeKeys {
    pub fn generate() -> Self {
        Self {
            identity: SigningKey::generate(&mut OsRng),
            wg: WgSecret::random_from_rng(OsRng),
        }
    }

    /// Restore from persisted material (PKCS#8 DER identity, raw 32-byte WireGuard secret).
    pub fn from_parts(identity_pkcs8_der: &[u8], wg_secret: [u8; 32]) -> Result<Self> {
        let identity = SigningKey::from_pkcs8_der(identity_pkcs8_der)
            .map_err(|e| Error::Key(e.to_string()))?;
        Ok(Self {
            identity,
            wg: WgSecret::from(wg_secret),
        })
    }

    /// PKCS#8 DER of the identity key, for persistence and for building a CSR.
    pub fn identity_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        let doc = self
            .identity
            .to_pkcs8_der()
            .map_err(|e| Error::Key(e.to_string()))?;
        Ok(Zeroizing::new(doc.as_bytes().to_vec()))
    }

    pub fn wg_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.wg.to_bytes())
    }

    pub fn identity_public(&self) -> VerifyingKey {
        self.identity.verifying_key()
    }

    pub fn wg_public(&self) -> [u8; 32] {
        WgPublicKey::from(&self.wg).to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.identity.sign(message).to_bytes()
    }

    /// The identity key as an rcgen key pair (used to sign the CSR).
    pub(crate) fn rcgen_key_pair(&self) -> Result<rcgen::KeyPair> {
        let pem = self
            .identity
            .to_pkcs8_pem(Default::default())
            .map_err(|e| Error::Key(e.to_string()))?;
        Ok(rcgen::KeyPair::from_pkcs8_pem_and_sign_algo(
            &pem,
            &rcgen::PKCS_ED25519,
        )?)
    }

    /// Build a CSR. It proves possession of the identity key; everything the
    /// certificate will *say* (IP, roles, validity) is decided by the CA.
    pub fn csr_pem(&self, name: &str) -> Result<String> {
        let key = self.rcgen_key_pair()?;
        let mut params = rcgen::CertificateParams::new(vec![])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        // Requested extension: covered by the CSR signature, so the WireGuard
        // key is bound to this identity before it ever reaches the CA.
        params.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
            &crate::ext::OID_WG_PUBKEY,
            crate::ext::encode_wg_pubkey(&self.wg_public()),
        )];
        Ok(params.serialize_request(&key)?.pem()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persist_roundtrip_keeps_both_keys() {
        let keys = NodeKeys::generate();
        let restored =
            NodeKeys::from_parts(&keys.identity_pkcs8_der().unwrap(), *keys.wg_secret_bytes())
                .unwrap();
        assert_eq!(keys.identity_public(), restored.identity_public());
        assert_eq!(keys.wg_public(), restored.wg_public());
    }

    #[test]
    fn csr_binds_identity_and_wg_key() {
        let keys = NodeKeys::generate();
        let info = crate::csr::CsrInfo::verify_pem(&keys.csr_pem("node-a").unwrap()).unwrap();
        assert_eq!(info.name, "node-a");
        assert_eq!(info.identity_key, keys.identity_public());
        assert_eq!(info.wg_pubkey, keys.wg_public());
    }
}
