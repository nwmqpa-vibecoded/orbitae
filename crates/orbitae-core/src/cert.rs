//! Verified view of a node certificate.

use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

use ed25519_dalek::VerifyingKey;
use x509_parser::extensions::GeneralName;
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::*;

use crate::{Error, Result, ext};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    Lighthouse,
    K8sServer,
    Worker,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Lighthouse => "lighthouse",
            Role::K8sServer => "k8s-server",
            Role::Worker => "worker",
        }
    }

    pub fn join(roles: &[Role]) -> String {
        roles
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Role {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "lighthouse" => Ok(Role::Lighthouse),
            "k8s-server" => Ok(Role::K8sServer),
            "worker" => Ok(Role::Worker),
            _ => Err(Error::MalformedExtension("roles")),
        }
    }
}

/// Claims extracted from a certificate that chained to the trusted CA.
/// Only obtainable through [`NodeCert::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeCert {
    pub name: String,
    pub mesh_ip: Ipv4Addr,
    pub identity_key: VerifyingKey,
    pub wg_pubkey: [u8; 32],
    pub roles: Vec<Role>,
    /// Includes the issuer's clock-skew backdating.
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    /// DER of the certificate, so it can be shipped alongside signed records.
    pub der: Vec<u8>,
}

impl NodeCert {
    pub fn has_role(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }

    /// When to renew: once a third of the lifetime remains, or `renew_before`
    /// seconds before expiry if given.
    pub fn renew_at(&self, renew_before: Option<i64>) -> i64 {
        let lifetime = self.not_after_unix - self.not_before_unix;
        self.not_after_unix - renew_before.unwrap_or(lifetime / 3)
    }

    /// Verify `cert_pem` against `ca_pem` at time `now_unix` and extract its claims.
    ///
    /// TODO(prod): verify the full chain (node → intermediate → offline root),
    /// e.g. with `rustls-webpki`, before reading the custom extensions.
    pub fn verify_pem(cert_pem: &str, ca_pem: &str, now_unix: i64) -> Result<Self> {
        let (_, cert) =
            parse_x509_pem(cert_pem.as_bytes()).map_err(|e| Error::Parse(e.to_string()))?;
        Self::verify_der(&cert.contents, ca_pem, now_unix)
    }

    pub fn verify_der(cert_der: &[u8], ca_pem: &str, now_unix: i64) -> Result<Self> {
        let (_, ca_pem) =
            parse_x509_pem(ca_pem.as_bytes()).map_err(|e| Error::Parse(e.to_string()))?;
        let (_, ca) =
            X509Certificate::from_der(&ca_pem.contents).map_err(|e| Error::Parse(e.to_string()))?;
        let (_, cert) =
            X509Certificate::from_der(cert_der).map_err(|e| Error::Parse(e.to_string()))?;

        cert.verify_signature(Some(ca.public_key()))
            .map_err(|_| Error::BadIssuerSignature)?;
        if cert.issuer() != ca.subject() {
            return Err(Error::BadIssuerSignature);
        }
        let now = ASN1Time::from_timestamp(now_unix).map_err(|e| Error::Parse(e.to_string()))?;
        if !cert.validity().is_valid_at(now) {
            return Err(Error::Expired);
        }

        let name = cert
            .subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .ok_or(Error::Parse("missing CN".into()))?
            .to_owned();

        let mesh_ip = cert
            .subject_alternative_name()
            .map_err(|e| Error::Parse(e.to_string()))?
            .and_then(|san| {
                san.value.general_names.iter().find_map(|gn| match gn {
                    GeneralName::IPAddress(b) if b.len() == 4 => {
                        Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                    }
                    _ => None,
                })
            })
            .ok_or(Error::MissingExtension("subjectAltName iPAddress"))?;

        let spki = cert.public_key();
        let identity_key = VerifyingKey::from_bytes(
            spki.subject_public_key
                .data
                .as_ref()
                .try_into()
                .map_err(|_| Error::Key("identity key is not Ed25519".into()))?,
        )
        .map_err(|e| Error::Key(e.to_string()))?;

        let find = |oid: &[u64]| {
            let dotted = ext::dotted(oid);
            cert.extensions()
                .iter()
                .find(|e| e.oid.to_id_string() == dotted)
                .map(|e| e.value)
        };
        let wg_pubkey = ext::decode_wg_pubkey(
            find(&ext::OID_WG_PUBKEY).ok_or(Error::MissingExtension("wg-pubkey"))?,
        )?;
        let roles =
            ext::decode_roles(find(&ext::OID_ROLES).ok_or(Error::MissingExtension("roles"))?)?
                .split(',')
                .filter(|s| !s.is_empty())
                .map(Role::from_str)
                .collect::<Result<Vec<_>>>()?;

        Ok(Self {
            name,
            mesh_ip,
            identity_key,
            wg_pubkey,
            roles,
            not_before_unix: cert.validity().not_before.timestamp(),
            not_after_unix: cert.validity().not_after.timestamp(),
            der: cert_der.to_vec(),
        })
    }
}
