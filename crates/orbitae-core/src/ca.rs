//! The issuing CA.
//!
//! In production this is the *intermediate* CA (held by lighthouses as an
//! agenix secret), chained to an offline root. Here it is one self-signed CA
//! for development; chaining to a root is a TODO in [`crate::cert`].

use std::net::Ipv4Addr;

use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SanType, SubjectPublicKeyInfo,
};
use time::{Duration, OffsetDateTime};

use crate::cert::Role;
use crate::csr::CsrInfo;
use crate::{Result, ext};

/// What the CA has decided to put in a node certificate.
#[derive(Debug, Clone)]
pub struct IssueRequest {
    /// PEM CSR from the node: proves it holds the identity key.
    pub csr_pem: String,
    /// Node name (CN, and `<name>.<mesh_domain>` in SAN).
    pub name: String,
    /// Mesh IP, as allocated by the allocator (step 2).
    pub mesh_ip: Ipv4Addr,
    pub roles: Vec<Role>,
    pub validity: Duration,
}

pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    cert_pem: String,
    mesh_domain: String,
}

impl Authority {
    /// Create a new self-signed CA (development / genesis only).
    pub fn generate(name: &str, mesh_domain: &str) -> Result<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ED25519)?;
        let mut params = CertificateParams::new(vec![])?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + Duration::days(365 * 5);
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        Ok(Self {
            issuer: Issuer::new(params, key),
            cert_pem,
            mesh_domain: mesh_domain.into(),
        })
    }

    /// Load an existing CA from its certificate and private key (both PEM).
    pub fn from_pem(cert_pem: &str, key_pem: &str, mesh_domain: &str) -> Result<Self> {
        let key = KeyPair::from_pem(key_pem)?;
        let issuer = Issuer::from_ca_cert_pem(cert_pem, key)?;
        Ok(Self {
            issuer,
            cert_pem: cert_pem.into(),
            mesh_domain: mesh_domain.into(),
        })
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    pub fn key_pem(&self) -> String {
        self.issuer.key().serialize_pem()
    }

    /// Sign a node certificate. The CSR contributes the identity key and the
    /// WireGuard key (both covered by its signature); every other claim comes
    /// from `req`.
    pub fn issue(&self, req: &IssueRequest) -> Result<String> {
        // Our own verification (rcgen's CSR parser rejects unknown extensions).
        let info = CsrInfo::verify_pem(&req.csr_pem)?;
        let subject_key = SubjectPublicKeyInfo::from_der(&info.spki_der())?;

        let mut params = CertificateParams::new(vec![])?;
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, req.name.as_str());
        params.subject_alt_names = vec![
            SanType::DnsName(format!("{}.{}", req.name, self.mesh_domain).try_into()?),
            SanType::IpAddress(req.mesh_ip.into()),
        ];
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ClientAuth,
            ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::minutes(5);
        params.not_after = now + req.validity;
        params.custom_extensions = vec![
            CustomExtension::from_oid_content(
                &ext::OID_WG_PUBKEY,
                ext::encode_wg_pubkey(&info.wg_pubkey),
            ),
            CustomExtension::from_oid_content(
                &ext::OID_ROLES,
                ext::encode_roles(&Role::join(&req.roles)),
            ),
        ];

        Ok(params.signed_by(&subject_key, &self.issuer)?.pem())
    }
}
