//! Core building blocks of the orbitae mesh (roadmap step 1).
//!
//! - [`identity`]: a node's Ed25519 identity key and X25519 WireGuard key.
//! - [`ca`]: the issuing CA. It turns a CSR (proof of key possession) into a
//!   node certificate carrying the mesh IP, WireGuard key and roles.
//! - [`csr`]: verifying enrolment CSRs (identity + WireGuard key binding).
//! - [`cert`]: parsing and verifying node certificates against the CA.
//! - [`record`]: signed announcements ("sign bytes, ship bytes").
//! - [`registry`]: the soft-state table lighthouses keep: newest sequence wins,
//!   entries expire. No consensus is involved here.

pub mod ca;
pub mod cert;
pub mod csr;
pub mod ext;
pub mod identity;
pub mod observation;
pub mod record;
pub mod registry;

pub use ca::{Authority, IssueRequest};
pub use cert::{NodeCert, Role};
pub use csr::{CsrInfo, IdentityId};
pub use identity::NodeKeys;
pub use observation::{Observation, ObservationSet, SignedObservation};
pub use record::{Announcement, SignedAnnouncement};
pub use registry::Registry;

/// Errors shared across the core crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("certificate generation failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("certificate parsing failed: {0}")]
    Parse(String),
    #[error("certificate is not signed by the trusted CA")]
    BadIssuerSignature,
    #[error("certificate is outside its validity period")]
    Expired,
    #[error("certificate is missing the {0} extension")]
    MissingExtension(&'static str),
    #[error("malformed {0} extension")]
    MalformedExtension(&'static str),
    #[error("record signature does not verify")]
    BadRecordSignature,
    #[error("record does not match its certificate: {0}")]
    RecordMismatch(&'static str),
    #[error("record encoding: {0}")]
    Encoding(#[from] postcard::Error),
    #[error("key: {0}")]
    Key(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
