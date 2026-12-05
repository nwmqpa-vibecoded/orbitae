//! Wire types of the enrolment API (shared by lighthouse and client).

use std::net::Ipv4Addr;

use orbitae_core::Role;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// PEM CSR signed by the identity key, carrying the WireGuard key.
    pub csr_pem: String,
    pub token: String,
    pub roles: Vec<Role>,
}

/// `POST /v1/tokens` (admin, `Authorization: Bearer <admin token>`): mint a
/// one-time join token.
#[derive(Debug, Serialize, Deserialize)]
pub struct TokenRequest {
    /// Roles the token allows.
    pub roles: Vec<Role>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub mesh_ip: Ipv4Addr,
    pub cert_pem: String,
    pub ca_pem: String,
}

/// Renewal: the current (still valid) certificate, plus a new CSR signed by
/// the same identity key, which proves possession. No join token needed.
#[derive(Debug, Serialize, Deserialize)]
pub struct RenewRequest {
    pub cert_pem: String,
    pub csr_pem: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
}

// ---- Registry ---------------------------------------------------------------
//
// Records travel as base64(postcard(SignedAnnouncement)). Lighthouses are not
// trusted with them: every receiver (lighthouse or node) verifies each record
// against the CA before using it.

#[derive(Debug, Serialize, Deserialize)]
pub struct AnnounceRequest {
    pub record: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AnnounceResponse {
    /// Our address as the lighthouse saw it (STUN-like: our public IP if
    /// NATed). `None` behind a proxy that didn't say.
    pub observed_ip: Option<std::net::IpAddr>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRecord {
    pub record: String,
    /// Source IP the lighthouse saw the announcement come from. **A hint, not
    /// signed**: a lying lighthouse can only make a punch fail (→ relay).
    pub observed_ip: Option<std::net::IpAddr>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PeersResponse {
    pub peers: Vec<PeerRecord>,
    /// base64(postcard(SignedObservation)): lighthouse-signed, WireGuard-level
    /// observed endpoints (the real NAT mapping).
    #[serde(default)]
    pub observations: Vec<String>,
}

/// Lighthouse agent → lighthouse API: what its `wg0` sees.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ObservationsRequest {
    pub records: Vec<String>,
}

fn b64(bytes: Vec<u8>) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64(s: &str) -> anyhow::Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.decode(s)?)
}

pub fn encode_record(rec: &orbitae_core::SignedAnnouncement) -> String {
    b64(rec.to_bytes())
}

pub fn decode_record(s: &str) -> anyhow::Result<orbitae_core::SignedAnnouncement> {
    Ok(orbitae_core::SignedAnnouncement::from_bytes(&unb64(s)?)?)
}

pub fn encode_observation(rec: &orbitae_core::SignedObservation) -> String {
    b64(rec.to_bytes())
}

pub fn decode_observation(s: &str) -> anyhow::Result<orbitae_core::SignedObservation> {
    Ok(orbitae_core::SignedObservation::from_bytes(&unb64(s)?)?)
}
