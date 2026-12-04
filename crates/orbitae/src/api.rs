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

#[derive(Debug, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub mesh_ip: Ipv4Addr,
    pub cert_pem: String,
    pub ca_pem: String,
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
    /// Source address the lighthouse saw (STUN-like: our public IP if NATed).
    pub observed: std::net::SocketAddr,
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
}

pub fn encode_record(rec: &orbitae_core::SignedAnnouncement) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(rec.to_bytes())
}

pub fn decode_record(s: &str) -> anyhow::Result<orbitae_core::SignedAnnouncement> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD.decode(s)?;
    Ok(orbitae_core::SignedAnnouncement::from_bytes(&bytes)?)
}
