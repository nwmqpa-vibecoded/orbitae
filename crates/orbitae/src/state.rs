//! On-disk node state (persist this directory under impermanence).
//!
//! ```text
//! <state_dir>/identity.der   Ed25519 identity key, PKCS#8 (0600)
//! <state_dir>/wg.key         X25519 WireGuard secret, raw 32 bytes (0600)
//! <state_dir>/node.pem       certificate (mesh IP, WireGuard key, roles)
//! <state_dir>/ca.pem         trusted CA
//! <state_dir>/seq            announcement sequence number (only ever goes up)
//! ```
//!
//! Keys are created once and **reused on every enrolment attempt**: the
//! allocation is keyed by the identity, so a retry (or a re-enrolment after a
//! lost reply) gets the same IP instead of a new one.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context;
use orbitae_core::{NodeCert, NodeKeys, Role};

use crate::api::{EnrollRequest, EnrollResponse, ErrorBody};

pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)?;
    Ok(())
}

pub struct NodeState {
    pub dir: PathBuf,
}

impl NodeState {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn load_or_create_keys(&self) -> anyhow::Result<NodeKeys> {
        std::fs::create_dir_all(&self.dir)?;
        let (id, wg) = (self.path("identity.der"), self.path("wg.key"));
        if id.exists() && wg.exists() {
            let wg_secret: [u8; 32] = std::fs::read(&wg)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("{} is not 32 bytes", wg.display()))?;
            return Ok(NodeKeys::from_parts(&std::fs::read(&id)?, wg_secret)?);
        }
        let keys = NodeKeys::generate();
        write_private(&id, &keys.identity_pkcs8_der()?)?;
        write_private(&wg, &*keys.wg_secret_bytes())?;
        Ok(keys)
    }

    pub fn load_cert(&self, now_unix: i64) -> anyhow::Result<(NodeCert, String)> {
        let ca = std::fs::read_to_string(self.path("ca.pem")).context("no ca.pem: enrol first")?;
        let pem =
            std::fs::read_to_string(self.path("node.pem")).context("no node.pem: enrol first")?;
        Ok((NodeCert::verify_pem(&pem, &ca, now_unix)?, ca))
    }

    /// Next announcement sequence number, persisted before use so it never repeats.
    pub fn next_seq(&self) -> anyhow::Result<u64> {
        let path = self.path("seq");
        let cur: u64 = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let next = cur + 1;
        std::fs::write(&path, next.to_string())?;
        Ok(next)
    }
}

pub async fn enroll(
    lighthouse: &str,
    token: &str,
    name: &str,
    roles: &[Role],
    state_dir: &Path,
) -> anyhow::Result<NodeCert> {
    let state = NodeState::new(state_dir);
    let keys = state.load_or_create_keys()?;
    let body = EnrollRequest {
        csr_pem: keys.csr_pem(name)?,
        token: token.to_owned(),
        roles: roles.to_vec(),
    };
    let url = format!("{}/v1/enroll", lighthouse.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    let mut delay = Duration::from_secs(1);
    for attempt in 1..=10 {
        match client.post(&url).json(&body).send().await {
            Ok(resp) if resp.status().is_success() => {
                let resp: EnrollResponse = resp.json().await?;
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                // Never trust what we were sent: verify before persisting.
                let cert = NodeCert::verify_pem(&resp.cert_pem, &resp.ca_pem, now)?;
                anyhow::ensure!(
                    cert.wg_pubkey == keys.wg_public(),
                    "certificate is for another WireGuard key"
                );
                anyhow::ensure!(
                    cert.identity_key == keys.identity_public(),
                    "certificate is for another identity"
                );
                std::fs::write(state.path("ca.pem"), &resp.ca_pem)?;
                std::fs::write(state.path("node.pem"), &resp.cert_pem)?;
                return Ok(cert);
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                tracing::warn!(attempt, "lighthouse not in the majority; retrying");
            }
            Ok(resp) => {
                let status = resp.status();
                let msg = resp
                    .json::<ErrorBody>()
                    .await
                    .map(|e| e.error)
                    .unwrap_or_default();
                anyhow::bail!("enrolment refused ({status}): {msg}");
            }
            // Timeout or connection error: unknown outcome. Retrying with the
            // same keys is safe: the allocation is idempotent per identity.
            Err(e) => tracing::warn!(attempt, error = %e, "enrolment request failed; retrying"),
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
    anyhow::bail!("enrolment did not succeed after 10 attempts")
}
