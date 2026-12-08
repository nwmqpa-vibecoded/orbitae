//! On-disk node state (persist this directory under impermanence).
//!
//! ```text
//! <state_dir>/identity.der   Ed25519 identity key, PKCS#8 (0600)
//! <state_dir>/wg.key         X25519 WireGuard secret, raw 32 bytes (0600)
//! <state_dir>/node.pem       certificate (mesh IP, WireGuard key, roles)
//! <state_dir>/ca.pem         trusted CA (mesh)
//! <state_dir>/lighthouse-ca.pem  CA for the lighthouse API's TLS (optional,
//!                            saved by `enroll --lighthouse-ca`)
//! <state_dir>/seq            last announcement sequence number (see next_seq)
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

use crate::api::{EnrollRequest, EnrollResponse, ErrorBody, RenewRequest};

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

/// Write via a temp file + rename, so a crash never leaves a truncated file
/// (a half-written `node.pem` would take the node off the mesh).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, path)?;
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
        match NodeCert::verify_pem(&pem, &ca, now_unix) {
            Ok(cert) => Ok((cert, ca)),
            Err(orbitae_core::Error::Expired) => anyhow::bail!(
                "node certificate expired: re-enrol with a join token (`orbitae enroll`)"
            ),
            Err(e) => Err(e.into()),
        }
    }

    pub fn cert_pem(&self) -> anyhow::Result<String> {
        Ok(std::fs::read_to_string(self.path("node.pem"))?)
    }

    /// Next announcement sequence number: the time, or one past the last one
    /// if the clock hasn't moved on. Persisted before use so it never repeats.
    ///
    /// Peers keep the highest number they have seen for a node name, so a
    /// plain counter would make a reinstalled node (counter gone, new keys)
    /// lose to its former self until that record expired. The time doesn't
    /// start over.
    pub fn next_seq(&self, now_unix: i64) -> anyhow::Result<u64> {
        let path = self.path("seq");
        let cur: u64 = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let next = (cur + 1).max(u64::try_from(now_unix).unwrap_or(0));
        std::fs::write(&path, next.to_string())?;
        Ok(next)
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn enroll(
    lighthouse: &str,
    token: &str,
    name: &str,
    roles: &[Role],
    state_dir: &Path,
    lighthouse_ca: Option<&Path>,
    allow_http: bool,
) -> anyhow::Result<NodeCert> {
    crate::tls::check_secret_url(lighthouse, allow_http)?;
    let state = NodeState::new(state_dir);
    let keys = state.load_or_create_keys()?;
    let body = EnrollRequest {
        csr_pem: keys.csr_pem(name)?,
        token: token.to_owned(),
        roles: roles.to_vec(),
    };
    let url = format!("{}/v1/enroll", lighthouse.trim_end_matches('/'));
    let tls_ca = crate::tls::lighthouse_ca(lighthouse_ca, state_dir)?;
    let client = crate::tls::client(tls_ca.as_deref(), Duration::from_secs(10))?;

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
                write_atomic(&state.path("ca.pem"), resp.ca_pem.as_bytes())?;
                write_atomic(&state.path("node.pem"), resp.cert_pem.as_bytes())?;
                // Remember the lighthouse TLS CA for the agent and renewals.
                if let (Some(_), Some(pem)) = (lighthouse_ca, &tls_ca) {
                    write_atomic(&state.path(crate::tls::SAVED_CA), pem.as_bytes())?;
                }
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

/// Renew the node certificate with the first lighthouse that can (any of them
/// works; one in the minority answers 503 and we move on). Same identity, same
/// IP; the response is verified before it replaces `node.pem`.
pub async fn renew(
    lighthouses: &[String],
    state_dir: &Path,
    lighthouse_ca: Option<&Path>,
) -> anyhow::Result<NodeCert> {
    let state = NodeState::new(state_dir);
    let keys = state.load_or_create_keys()?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (current, ca_pem) = state.load_cert(now)?;
    let body = RenewRequest {
        cert_pem: state.cert_pem()?,
        csr_pem: keys.csr_pem(&current.name)?,
    };
    let tls_ca = crate::tls::lighthouse_ca(lighthouse_ca, state_dir)?;
    let client = crate::tls::client(tls_ca.as_deref(), Duration::from_secs(10))?;

    let mut last_err = anyhow::anyhow!("no lighthouse given");
    for base in lighthouses {
        let url = format!("{}/v1/renew", base.trim_end_matches('/'));
        let resp = match client.post(&url).json(&body).send().await {
            Ok(r) => r,
            Err(e) => {
                last_err = anyhow::anyhow!("{base}: {e}");
                continue;
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let msg = resp
                .json::<ErrorBody>()
                .await
                .map(|e| e.error)
                .unwrap_or_default();
            last_err = anyhow::anyhow!("{base}: renewal refused ({status}): {msg}");
            continue;
        }
        let resp: EnrollResponse = resp.json().await?;
        // Only the CA we already trust; never a new one from the wire.
        let cert = NodeCert::verify_pem(&resp.cert_pem, &ca_pem, now)?;
        anyhow::ensure!(
            cert.identity_key == keys.identity_public()
                && cert.wg_pubkey == keys.wg_public()
                && cert.mesh_ip == current.mesh_ip
                && cert.name == current.name,
            "{base}: renewed certificate does not match this node"
        );
        write_atomic(&state.path("node.pem"), resp.cert_pem.as_bytes())?;
        return Ok(cert);
    }
    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_never_repeat_and_outlive_a_reinstall() {
        let dir = std::env::temp_dir().join(format!("orbitae-seq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = NodeState::new(&dir);
        // A counter from an older version jumps to the time.
        std::fs::write(dir.join("seq"), "41").unwrap();
        assert_eq!(state.next_seq(1_000_000).unwrap(), 1_000_000);
        // Same second, or a clock set back: still goes up.
        assert_eq!(state.next_seq(1_000_000).unwrap(), 1_000_001);
        assert_eq!(state.next_seq(5).unwrap(), 1_000_002);
        // Reinstalled later: nothing left on disk, yet past what peers hold.
        std::fs::remove_file(dir.join("seq")).unwrap();
        assert_eq!(state.next_seq(2_000_000).unwrap(), 2_000_000);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
