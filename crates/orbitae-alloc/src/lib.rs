//! Mesh IP allocation (roadmap step 2).
//!
//! Rules this crate enforces:
//!
//! 1. **Decide by commit.** An IP is handed out only after the allocation is
//!    committed by a majority (the store's job). A store that cannot commit
//!    returns [`StoreError::NoQuorum`] and the caller answers *try again*.
//! 2. **Idempotent per identity.** The idempotency key is
//!    [`IdentityId`] = `sha256(identity public key)`. Asking twice returns the
//!    same IP, which makes retries after a lost reply safe.
//! 3. **A timeout is an unknown outcome**, not a failure: on
//!    [`StoreError::Ambiguous`] we look the identity up before trying again,
//!    and never allocate a second IP.
//! 4. **Join tokens are consumed in the same commit** as the allocation, so a
//!    token can't be raced into two identities.
//! 5. **Addresses are never reused** (monotonic cursor).

use std::net::Ipv4Addr;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::Ipv4Net;
use orbitae_core::{IdentityId, Role};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(feature = "etcd")]
pub mod etcd;
pub mod mem;

/// `sha256(join token)`. Stores only ever see the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TokenHash(pub [u8; 32]);

impl TokenHash {
    pub fn of(token: &str) -> Self {
        Self(Sha256::digest(token.as_bytes()).into())
    }

    pub fn hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// What a join token allows, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenRecord {
    /// Roles a node enrolling with this token may hold.
    pub roles: Vec<Role>,
    /// Hex identity that consumed the token, once used.
    pub used_by: Option<String>,
}

/// A committed allocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub ip: Ipv4Addr,
    pub roles: Vec<Role>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// Definitely **not** committed (no leader / no quorum). Safe to retry elsewhere.
    #[error("no quorum: allocation not committed")]
    NoQuorum,
    /// The request may or may not have been committed (timeout, lost reply).
    #[error("outcome unknown: allocation may have been committed")]
    Ambiguous,
    #[error("join token unknown or already used by another identity")]
    TokenRejected,
    #[error("address pool exhausted")]
    PoolExhausted,
    #[error("backend: {0}")]
    Backend(String),
}

/// The replicated store. Implementations must make `allocate` a single
/// atomic, majority-committed operation.
#[async_trait]
pub trait AllocStore: Send + Sync {
    /// Allocate (or return the existing allocation of) `identity`, consuming `token`.
    async fn allocate(
        &self,
        pool: Ipv4Net,
        identity: IdentityId,
        token: TokenHash,
    ) -> Result<Grant, StoreError>;
    /// Linearizable read of an identity's allocation.
    async fn lookup(&self, identity: IdentityId) -> Result<Option<Grant>, StoreError>;
    /// Register a join token (admin operation).
    async fn add_token(&self, token: TokenHash, roles: Vec<Role>) -> Result<(), StoreError>;
    /// Can this member currently commit? Drives the load balancer health check.
    async fn ready(&self) -> bool;
}

/// Errors returned to the HTTP layer.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AllocError {
    /// Answer `503 Retry-After`: this lighthouse is in a minority (or flapping).
    #[error("unavailable, retry later")]
    Unavailable,
    #[error("join token rejected")]
    Forbidden,
    #[error("requested roles exceed what the token allows")]
    RolesNotAllowed,
    #[error("address pool exhausted")]
    Exhausted,
    #[error("internal: {0}")]
    Internal(String),
}

/// Map host index `n` (0-based) to an address, skipping network and broadcast.
pub fn nth_host(pool: Ipv4Net, n: u64) -> Option<Ipv4Addr> {
    let hosts = (1u64 << (32 - pool.prefix_len())).saturating_sub(2);
    (n < hosts).then(|| Ipv4Addr::from(u32::from(pool.network()) + 1 + n as u32))
}

pub struct Allocator<S> {
    store: S,
    pool: Ipv4Net,
    /// Bounded retries on ambiguous outcomes before giving up with `Unavailable`.
    pub max_attempts: usize,
    pub backoff: Duration,
}

impl<S: AllocStore> Allocator<S> {
    pub fn new(store: S, pool: Ipv4Net) -> Self {
        Self {
            store,
            pool,
            max_attempts: 5,
            backoff: Duration::from_millis(50),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub async fn allocate(
        &self,
        identity: IdentityId,
        token: TokenHash,
        requested_roles: &[Role],
    ) -> Result<Grant, AllocError> {
        for attempt in 0..self.max_attempts {
            match self.store.allocate(self.pool, identity, token).await {
                Ok(grant) => return Self::check_roles(grant, requested_roles),
                Err(StoreError::NoQuorum) => return Err(AllocError::Unavailable),
                Err(StoreError::TokenRejected) => return Err(AllocError::Forbidden),
                Err(StoreError::PoolExhausted) => return Err(AllocError::Exhausted),
                Err(StoreError::Backend(e)) => return Err(AllocError::Internal(e)),
                Err(StoreError::Ambiguous) => {
                    tracing::warn!(attempt, identity = %identity.hex(), "allocation outcome unknown; looking up");
                    match self.store.lookup(identity).await {
                        // It did commit: same answer as a clean success.
                        Ok(Some(grant)) => return Self::check_roles(grant, requested_roles),
                        // It did not: retrying is safe because allocate is idempotent.
                        Ok(None) | Err(StoreError::Ambiguous) => {}
                        Err(StoreError::NoQuorum) => return Err(AllocError::Unavailable),
                        Err(e) => return Err(AllocError::Internal(e.to_string())),
                    }
                    tokio::time::sleep(self.backoff * (attempt as u32 + 1)).await;
                }
            }
        }
        Err(AllocError::Unavailable)
    }

    /// Roles are a property of the token; a node may ask for a subset.
    fn check_roles(grant: Grant, requested: &[Role]) -> Result<Grant, AllocError> {
        if requested.iter().all(|r| grant.roles.contains(r)) {
            Ok(Grant {
                ip: grant.ip,
                roles: requested.to_vec(),
            })
        } else {
            Err(AllocError::RolesNotAllowed)
        }
    }
}

/// Lets binaries pick a backend at runtime (`Allocator<Arc<dyn AllocStore>>`).
#[async_trait]
impl<T: AllocStore + ?Sized> AllocStore for std::sync::Arc<T> {
    async fn allocate(
        &self,
        pool: Ipv4Net,
        identity: IdentityId,
        token: TokenHash,
    ) -> Result<Grant, StoreError> {
        (**self).allocate(pool, identity, token).await
    }
    async fn lookup(&self, identity: IdentityId) -> Result<Option<Grant>, StoreError> {
        (**self).lookup(identity).await
    }
    async fn add_token(&self, token: TokenHash, roles: Vec<Role>) -> Result<(), StoreError> {
        (**self).add_token(token, roles).await
    }
    async fn ready(&self) -> bool {
        (**self).ready().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nth_host_skips_network_and_broadcast() {
        let pool: Ipv4Net = "10.100.0.0/30".parse().unwrap();
        assert_eq!(nth_host(pool, 0), Some(Ipv4Addr::new(10, 100, 0, 1)));
        assert_eq!(nth_host(pool, 1), Some(Ipv4Addr::new(10, 100, 0, 2)));
        assert_eq!(nth_host(pool, 2), None);
    }
}
