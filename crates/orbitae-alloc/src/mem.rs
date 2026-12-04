//! In-memory store with fault injection.
//!
//! Models one replicated store as seen from one lighthouse. Used by tests and
//! by `orbitae lighthouse --store mem` for local development. **Not durable.**

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use ipnet::Ipv4Net;
use orbitae_core::{IdentityId, Role};

use crate::{AllocStore, Grant, StoreError, TokenHash, TokenRecord, nth_host};

#[derive(Default)]
struct State {
    by_id: BTreeMap<IdentityId, Grant>,
    by_ip: BTreeMap<std::net::Ipv4Addr, IdentityId>,
    tokens: BTreeMap<TokenHash, TokenRecord>,
    cursor: u64,
}

pub struct MemStore {
    state: Mutex<State>,
    quorum: AtomicBool,
    lose_next_reply: AtomicBool,
}

impl Default for MemStore {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            quorum: AtomicBool::new(true),
            lose_next_reply: AtomicBool::new(false),
        }
    }
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Simulate this member being in the minority (`false`) or majority (`true`).
    pub fn set_quorum(&self, has_quorum: bool) {
        self.quorum.store(has_quorum, Ordering::SeqCst);
    }

    /// Commit the next allocation, then report [`StoreError::Ambiguous`]
    /// (models a timeout after the write succeeded).
    pub fn lose_next_reply(&self) {
        self.lose_next_reply.store(true, Ordering::SeqCst);
    }

    pub fn allocation_count(&self) -> usize {
        self.state.lock().unwrap().by_id.len()
    }

    fn require_quorum(&self) -> Result<(), StoreError> {
        if self.quorum.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(StoreError::NoQuorum)
        }
    }
}

#[async_trait]
impl AllocStore for MemStore {
    async fn allocate(
        &self,
        pool: Ipv4Net,
        identity: IdentityId,
        token: TokenHash,
    ) -> Result<Grant, StoreError> {
        self.require_quorum()?;
        let mut st = self.state.lock().unwrap();

        // Idempotency first: a retry by the same identity gets the same answer,
        // even though its token is now marked used (by itself).
        if let Some(grant) = st.by_id.get(&identity) {
            return Ok(grant.clone());
        }

        let record = st
            .tokens
            .get(&token)
            .cloned()
            .ok_or(StoreError::TokenRejected)?;
        if record.used_by.is_some() {
            return Err(StoreError::TokenRejected);
        }

        // Monotonic cursor; skip anything already taken (defensive).
        let ip = loop {
            let ip = nth_host(pool, st.cursor).ok_or(StoreError::PoolExhausted)?;
            st.cursor += 1;
            if !st.by_ip.contains_key(&ip) {
                break ip;
            }
        };

        // "Commit": all writes of the transaction together.
        let grant = Grant {
            ip,
            roles: record.roles.clone(),
        };
        st.by_id.insert(identity, grant.clone());
        st.by_ip.insert(ip, identity);
        st.tokens.insert(
            token,
            TokenRecord {
                roles: record.roles,
                used_by: Some(identity.hex()),
            },
        );

        if self.lose_next_reply.swap(false, Ordering::SeqCst) {
            return Err(StoreError::Ambiguous);
        }
        Ok(grant)
    }

    async fn lookup(&self, identity: IdentityId) -> Result<Option<Grant>, StoreError> {
        self.require_quorum()?;
        Ok(self.state.lock().unwrap().by_id.get(&identity).cloned())
    }

    async fn add_token(&self, token: TokenHash, roles: Vec<Role>) -> Result<(), StoreError> {
        self.require_quorum()?;
        self.state.lock().unwrap().tokens.insert(
            token,
            TokenRecord {
                roles,
                used_by: None,
            },
        );
        Ok(())
    }

    async fn ready(&self) -> bool {
        self.quorum.load(Ordering::SeqCst)
    }
}
