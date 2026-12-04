//! etcd-backed store: one etcd transaction per allocation.
//!
//! Keys (under `prefix`, default `/orbitae/alloc/`):
//!
//! | key                 | value                          |
//! |---------------------|--------------------------------|
//! | `by-id/<identity>`  | JSON [`Grant`]                 |
//! | `by-ip/<ip>`        | identity hex                   |
//! | `tokens/<sha256>`   | JSON [`TokenRecord`]           |
//! | `cursor`            | next host index (decimal)      |
//!
//! Each allocation reads the cursor and token, then commits **one** `Txn`
//! guarded by their mod-revisions plus "by-id and by-ip absent". A concurrent
//! join makes the guard fail and we re-read and retry. etcd only accepts the
//! transaction with a leader and a majority, which is exactly rule 1.

use std::net::Ipv4Addr;

use async_trait::async_trait;
use etcd_client::{Client, Compare, CompareOp, Txn, TxnOp};
use ipnet::Ipv4Net;
use orbitae_core::{IdentityId, Role};

use crate::{AllocStore, Grant, StoreError, TokenHash, TokenRecord, nth_host};

/// Retries when another allocation wins the race for the cursor.
const MAX_CONTENTION_RETRIES: usize = 32;

pub struct EtcdStore {
    client: Client,
    prefix: String,
}

impl EtcdStore {
    pub async fn connect(endpoints: &[String], prefix: Option<&str>) -> Result<Self, StoreError> {
        let client = Client::connect(endpoints, None).await.map_err(read_err)?;
        Ok(Self {
            client,
            prefix: prefix.unwrap_or("/orbitae/alloc/").to_owned(),
        })
    }

    fn key(&self, suffix: &str) -> String {
        format!("{}{}", self.prefix, suffix)
    }

    /// Returns (value, mod_revision); mod_revision 0 means absent.
    async fn get(&self, key: &str) -> Result<(Option<Vec<u8>>, i64), StoreError> {
        let resp = self.client.clone().get(key, None).await.map_err(read_err)?;
        Ok(match resp.kvs().first() {
            Some(kv) => (Some(kv.value().to_vec()), kv.mod_revision()),
            None => (None, 0),
        })
    }
}

/// Reads never change state, so any failure is "not committed".
fn read_err(e: etcd_client::Error) -> StoreError {
    tracing::debug!(error = %e, "etcd read failed");
    StoreError::NoQuorum
}

/// A failed write is only "definitely not committed" when etcd says so before
/// proposing (no leader). Timeouts and transport errors are ambiguous.
fn write_err(e: etcd_client::Error) -> StoreError {
    match &e {
        etcd_client::Error::GRpcStatus(status)
            if status.code() == tonic::Code::Unavailable
                && status.message().contains("no leader") =>
        {
            StoreError::NoQuorum
        }
        _ => {
            tracing::warn!(error = %e, "etcd write outcome unknown");
            StoreError::Ambiguous
        }
    }
}

fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, StoreError> {
    serde_json::from_slice(bytes).map_err(|e| StoreError::Backend(format!("corrupt record: {e}")))
}

fn encode<T: serde::Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("serializable")
}

#[async_trait]
impl AllocStore for EtcdStore {
    async fn allocate(
        &self,
        pool: Ipv4Net,
        identity: IdentityId,
        token: TokenHash,
    ) -> Result<Grant, StoreError> {
        let id_key = self.key(&format!("by-id/{}", identity.hex()));
        let token_key = self.key(&format!("tokens/{}", token.hex()));
        let cursor_key = self.key("cursor");

        for _ in 0..MAX_CONTENTION_RETRIES {
            if let (Some(existing), _) = self.get(&id_key).await? {
                return decode(&existing);
            }

            let (token_val, token_rev) = self.get(&token_key).await?;
            let record: TokenRecord = decode(&token_val.ok_or(StoreError::TokenRejected)?)?;
            if record.used_by.is_some() {
                return Err(StoreError::TokenRejected);
            }

            let (cursor_val, cursor_rev) = self.get(&cursor_key).await?;
            let cursor: u64 = match cursor_val {
                Some(v) => String::from_utf8_lossy(&v)
                    .parse()
                    .map_err(|_| StoreError::Backend("corrupt cursor".into()))?,
                None => 0,
            };
            let ip: Ipv4Addr = nth_host(pool, cursor).ok_or(StoreError::PoolExhausted)?;
            let ip_key = self.key(&format!("by-ip/{ip}"));

            let grant = Grant {
                ip,
                roles: record.roles.clone(),
            };
            let used = TokenRecord {
                roles: record.roles.clone(),
                used_by: Some(identity.hex()),
            };
            let cursor_guard = if cursor_rev == 0 {
                Compare::create_revision(cursor_key.as_str(), CompareOp::Equal, 0)
            } else {
                Compare::mod_revision(cursor_key.as_str(), CompareOp::Equal, cursor_rev)
            };

            let txn = Txn::new()
                .when([
                    Compare::create_revision(id_key.as_str(), CompareOp::Equal, 0),
                    Compare::create_revision(ip_key.as_str(), CompareOp::Equal, 0),
                    Compare::mod_revision(token_key.as_str(), CompareOp::Equal, token_rev),
                    cursor_guard,
                ])
                .and_then([
                    TxnOp::put(id_key.as_str(), encode(&grant), None),
                    TxnOp::put(ip_key.as_str(), identity.hex(), None),
                    TxnOp::put(token_key.as_str(), encode(&used), None),
                    TxnOp::put(cursor_key.as_str(), (cursor + 1).to_string(), None),
                ]);

            let resp = self.client.clone().txn(txn).await.map_err(write_err)?;
            if resp.succeeded() {
                return Ok(grant);
            }
            // Someone else moved first (cursor, token, or our own earlier attempt): re-read.
            tracing::debug!("allocation transaction lost a race; retrying");
        }
        Err(StoreError::Backend(
            "too much contention on the allocation cursor".into(),
        ))
    }

    async fn lookup(&self, identity: IdentityId) -> Result<Option<Grant>, StoreError> {
        // etcd reads are linearizable by default.
        match self
            .get(&self.key(&format!("by-id/{}", identity.hex())))
            .await?
        {
            (Some(v), _) => Ok(Some(decode(&v)?)),
            (None, _) => Ok(None),
        }
    }

    async fn add_token(&self, token: TokenHash, roles: Vec<Role>) -> Result<(), StoreError> {
        let key = self.key(&format!("tokens/{}", token.hex()));
        // Never overwrite an existing (possibly used) token.
        let txn = Txn::new()
            .when([Compare::create_revision(key.as_str(), CompareOp::Equal, 0)])
            .and_then([TxnOp::put(
                key.as_str(),
                encode(&TokenRecord {
                    roles,
                    used_by: None,
                }),
                None,
            )]);
        let resp = self.client.clone().txn(txn).await.map_err(write_err)?;
        if resp.succeeded() {
            Ok(())
        } else {
            Err(StoreError::TokenRejected)
        }
    }

    async fn ready(&self) -> bool {
        // A linearizable read needs a leader and a majority.
        self.get(&self.key("cursor")).await.is_ok()
    }
}
