//! Roadmap step 2: allocator invariants against the in-memory store.
//! `tests/etcd.rs` runs the store-level scenarios against a real etcd (`--features etcd`).

use std::collections::HashSet;
use std::sync::Arc;

use ipnet::Ipv4Net;
use orbitae_alloc::mem::MemStore;
use orbitae_alloc::{AllocError, AllocStore, Allocator, TokenHash};
use orbitae_core::{IdentityId, Role};

fn id(n: u8) -> IdentityId {
    IdentityId([n; 32])
}

fn pool() -> Ipv4Net {
    "10.100.0.0/24".parse().unwrap()
}

async fn allocator_with_tokens(tokens: &[(&str, Vec<Role>)]) -> Allocator<MemStore> {
    let store = MemStore::new();
    for (t, roles) in tokens {
        store
            .add_token(TokenHash::of(t), roles.clone())
            .await
            .unwrap();
    }
    Allocator::new(store, pool())
}

#[tokio::test]
async fn same_identity_gets_same_ip() {
    let a = allocator_with_tokens(&[("t1", vec![Role::Worker])]).await;
    let first = a
        .allocate(id(1), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    let again = a
        .allocate(id(1), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(first.ip.to_string(), "10.100.0.1");
}

#[tokio::test]
async fn token_is_single_use_across_identities() {
    let a = allocator_with_tokens(&[("t1", vec![Role::Worker])]).await;
    a.allocate(id(1), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    assert_eq!(
        a.allocate(id(2), TokenHash::of("t1"), &[Role::Worker])
            .await,
        Err(AllocError::Forbidden)
    );
}

#[tokio::test]
async fn unknown_token_is_rejected() {
    let a = allocator_with_tokens(&[]).await;
    assert_eq!(
        a.allocate(id(1), TokenHash::of("nope"), &[]).await,
        Err(AllocError::Forbidden)
    );
}

#[tokio::test]
async fn worker_token_cannot_request_server_role() {
    let a = allocator_with_tokens(&[("home", vec![Role::Worker])]).await;
    assert_eq!(
        a.allocate(id(1), TokenHash::of("home"), &[Role::K8sServer])
            .await,
        Err(AllocError::RolesNotAllowed)
    );
}

#[tokio::test]
async fn minority_answers_unavailable_and_commits_nothing() {
    let a = allocator_with_tokens(&[("t1", vec![Role::Worker])]).await;
    a.store().set_quorum(false);
    assert!(!a.store().ready().await);
    assert_eq!(
        a.allocate(id(1), TokenHash::of("t1"), &[]).await,
        Err(AllocError::Unavailable)
    );

    a.store().set_quorum(true);
    assert_eq!(a.store().allocation_count(), 0);
    // The token is still usable once back in the majority.
    a.allocate(id(1), TokenHash::of("t1"), &[]).await.unwrap();
}

#[tokio::test]
async fn lost_reply_after_commit_returns_same_ip_not_a_new_one() {
    let a = allocator_with_tokens(&[("t1", vec![Role::Worker])]).await;
    a.store().lose_next_reply();
    let grant = a
        .allocate(id(1), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    assert_eq!(
        a.store().allocation_count(),
        1,
        "an ambiguous outcome must not allocate twice"
    );

    // A client-side retry (new request) also gets the same IP.
    assert_eq!(
        a.allocate(id(1), TokenHash::of("t1"), &[Role::Worker])
            .await
            .unwrap(),
        grant
    );
}

#[tokio::test]
async fn concurrent_joins_never_share_an_ip() {
    let tokens: Vec<(String, Vec<Role>)> = (0..100)
        .map(|i| (format!("t{i}"), vec![Role::Worker]))
        .collect();
    let refs: Vec<(&str, Vec<Role>)> = tokens
        .iter()
        .map(|(t, r)| (t.as_str(), r.clone()))
        .collect();
    let a = Arc::new(allocator_with_tokens(&refs).await);

    let mut tasks = Vec::new();
    for i in 0..100u8 {
        let a = a.clone();
        tasks.push(tokio::spawn(async move {
            // Each node retries its own request a few times, as real clients do.
            let mut ips = Vec::new();
            for _ in 0..3 {
                ips.push(
                    a.allocate(id(i), TokenHash::of(&format!("t{i}")), &[])
                        .await
                        .unwrap()
                        .ip,
                );
            }
            ips
        }));
    }

    let mut seen = HashSet::new();
    for t in tasks {
        let ips = t.await.unwrap();
        assert!(
            ips.windows(2).all(|w| w[0] == w[1]),
            "an identity's IP changed between retries"
        );
        assert!(
            seen.insert(ips[0]),
            "IP {} handed to two identities",
            ips[0]
        );
    }
    assert_eq!(seen.len(), 100);
}

#[tokio::test]
async fn pool_exhaustion_is_reported() {
    let store = MemStore::new();
    for t in ["a", "b", "c"] {
        store.add_token(TokenHash::of(t), vec![]).await.unwrap();
    }
    let a = Allocator::new(store, "10.100.0.0/30".parse().unwrap()); // 2 hosts
    a.allocate(id(1), TokenHash::of("a"), &[]).await.unwrap();
    a.allocate(id(2), TokenHash::of("b"), &[]).await.unwrap();
    assert_eq!(
        a.allocate(id(3), TokenHash::of("c"), &[]).await,
        Err(AllocError::Exhausted)
    );
}
