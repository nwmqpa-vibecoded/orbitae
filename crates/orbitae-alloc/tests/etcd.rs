//! Allocator against a real etcd. Needs `--features etcd` and a running etcd:
//!
//! ```sh
//! devenv up            # starts etcd on 127.0.0.1:2379
//! cargo test -p orbitae-alloc --features etcd --test etcd
//! ```
//!
//! Skips (passes) when `ORBITAE_ETCD` is unset.
#![cfg(feature = "etcd")]

use std::collections::HashSet;
use std::sync::Arc;

use orbitae_alloc::etcd::EtcdStore;
use orbitae_alloc::{AllocError, AllocStore, Allocator, TokenHash};
use orbitae_core::{IdentityId, Role};

async fn allocator(test: &str) -> Option<Allocator<EtcdStore>> {
    let endpoint = std::env::var("ORBITAE_ETCD").ok()?;
    // Fresh prefix per test *and* run. A timestamp alone is not enough: tests
    // run in parallel and macOS clocks only tick in microseconds.
    let prefix = format!(
        "/orbitae-test/{test}/{}-{}/",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let store = EtcdStore::connect(&[endpoint], Some(&prefix))
        .await
        .expect("connect to etcd");
    Some(Allocator::new(store, "10.100.0.0/24".parse().unwrap()))
}

#[tokio::test]
async fn etcd_idempotent_and_single_use() {
    let Some(a) = allocator("single-use").await else {
        return;
    };
    a.store()
        .add_token(TokenHash::of("t1"), vec![Role::Worker])
        .await
        .unwrap();

    let g1 = a
        .allocate(IdentityId([1; 32]), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    let g2 = a
        .allocate(IdentityId([1; 32]), TokenHash::of("t1"), &[Role::Worker])
        .await
        .unwrap();
    assert_eq!(g1, g2);
    assert_eq!(
        a.allocate(IdentityId([2; 32]), TokenHash::of("t1"), &[])
            .await,
        Err(AllocError::Forbidden)
    );
    // Tokens can't be overwritten once they exist.
    assert!(
        a.store()
            .add_token(TokenHash::of("t1"), vec![Role::K8sServer])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn etcd_concurrent_joins_never_share_an_ip() {
    let Some(a) = allocator("concurrent").await else {
        return;
    };
    let a = Arc::new(a);
    for i in 0..40u8 {
        a.store()
            .add_token(TokenHash::of(&format!("t{i}")), vec![])
            .await
            .unwrap();
    }
    let tasks: Vec<_> = (0..40u8)
        .map(|i| {
            let a = a.clone();
            tokio::spawn(async move {
                a.allocate(IdentityId([i; 32]), TokenHash::of(&format!("t{i}")), &[])
                    .await
                    .unwrap()
                    .ip
            })
        })
        .collect();
    let mut seen = HashSet::new();
    for t in tasks {
        assert!(seen.insert(t.await.unwrap()));
    }
    assert!(a.store().ready().await);
}
