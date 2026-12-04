//! Real kernel WireGuard (Linux, root or CAP_NET_ADMIN).
//! Opt-in: `ORBITAE_KERNEL_TEST=1` (run by `scripts/vm-test.sh` in a Kiri VM).
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;

use ipnet::IpNet;
use orbitae_wg::linux::KernelBackend;
use orbitae_wg::{Backend, Peer, plan};

fn peer(k: u8, nets: &[&str], endpoint: Option<&str>) -> Peer {
    Peer {
        public_key: [k; 32],
        endpoint: endpoint.map(|e| e.parse().unwrap()),
        allowed_ips: nets
            .iter()
            .map(|n| n.parse().unwrap())
            .collect::<BTreeSet<IpNet>>(),
        keepalive: endpoint.map(|_| 25),
    }
}

fn converge(b: &mut KernelBackend, desired: &[Peer]) {
    let current: Vec<Peer> = b.peers().unwrap().into_iter().map(|(p, _)| p).collect();
    b.apply(&plan(&current, desired).unwrap()).unwrap();
    let got: Vec<Peer> = b.peers().unwrap().into_iter().map(|(p, _)| p).collect();
    assert_eq!(got.len(), desired.len(), "kernel has {got:?}");
    for want in desired {
        let have = got
            .iter()
            .find(|p| p.public_key == want.public_key)
            .expect("peer in kernel");
        assert!(
            want.satisfied_by(have),
            "kernel {have:?} does not satisfy {want:?}"
        );
    }
    // Converged means a second plan is empty.
    assert!(plan(&got, desired).unwrap().is_empty(), "not converged");
}

#[test]
fn kernel_backend_converges_and_switches_paths() {
    if std::env::var("ORBITAE_KERNEL_TEST").is_err() {
        eprintln!("skipped: set ORBITAE_KERNEL_TEST=1 (needs root)");
        return;
    }
    let mut b = KernelBackend::up(
        "orbtest0",
        [42; 32],
        51899,
        "10.199.0.1/16".parse().unwrap(),
        Some(1420),
    )
    .unwrap();

    // Lighthouse + a home node reached directly.
    converge(
        &mut b,
        &[
            peer(1, &["10.199.0.2/32"], Some("203.0.113.1:51820")),
            peer(9, &["10.199.0.9/32"], Some("198.51.100.9:40000")),
        ],
    );
    // Home node falls back to the relay: its /32 moves to the lighthouse.
    converge(
        &mut b,
        &[
            peer(
                1,
                &["10.199.0.2/32", "10.199.0.9/32", "10.199.0.0/16"],
                Some("203.0.113.1:51820"),
            ),
            peer(9, &[], None),
        ],
    );
    // And the home node disappears.
    converge(
        &mut b,
        &[peer(1, &["10.199.0.2/32"], Some("203.0.113.1:51820"))],
    );

    b.down("orbtest0").unwrap();
}
