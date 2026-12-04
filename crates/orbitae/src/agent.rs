//! Node agent: bring `wg0` up from the certificate, then converge peers.
//!
//! Each tick:
//! 1. (every `ttl/3`) sign an announcement and POST it to every lighthouse;
//! 2. pull `/v1/peers` from every lighthouse and merge into a **local**
//!    registry, verifying each record against our CA (lighthouses are relays,
//!    not authorities). If every lighthouse is unreachable we keep what we
//!    have until it expires, so the data plane survives a lighthouse outage;
//! 3. registry → [`Remote`]s → [`PathTable`] → [`orbitae_wg::plan`] → backend.
//!
//! TODO (next milestones, see README):
//! - lighthouses: use the WireGuard-observed endpoint (real NAT port) rather
//!   than HTTP source IP + announced port
//! - relay forwarding on lighthouses (ip_forward + firewall)
//! - sd-notify READY once wg0 is up with a valid certificate

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ipnet::Ipv4Net;
use orbitae_core::{Announcement, NodeCert, NodeKeys, Registry, Role, SignedAnnouncement};
use orbitae_nat::{Config, PathTable, Remote};
use orbitae_wg::{Backend, FakeBackend, Peer, PeerStats, PublicKey};

use crate::api::{AnnounceRequest, PeersResponse, decode_record, encode_record};
use crate::state::NodeState;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "/var/lib/orbitae")]
    state_dir: PathBuf,
    #[arg(long, default_value = "wg0")]
    interface: String,
    #[arg(long, default_value_t = 51830)]
    listen_port: u16,
    #[arg(long, default_value = "10.100.0.0/16")]
    mesh: Ipv4Net,
    /// WireGuard MTU (1420 is the WireGuard default; flannel VXLAN subtracts 50).
    #[arg(long, default_value_t = 1420)]
    mtu: u32,
    /// Run the control loop against an in-memory interface (no root, any OS).
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value_t = 5)]
    tick_secs: u64,
    /// Lighthouse API base URLs (repeatable or comma-separated).
    #[arg(long = "lighthouse", env = "ORBITAE_LIGHTHOUSE", value_delimiter = ',')]
    lighthouses: Vec<String>,
    /// Extra endpoints to announce, e.g. a LAN or static public address.
    #[arg(long = "advertise", value_delimiter = ',')]
    advertise: Vec<SocketAddr>,
    /// Announcement lifetime; re-announced every third of it.
    #[arg(long, default_value_t = 300)]
    announce_ttl: u32,
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let state = NodeState::new(&args.state_dir);
    let keys = state.load_or_create_keys()?;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (cert, ca_pem) = state.load_cert(now)?;
    tracing::info!(node = %cert.name, ip = %cert.mesh_ip, roles = ?cert.roles, "starting agent");

    let mut backend: Box<dyn Backend + Send> = if args.dry_run {
        Box::new(FakeBackend::default())
    } else {
        kernel_backend(&args, &keys, &cert)?
    };

    // Lighthouses relay for nodes that can't reach each other directly.
    let is_relay = cert.has_role(Role::Lighthouse);
    let mut paths = if is_relay {
        PathTable::hub(Config::default(), keys.wg_public(), args.mesh)
    } else {
        PathTable::new(Config::default(), keys.wg_public(), args.mesh)
    };
    #[cfg(target_os = "linux")]
    if is_relay && !args.dry_run {
        crate::relay::enable(&args.interface)?;
    }
    let result = control_loop(
        &args,
        &state,
        &keys,
        &cert,
        &ca_pem,
        &mut *backend,
        &mut paths,
    )
    .await;
    #[cfg(target_os = "linux")]
    if is_relay && !args.dry_run {
        crate::relay::disable();
    }
    result
}

/// Resolves on Ctrl-C or SIGTERM (systemd stop).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

async fn control_loop(
    args: &Args,
    state: &NodeState,
    keys: &NodeKeys,
    cert: &NodeCert,
    ca_pem: &str,
    backend: &mut (dyn Backend + Send),
    paths: &mut PathTable,
) -> anyhow::Result<()> {
    let mut registry = Registry::new();
    let mut observed: HashMap<String, IpAddr> = HashMap::new();
    let mut next_announce = 0i64;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    if args.lighthouses.is_empty() {
        tracing::warn!("no --lighthouse given: this node will not find any peers");
    }
    let mut ticker = tokio::time::interval(Duration::from_secs(args.tick_secs));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = &mut shutdown => {
                tracing::info!("shutting down");
                return Ok(());
            }
        }
        let unix = time::OffsetDateTime::now_utc().unix_timestamp();
        if unix >= next_announce {
            let rec = sign_announcement(state, keys, cert, args, unix)?;
            announce(&client, &args.lighthouses, &rec).await;
            next_announce = unix + i64::from(args.announce_ttl / 3).max(1);
        }
        for base in &args.lighthouses {
            fetch(&client, base, ca_pem, unix, &mut registry, &mut observed).await;
        }
        registry.expire(unix);
        observed.retain(|node, _| registry.get(node).is_some());
        let remotes = remotes(&registry, &observed, &cert.name);
        let current = backend.peers()?;
        let stats: BTreeMap<PublicKey, PeerStats> = current
            .iter()
            .map(|(p, s)| (p.public_key, s.clone()))
            .collect();
        let peers: Vec<Peer> = current.into_iter().map(|(p, _)| p).collect();

        let now = time::OffsetDateTime::now_utc().unix_timestamp() as u64;
        let desired = paths.tick(now, &remotes, &stats);
        let steps = orbitae_wg::plan(&peers, &desired)?;
        if !steps.is_empty() {
            tracing::info!(steps = steps.len(), "applying WireGuard changes");
            backend.apply(&steps)?;
        }
    }
}

fn sign_announcement(
    state: &NodeState,
    keys: &NodeKeys,
    cert: &NodeCert,
    args: &Args,
    now: i64,
) -> anyhow::Result<SignedAnnouncement> {
    let ann = Announcement {
        node: cert.name.clone(),
        // Persisted before use: a restart never reuses a sequence number.
        seq: state.next_seq()?,
        issued_at: now,
        ttl_secs: args.announce_ttl,
        wg_pubkey: keys.wg_public(),
        wg_port: args.listen_port,
        endpoints: args.advertise.clone(),
    };
    Ok(SignedAnnouncement::sign(keys, cert, &ann)?)
}

async fn announce(client: &reqwest::Client, lighthouses: &[String], rec: &SignedAnnouncement) {
    let body = AnnounceRequest {
        record: encode_record(rec),
    };
    for base in lighthouses {
        let url = format!("{}/v1/announce", base.trim_end_matches('/'));
        match client.post(&url).json(&body).send().await {
            Ok(r) if r.status().is_success() => tracing::debug!(lighthouse = %base, "announced"),
            Ok(r) => tracing::warn!(lighthouse = %base, status = %r.status(), "announce refused"),
            Err(e) => tracing::warn!(lighthouse = %base, error = %e, "announce failed"),
        }
    }
}

/// Merge one lighthouse's table into our registry. Every record is verified
/// here; a lighthouse can withhold records but not forge or alter them.
async fn fetch(
    client: &reqwest::Client,
    base: &str,
    ca_pem: &str,
    now: i64,
    registry: &mut Registry,
    observed: &mut HashMap<String, IpAddr>,
) {
    let url = format!("{}/v1/peers", base.trim_end_matches('/'));
    let table = match client.get(&url).send().await {
        Ok(r) => r.json::<PeersResponse>().await,
        Err(e) => Err(e),
    };
    let table = match table {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(lighthouse = %base, error = %e, "fetching peers failed");
            return;
        }
    };
    for p in table.peers {
        let rec = match decode_record(&p.record) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(lighthouse = %base, error = %e, "undecodable record");
                continue;
            }
        };
        match rec.verify(ca_pem, now) {
            Ok((_, ann)) => {
                let node = ann.node.clone();
                // Stale is fine (another lighthouse already gave us this one).
                if registry.merge(rec, ca_pem, now).is_ok()
                    && let Some(ip) = p.observed_ip
                {
                    observed.insert(node, ip);
                }
            }
            Err(e) => tracing::warn!(lighthouse = %base, error = %e, "dropping invalid record"),
        }
    }
}

/// Registry entries → path-selection input. Candidate order: the address a
/// lighthouse saw (works through port-preserving NATs), then announced ones.
pub(crate) fn remotes(
    registry: &Registry,
    observed: &HashMap<String, IpAddr>,
    me: &str,
) -> Vec<Remote> {
    let mut out: Vec<Remote> = registry
        .iter()
        .filter(|e| e.announcement.node != me)
        .map(|e| {
            let ann = &e.announcement;
            let mut endpoints = Vec::new();
            if let Some(ip) = observed.get(&ann.node) {
                endpoints.push(SocketAddr::new(*ip, ann.wg_port));
            }
            for ep in &ann.endpoints {
                if !endpoints.contains(ep) {
                    endpoints.push(*ep);
                }
            }
            Remote {
                public_key: e.cert.wg_pubkey,
                mesh_ip: e.cert.mesh_ip,
                endpoints,
                is_lighthouse: e.cert.has_role(Role::Lighthouse),
            }
        })
        .collect();
    out.sort_by_key(|r| r.mesh_ip);
    out
}

#[cfg(target_os = "linux")]
fn kernel_backend(
    args: &Args,
    keys: &orbitae_core::NodeKeys,
    cert: &orbitae_core::NodeCert,
) -> anyhow::Result<Box<dyn Backend + Send>> {
    let address = ipnet::IpNet::new(cert.mesh_ip.into(), args.mesh.prefix_len())?;
    let backend = orbitae_wg::linux::KernelBackend::up(
        &args.interface,
        *keys.wg_secret_bytes(),
        args.listen_port,
        address,
        Some(args.mtu),
    )?;
    tracing::info!(interface = %args.interface, %address, "WireGuard interface up");
    Ok(Box::new(backend))
}

#[cfg(not(target_os = "linux"))]
fn kernel_backend(
    _: &Args,
    _: &orbitae_core::NodeKeys,
    _: &orbitae_core::NodeCert,
) -> anyhow::Result<Box<dyn Backend + Send>> {
    anyhow::bail!("kernel WireGuard is Linux-only; use --dry-run on this OS")
}
