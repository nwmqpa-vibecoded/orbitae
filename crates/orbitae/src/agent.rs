//! Node agent: bring `wg0` up from the certificate, then converge peers.
//!
//! Each tick:
//! 0. once a third of the certificate's lifetime remains, renew it with any
//!    lighthouse (same identity, same IP), then re-announce at once;
//! 1. (every `ttl/3`) sign an announcement and POST it to every lighthouse;
//! 2. pull `/v1/peers` from every lighthouse and merge into a **local**
//!    registry, verifying each record against our CA (lighthouses are relays,
//!    not authorities). If every lighthouse is unreachable we keep what we
//!    have until it expires, so the data plane survives a lighthouse outage;
//! 3. registry → [`Remote`]s → [`PathTable`] → [`orbitae_wg::plan`] → backend.
//!
//! Lighthouse agents (hub mode) also publish, signed, the endpoint their
//! kernel sees each node's WireGuard packets come from: the node's real NAT
//! mapping, port included. Nodes try those first when punching.
//! - relay forwarding on lighthouses (ip_forward + firewall)
//! - sd-notify READY once wg0 is up with a valid certificate

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::Ipv4Net;
use orbitae_core::{
    Announcement, NodeCert, NodeKeys, Observation, ObservationSet, Registry, Role,
    SignedAnnouncement, SignedObservation,
};
use orbitae_nat::{Config, PathState, PathTable, Remote};
use orbitae_wg::{Backend, FakeBackend, Peer, PeerStats, PublicKey};

use crate::api::{
    AnnounceRequest, ObservationsRequest, PeersResponse, decode_observation, decode_record,
    encode_observation, encode_record,
};

/// Observations live this long; hubs republish every third of it, or at once
/// when an endpoint changes.
const OBSERVATION_TTL: u32 = 120;
/// Only report endpoints proven by a handshake this recent.
const OBSERVATION_FRESH_SECS: u64 = 180;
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
    /// Renew this many seconds before expiry (default: a third of the lifetime).
    #[arg(long)]
    renew_before_secs: Option<i64>,
    /// CA of the lighthouse API's TLS certificate (default: the one saved at
    /// enrolment, else public web roots).
    #[arg(long, env = "ORBITAE_LIGHTHOUSE_CA")]
    lighthouse_ca: Option<PathBuf>,
    /// Relay hubs: also forward between the mesh and these prefixes (a
    /// Kubernetes pod network on this node). Repeatable or comma-separated.
    #[arg(long = "relay-allow", value_delimiter = ',')]
    relay_allow: Vec<ipnet::IpNet>,
    /// Serve Prometheus metrics on this address (`GET /metrics`). Off by
    /// default; keep it away from the public network.
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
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
        crate::relay::enable(&args.interface, &args.relay_allow)?;
    }
    let result = control_loop(
        &args,
        &state,
        &keys,
        cert,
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
    mut cert: NodeCert,
    ca_pem: &str,
    backend: &mut (dyn Backend + Send),
    paths: &mut PathTable,
) -> anyhow::Result<()> {
    let mut registry = Registry::new();
    let mut observed: HashMap<String, IpAddr> = HashMap::new();
    let mut seen = ObservationSet::default();
    let mut published: BTreeMap<PublicKey, SocketAddr> = BTreeMap::new();
    let mut next_publish = 0i64;
    let mut next_announce = 0i64;
    let mut next_renew = 0i64;
    let mut renew_failures = 0u32;
    // Until a lighthouse has answered, our registry is empty, not "everyone
    // left": reconciling then would remove the peers a restart kept.
    let mut synced = false;
    // What the lighthouses last served, from before a restart: enough to
    // rejoin the mesh while none of them answers.
    let cache_path = state.dir.join("peers.json");
    let started = time::OffsetDateTime::now_utc().unix_timestamp();
    if let Some(table) = crate::cache::load(&cache_path, ca_pem, started) {
        tracing::info!(
            peers = table.registry.len(),
            "restored the last known peers"
        );
        (registry, observed, seen) = (table.registry, table.observed, table.seen);
        synced = true;
    }
    let mut saved: Vec<u8> = Vec::new();
    // Since when a lighthouse has been answering without a gap.
    let mut answering_since: Option<i64> = None;
    let tls_ca = crate::tls::lighthouse_ca(args.lighthouse_ca.as_deref(), &state.dir)?;
    let client = crate::tls::client(tls_ca.as_deref(), Duration::from_secs(3))?;
    if args.lighthouses.is_empty() {
        tracing::warn!("no --lighthouse given: this node will not find any peers");
    }
    // What the last tick saw, for the metrics listener.
    let scrape = Arc::new(Mutex::new(String::new()));
    if let Some(listen) = args.metrics_listen {
        let scrape = scrape.clone();
        crate::metrics::serve(
            listen,
            Arc::new(move || {
                let text = scrape.lock().unwrap_or_else(|e| e.into_inner()).clone();
                Box::pin(async move { text })
            }),
        )
        .await?;
    }
    let mut last_sync = 0i64;
    let mut up: BTreeMap<&str, bool> = BTreeMap::new();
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
        if unix >= cert.renew_at(args.renew_before_secs) && unix >= next_renew {
            match crate::state::renew(&args.lighthouses, &state.dir, args.lighthouse_ca.as_deref())
                .await
            {
                Ok(new) => {
                    tracing::info!(
                        valid_for_secs = new.not_after_unix - unix,
                        "certificate renewed"
                    );
                    if new.roles != cert.roles {
                        tracing::warn!(
                            old = ?cert.roles, new = ?new.roles,
                            "roles changed on renewal; restart the agent to apply"
                        );
                    }
                    cert = new;
                    renew_failures = 0;
                    // Peers should see the new certificate now: re-announce,
                    // and re-sign observations (hubs).
                    next_announce = 0;
                    next_publish = 0;
                }
                Err(e) => {
                    let wait = (30i64 << renew_failures.min(5)).min(600);
                    renew_failures += 1;
                    next_renew = unix + wait;
                    let left = cert.not_after_unix - unix;
                    if left > 0 {
                        tracing::warn!(error = %e, expires_in_secs = left, retry_in_secs = wait, "certificate renewal failed");
                    } else {
                        tracing::error!(error = %e, "certificate EXPIRED: peers will drop this node; re-enrol");
                    }
                }
            }
        }
        if unix >= next_announce {
            let rec = sign_announcement(state, keys, &cert, args, unix)?;
            announce(&client, &args.lighthouses, &rec).await;
            next_announce = unix + i64::from(args.announce_ttl / 3).max(1);
        }
        let mut answered = false;
        for base in &args.lighthouses {
            let ok = fetch(
                &client,
                base,
                ca_pem,
                unix,
                &mut registry,
                &mut observed,
                &mut seen,
            )
            .await;
            up.insert(base, ok);
            answered |= ok;
        }
        synced |= answered;
        if answered {
            last_sync = unix;
        }
        // Records age out when the lighthouses stop vouching for a node, not
        // when they stop answering: with no lighthouse reachable (an outage
        // of the endpoint, which the lighthouses themselves may need to
        // recover through) the last-known peers stay, or the mesh would
        // vanish with the control plane. A lighthouse that just came back
        // has an empty table until nodes announce again, so nothing expires
        // before it has answered for half an announcement lifetime.
        answering_since = answered.then(|| answering_since.unwrap_or(unix));
        if answering_since.is_some_and(|t| unix - t >= i64::from(args.announce_ttl / 2)) {
            registry.expire(unix);
            seen.expire(unix);
        }
        observed.retain(|node, _| registry.get(node).is_some());
        if answered && !registry.is_empty() {
            let table = crate::cache::encode(&registry, &observed, &seen);
            let bytes = serde_json::to_vec(&table)?;
            if bytes != saved {
                match crate::cache::save(&cache_path, table, unix) {
                    Ok(()) => saved = bytes,
                    Err(e) => tracing::warn!(error = %e, "could not save the peer cache"),
                }
            }
        }
        let remotes = remotes(&registry, &observed, &seen, &cert.name);
        let current = backend.peers()?;
        let stats: BTreeMap<PublicKey, PeerStats> = current
            .iter()
            .map(|(p, s)| (p.public_key, s.clone()))
            .collect();

        if paths.is_hub() {
            let now_seen = observed_endpoints(&stats);
            if now_seen != published || unix >= next_publish {
                let recs = now_seen
                    .iter()
                    .map(|(k, ep)| sign_observation(keys, &cert, *k, *ep, unix))
                    .collect::<anyhow::Result<Vec<_>>>()?;
                publish(&client, &args.lighthouses, &recs).await;
                published = now_seen;
                next_publish = unix + i64::from(OBSERVATION_TTL / 3);
            }
        }
        if args.metrics_listen.is_some() {
            let text = render_metrics(&Snapshot {
                cert: &cert,
                registry: &registry,
                lighthouses: &up,
                last_sync,
                stats: &stats,
                paths,
            });
            *scrape.lock().unwrap_or_else(|e| e.into_inner()) = text;
        }
        if !synced {
            continue;
        }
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

/// What one tick knows, for the metrics.
struct Snapshot<'a> {
    cert: &'a NodeCert,
    registry: &'a Registry,
    lighthouses: &'a BTreeMap<&'a str, bool>,
    /// When a lighthouse last answered (0: not since the agent started).
    last_sync: i64,
    /// The peers on the interface, as the kernel reports them.
    stats: &'a BTreeMap<PublicKey, PeerStats>,
    paths: &'a PathTable,
}

fn render_metrics(s: &Snapshot) -> String {
    let mut t = crate::metrics::Text::default();
    t.family("orbitae_agent_info", "gauge", "This node.");
    t.sample(
        "orbitae_agent_info",
        &[
            ("node", &s.cert.name),
            ("mesh_ip", &s.cert.mesh_ip.to_string()),
            ("version", env!("CARGO_PKG_VERSION")),
        ],
        1,
    );
    t.gauge(
        "orbitae_agent_certificate_expiry_timestamp_seconds",
        "When this node's mesh certificate expires.",
        s.cert.not_after_unix,
    );
    t.family(
        "orbitae_agent_lighthouse_up",
        "gauge",
        "Whether the last fetch from this lighthouse worked.",
    );
    for (url, up) in s.lighthouses {
        t.sample(
            "orbitae_agent_lighthouse_up",
            &[("lighthouse", url)],
            u8::from(*up),
        );
    }
    t.gauge(
        "orbitae_agent_last_sync_timestamp_seconds",
        "When a lighthouse last answered (0: not since the agent started).",
        s.last_sync,
    );
    t.gauge(
        "orbitae_agent_registry_nodes",
        "Nodes this agent knows, itself included.",
        s.registry.len(),
    );
    t.gauge(
        "orbitae_agent_wireguard_peers",
        "Peers configured on the interface.",
        s.stats.len(),
    );

    let others = || s.registry.iter().filter(|e| e.cert.name != s.cert.name);
    t.family(
        "orbitae_agent_peer_handshake_age_seconds",
        "gauge",
        "Time since the last WireGuard handshake with a peer (absent: none yet).",
    );
    for e in others() {
        let age = s
            .stats
            .get(&e.cert.wg_pubkey)
            .and_then(|p| p.handshake_age_secs);
        if let Some(age) = age {
            t.sample(
                "orbitae_agent_peer_handshake_age_seconds",
                &[("peer", &e.cert.name)],
                age,
            );
        }
    }
    // Relays reach every node directly, and have no path states to report.
    if !s.paths.is_hub() {
        t.family(
            "orbitae_agent_peer_path",
            "gauge",
            "How a peer is being reached (1 for the current state).",
        );
        for e in others() {
            let state = match s.paths.state(&e.cert.wg_pubkey) {
                Some(PathState::Direct { .. }) => "direct",
                Some(PathState::Relayed { .. }) => "relayed",
                Some(PathState::Punching { .. }) => "punching",
                None => continue,
            };
            t.sample(
                "orbitae_agent_peer_path",
                &[("peer", &e.cert.name), ("state", state)],
                1,
            );
        }
    }
    t.finish()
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
        // Persisted before use: a restart never reuses a sequence number, and
        // a reinstall starts past the old ones.
        seq: state.next_seq(now)?,
        issued_at: now,
        ttl_secs: args.announce_ttl,
        wg_pubkey: keys.wg_public(),
        wg_port: args.listen_port,
        endpoints: args.advertise.clone(),
    };
    Ok(SignedAnnouncement::sign(keys, cert, &ann)?)
}

/// Endpoints the kernel learned from recent authenticated handshakes.
fn observed_endpoints(stats: &BTreeMap<PublicKey, PeerStats>) -> BTreeMap<PublicKey, SocketAddr> {
    stats
        .iter()
        .filter(|(_, s)| {
            s.handshake_age_secs
                .is_some_and(|a| a < OBSERVATION_FRESH_SECS)
        })
        .filter_map(|(k, s)| s.observed_endpoint.map(|ep| (*k, ep)))
        .collect()
}

fn sign_observation(
    keys: &NodeKeys,
    cert: &NodeCert,
    subject: PublicKey,
    endpoint: SocketAddr,
    now: i64,
) -> anyhow::Result<SignedObservation> {
    let obs = Observation {
        observer: cert.name.clone(),
        subject,
        endpoint,
        observed_at: now,
        ttl_secs: OBSERVATION_TTL,
    };
    Ok(SignedObservation::sign(keys, cert, &obs)?)
}

async fn publish(client: &reqwest::Client, lighthouses: &[String], recs: &[SignedObservation]) {
    if recs.is_empty() {
        return;
    }
    let body = ObservationsRequest {
        records: recs.iter().map(encode_observation).collect(),
    };
    for base in lighthouses {
        let url = format!("{}/v1/observations", base.trim_end_matches('/'));
        match client.post(&url).json(&body).send().await {
            Ok(r) if r.status().is_success() => {
                tracing::debug!(lighthouse = %base, n = recs.len(), "published observations")
            }
            Ok(r) => {
                tracing::warn!(lighthouse = %base, status = %r.status(), "observations refused")
            }
            Err(e) => {
                tracing::warn!(lighthouse = %base, error = %e, "publishing observations failed")
            }
        }
    }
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

/// The registry as the lighthouses serve it, every record verified against
/// our mesh CA: `(name, mesh IP, roles)`, sorted by IP. Fails if no
/// lighthouse answered (an empty list would read as "nobody is there").
pub async fn list_peers(
    lighthouses: &[String],
    state_dir: &std::path::Path,
    lighthouse_ca: Option<&std::path::Path>,
    role: Option<Role>,
) -> anyhow::Result<Vec<(String, std::net::Ipv4Addr, String)>> {
    let state = NodeState::new(state_dir);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (_, ca_pem) = state.load_cert(now)?;
    let tls_ca = crate::tls::lighthouse_ca(lighthouse_ca, state_dir)?;
    let client = crate::tls::client(tls_ca.as_deref(), Duration::from_secs(5))?;
    let mut registry = Registry::new();
    let mut observed = HashMap::new();
    let mut seen = ObservationSet::default();
    let mut answered = false;
    for base in lighthouses {
        answered |= fetch(
            &client,
            base,
            &ca_pem,
            now,
            &mut registry,
            &mut observed,
            &mut seen,
        )
        .await;
    }
    anyhow::ensure!(answered, "no lighthouse answered");
    registry.expire(now);
    let mut out: Vec<_> = registry
        .iter()
        .filter(|e| role.is_none_or(|r| e.cert.has_role(r)))
        .map(|e| {
            (
                e.cert.name.clone(),
                e.cert.mesh_ip,
                Role::join(&e.cert.roles),
            )
        })
        .collect();
    out.sort_by_key(|(_, ip, _)| *ip);
    Ok(out)
}

/// Merge one lighthouse's table into our registry (false if it didn't answer). Every record is verified
/// here; a lighthouse can withhold records but not forge or alter them.
async fn fetch(
    client: &reqwest::Client,
    base: &str,
    ca_pem: &str,
    now: i64,
    registry: &mut Registry,
    observed: &mut HashMap<String, IpAddr>,
    seen: &mut ObservationSet,
) -> bool {
    let url = format!("{}/v1/peers", base.trim_end_matches('/'));
    let table = match client.get(&url).send().await {
        Ok(r) => r.json::<PeersResponse>().await,
        Err(e) => Err(e),
    };
    let table = match table {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(lighthouse = %base, error = %e, "fetching peers failed");
            return false;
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
    for o in table.observations {
        // Verified inside: only lighthouse-signed observations are kept.
        let merged = decode_observation(&o)
            .and_then(|rec| seen.merge(rec, ca_pem, now).map_err(anyhow::Error::from));
        if let Err(e) = merged {
            tracing::warn!(lighthouse = %base, error = %e, "dropping invalid observation");
        }
    }
    true
}

/// Registry entries → path-selection input. Candidate order:
/// 1. where lighthouses' WireGuard sees the node (real NAT mapping, newest first);
/// 2. the lighthouse API's HTTP source IP + announced WireGuard port
///    (right for port-preserving NATs, before any observation exists);
/// 3. self-announced endpoints (LAN, configured public address).
pub(crate) fn remotes(
    registry: &Registry,
    observed: &HashMap<String, IpAddr>,
    seen: &ObservationSet,
    me: &str,
) -> Vec<Remote> {
    let mut out: Vec<Remote> = registry
        .iter()
        .filter(|e| e.announcement.node != me)
        .map(|e| {
            let ann = &e.announcement;
            let mut endpoints = seen.endpoints_of(&e.cert.wg_pubkey);
            let http = observed
                .get(&ann.node)
                .map(|ip| SocketAddr::new(*ip, ann.wg_port));
            for ep in http.iter().chain(&ann.endpoints) {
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
