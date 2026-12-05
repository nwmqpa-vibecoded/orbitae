//! Lighthouse enrolment API.
//!
//! `POST /v1/enroll`: verify CSR → allocate (majority-committed, idempotent) →
//! issue certificate. `GET /readyz`: 200 only if the store can commit, so a
//! load balancer keeps minority lighthouses out of rotation.
//!
//! `POST /v1/announce` / `GET /v1/peers`: the soft-state registry of signed
//! records. `POST /v1/observations`: endpoints this lighthouse's own `wg0`
//! sees nodes at (signed by its agent, served alongside the records). Works without quorum (it is not consensus): each lighthouse merges
//! verified records, and lighthouses pull each other's tables (`--gossip`), so
//! one behind a load balancer still ends up with every record.
//!
//! TODO(prod): honour X-Forwarded-For from a trusted proxy for `observed_ip`.
//! TODO(prod): serve TLS (or sit behind Pangolin/Cloudflare): the join token
//! travels in the request body. Rate-limit `/v1/enroll`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::Ipv4Net;
use orbitae_alloc::{AllocError, AllocStore, Allocator, TokenHash};
use orbitae_core::registry::Outcome;
use orbitae_core::{
    Authority, CsrInfo, IssueRequest, ObservationSet, Registry, Role, SignedAnnouncement,
    SignedObservation,
};

use crate::api::{
    AnnounceRequest, AnnounceResponse, EnrollRequest, EnrollResponse, ErrorBody,
    ObservationsRequest, PeerRecord, PeersResponse, decode_observation, decode_record,
    encode_observation, encode_record,
};

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: SocketAddr,
    #[arg(long)]
    ca_cert: PathBuf,
    #[arg(long)]
    ca_key: PathBuf,
    #[arg(long, default_value = "mesh.nebulis.internal")]
    mesh_domain: String,
    #[arg(long, default_value = "10.100.0.0/16")]
    pool: Ipv4Net,
    /// Certificate lifetime in days (short lifetimes stand in for revocation).
    #[arg(long, default_value_t = 30)]
    cert_days: i64,
    /// `mem` (development, not durable) or `etcd` (needs the `etcd` feature).
    #[arg(long, default_value = "mem")]
    store: String,
    #[arg(long, env = "ORBITAE_ETCD", value_delimiter = ',')]
    etcd: Vec<String>,
    /// Development only: register `TOKEN=role,role` at startup (repeatable).
    #[arg(long = "dev-token")]
    dev_tokens: Vec<String>,
    /// Other lighthouses to pull the registry from (repeatable).
    #[arg(long = "gossip", value_delimiter = ',')]
    gossip: Vec<String>,
    #[arg(long, default_value_t = 10)]
    gossip_secs: u64,
}

pub struct App {
    pub allocator: Allocator<Arc<dyn AllocStore>>,
    pub ca: Authority,
    pub cert_days: i64,
    pub registry: Mutex<RegistryState>,
}

#[derive(Default)]
pub struct RegistryState {
    pub records: Registry,
    /// Node name → source IP its announcement arrived from (unsigned hint).
    pub observed: HashMap<String, IpAddr>,
    /// Lighthouse-signed WireGuard observations (ours and gossiped).
    pub observations: ObservationSet,
}

impl App {
    pub fn new(allocator: Allocator<Arc<dyn AllocStore>>, ca: Authority, cert_days: i64) -> Self {
        Self {
            allocator,
            ca,
            cert_days,
            registry: Mutex::default(),
        }
    }

    /// Verify and merge one record; remember where it was seen from.
    pub fn ingest(
        &self,
        rec: SignedAnnouncement,
        observed: Option<IpAddr>,
    ) -> orbitae_core::Result<Outcome> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // Learn the node name from the verified record (merge verifies again;
        // cheap next to a network round trip).
        let (_, ann) = rec.verify(self.ca.cert_pem(), now)?;
        let mut reg = self.registry.lock().unwrap();
        let outcome = reg.records.merge(rec, self.ca.cert_pem(), now)?;
        // A loopback/unspecified source (e.g. the lighthouse's own agent on the
        // same host) says nothing about how others can reach the node.
        let observed = observed.filter(|ip| !ip.is_loopback() && !ip.is_unspecified());
        if let (Outcome::Inserted | Outcome::Replaced, Some(ip)) = (&outcome, observed) {
            reg.observed.insert(ann.node, ip);
        }
        Ok(outcome)
    }

    /// Verify and keep a lighthouse-signed observation.
    pub fn ingest_observation(&self, rec: SignedObservation) -> orbitae_core::Result<bool> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut reg = self.registry.lock().unwrap();
        reg.observations.merge(rec, self.ca.cert_pem(), now)
    }

    pub fn snapshot(&self) -> PeersResponse {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut reg = self.registry.lock().unwrap();
        reg.records.expire(now);
        reg.observations.expire(now);
        let RegistryState {
            records,
            observed,
            observations,
        } = &mut *reg;
        observed.retain(|node, _| records.get(node).is_some());
        PeersResponse {
            observations: observations.signed().map(encode_observation).collect(),
            peers: records
                .iter()
                .map(|e| PeerRecord {
                    record: encode_record(&e.signed),
                    observed_ip: observed.get(&e.announcement.node).copied(),
                })
                .collect(),
        }
    }
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/announce", post(announce))
        .route("/v1/peers", get(peers))
        .route("/v1/observations", post(observations))
        .route("/readyz", get(readyz))
        .with_state(app)
}

pub async fn run(args: Args) -> anyhow::Result<()> {
    let ca = Authority::from_pem(
        &std::fs::read_to_string(&args.ca_cert)?,
        &std::fs::read_to_string(&args.ca_key)?,
        &args.mesh_domain,
    )?;
    let store: Arc<dyn AllocStore> = match args.store.as_str() {
        "mem" => {
            tracing::warn!("in-memory store: allocations are lost on restart (development only)");
            Arc::new(orbitae_alloc::mem::MemStore::new())
        }
        #[cfg(feature = "etcd")]
        "etcd" => Arc::new(
            orbitae_alloc::etcd::EtcdStore::connect(&args.etcd, None)
                .await
                .map_err(|e| anyhow::anyhow!("etcd: {e}"))?,
        ),
        other => anyhow::bail!("unknown or disabled store `{other}`"),
    };
    for spec in &args.dev_tokens {
        let (token, roles) = spec.split_once('=').unwrap_or((spec, "worker"));
        let roles = roles
            .split(',')
            .map(str::parse)
            .collect::<Result<Vec<Role>, _>>()?;
        store
            .add_token(TokenHash::of(token), roles)
            .await
            .map_err(|e| anyhow::anyhow!("register dev token: {e}"))?;
    }

    let app = Arc::new(App::new(
        Allocator::new(store, args.pool),
        ca,
        args.cert_days,
    ));
    if !args.gossip.is_empty() {
        tokio::spawn(gossip(
            app.clone(),
            args.gossip.clone(),
            Duration::from_secs(args.gossip_secs),
        ));
    }
    let listener = tokio::net::TcpListener::bind(args.listen).await?;
    tracing::info!(listen = %args.listen, pool = %args.pool, "lighthouse API up");
    axum::serve(
        listener,
        router(app).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await?;
    Ok(())
}

/// Pull every other lighthouse's table and merge it. Records are
/// self-authenticating, so a peer lighthouse can't inject anything forged.
async fn gossip(app: Arc<App>, peers: Vec<String>, every: Duration) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("http client");
    let mut ticker = tokio::time::interval(every);
    loop {
        ticker.tick().await;
        for base in &peers {
            let url = format!("{}/v1/peers", base.trim_end_matches('/'));
            let resp = match client.get(&url).send().await {
                Ok(r) => r.json::<PeersResponse>().await,
                Err(e) => Err(e),
            };
            match resp {
                Ok(table) => {
                    for p in table.peers {
                        if let Ok(rec) = decode_record(&p.record) {
                            let _ = app.ingest(rec, p.observed_ip);
                        }
                    }
                    for o in table.observations {
                        if let Ok(rec) = decode_observation(&o) {
                            let _ = app.ingest_observation(rec);
                        }
                    }
                }
                Err(e) => tracing::debug!(peer = %base, error = %e, "gossip pull failed"),
            }
        }
    }
}

fn valid_name(name: &str) -> bool {
    (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
        && !name.ends_with('-')
}

fn error(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

async fn enroll(State(app): State<Arc<App>>, Json(req): Json<EnrollRequest>) -> Response {
    // 1. Proof of possession + WireGuard key binding.
    let csr = match CsrInfo::verify_pem(&req.csr_pem) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("invalid CSR: {e}")),
    };
    if !valid_name(&csr.name) {
        return error(
            StatusCode::BAD_REQUEST,
            "name must be a lowercase DNS label",
        );
    }

    // 2. Majority-committed, idempotent allocation.
    let grant = match app
        .allocator
        .allocate(csr.identity_id(), TokenHash::of(&req.token), &req.roles)
        .await
    {
        Ok(g) => g,
        Err(AllocError::Unavailable) => {
            let mut resp = error(
                StatusCode::SERVICE_UNAVAILABLE,
                "not in the majority; retry",
            );
            resp.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
            return resp;
        }
        Err(e @ (AllocError::Forbidden | AllocError::RolesNotAllowed)) => {
            return error(StatusCode::FORBIDDEN, e.to_string());
        }
        Err(e @ AllocError::Exhausted) => return error(StatusCode::CONFLICT, e.to_string()),
        Err(AllocError::Internal(e)) => {
            tracing::error!(error = %e, "allocation failed");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    // 3. Issue. No consensus needed: any lighthouse can sign a committed allocation.
    let issued = app.ca.issue(&IssueRequest {
        csr_pem: req.csr_pem,
        name: csr.name.clone(),
        mesh_ip: grant.ip,
        roles: grant.roles,
        validity: time::Duration::days(app.cert_days),
    });
    match issued {
        Ok(cert_pem) => {
            tracing::info!(node = %csr.name, ip = %grant.ip, "enrolled");
            Json(EnrollResponse {
                mesh_ip: grant.ip,
                cert_pem,
                ca_pem: app.ca.cert_pem().to_owned(),
            })
            .into_response()
        }
        Err(e) => {
            tracing::error!(error = %e, "issuing failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

async fn announce(
    State(app): State<Arc<App>>,
    ConnectInfo(from): ConnectInfo<SocketAddr>,
    Json(req): Json<AnnounceRequest>,
) -> Response {
    let rec = match decode_record(&req.record) {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad record: {e}")),
    };
    match app.ingest(rec, Some(from.ip())) {
        Ok(Outcome::Expired) => error(StatusCode::BAD_REQUEST, "record already expired"),
        // Stale is fine (a retry or reordering): the newer record stays.
        Ok(_) => Json(AnnounceResponse { observed: from }).into_response(),
        Err(e) => error(StatusCode::FORBIDDEN, format!("rejected: {e}")),
    }
}

/// Anyone may post, but only lighthouse-signed observations are accepted:
/// verification, not the caller, decides.
async fn observations(
    State(app): State<Arc<App>>,
    Json(req): Json<ObservationsRequest>,
) -> Response {
    for r in &req.records {
        let rec = match decode_observation(r) {
            Ok(r) => r,
            Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad observation: {e}")),
        };
        if let Err(e) = app.ingest_observation(rec) {
            return error(StatusCode::FORBIDDEN, format!("rejected: {e}"));
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn peers(State(app): State<Arc<App>>) -> Json<PeersResponse> {
    Json(app.snapshot())
}

async fn readyz(State(app): State<Arc<App>>) -> StatusCode {
    if app.allocator.store().ready().await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use orbitae_alloc::mem::MemStore;
    use orbitae_core::{NodeCert, NodeKeys};
    use tower::ServiceExt;

    async fn app() -> (Arc<App>, Arc<MemStore>) {
        let mem = Arc::new(MemStore::new());
        mem.add_token(TokenHash::of("join-1"), vec![Role::Worker])
            .await
            .unwrap();
        let store: Arc<dyn AllocStore> = mem.clone();
        let app = Arc::new(App::new(
            Allocator::new(store, "10.100.0.0/16".parse().unwrap()),
            Authority::generate("test CA", "mesh").unwrap(),
            30,
        ));
        (app, mem)
    }

    async fn post(app: &Arc<App>, body: &EnrollRequest) -> (StatusCode, Vec<u8>) {
        let req = Request::post("/v1/enroll")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        let resp = router(app.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        (
            status,
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
    }

    #[tokio::test]
    async fn enroll_issues_verifiable_cert_and_is_idempotent() {
        let (app, _) = app().await;
        let keys = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: keys.csr_pem("home-1").unwrap(),
            token: "join-1".into(),
            roles: vec![Role::Worker],
        };

        let (status, body) = post(&app, &req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: EnrollResponse = serde_json::from_slice(&body).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let cert = NodeCert::verify_pem(&resp.cert_pem, &resp.ca_pem, now).unwrap();
        assert_eq!(cert.mesh_ip, resp.mesh_ip);
        assert_eq!(cert.wg_pubkey, keys.wg_public());

        // Retry (e.g. after a lost reply): same IP, token already consumed by us.
        let (status, body) = post(&app, &req).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<EnrollResponse>(&body)
                .unwrap()
                .mesh_ip,
            resp.mesh_ip
        );
    }

    #[tokio::test]
    async fn minority_returns_503_with_retry_after() {
        let (app, mem) = app().await;
        mem.set_quorum(false);
        let keys = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: keys.csr_pem("n").unwrap(),
            token: "join-1".into(),
            roles: vec![],
        };
        let (status, _) = post(&app, &req).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let resp = router(app.clone())
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn worker_token_cannot_become_server() {
        let (app, _) = app().await;
        let keys = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: keys.csr_pem("n").unwrap(),
            token: "join-1".into(),
            roles: vec![Role::K8sServer],
        };
        assert_eq!(post(&app, &req).await.0, StatusCode::FORBIDDEN);
    }

    /// Enrol through the API and return keys + verified cert.
    async fn enrolled(
        app: &Arc<App>,
        name: &str,
        token: &str,
        roles: Vec<Role>,
    ) -> (NodeKeys, NodeCert) {
        app.allocator
            .store()
            .add_token(TokenHash::of(token), roles.clone())
            .await
            .unwrap();
        let keys = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: keys.csr_pem(name).unwrap(),
            token: token.into(),
            roles,
        };
        let (status, body) = post(app, &req).await;
        assert_eq!(status, StatusCode::OK);
        let resp: EnrollResponse = serde_json::from_slice(&body).unwrap();
        let cert = NodeCert::verify_pem(&resp.cert_pem, &resp.ca_pem, now()).unwrap();
        (keys, cert)
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    fn signed(keys: &NodeKeys, cert: &NodeCert, seq: u64) -> SignedAnnouncement {
        let ann = orbitae_core::Announcement {
            node: cert.name.clone(),
            seq,
            issued_at: now(),
            ttl_secs: 300,
            wg_pubkey: keys.wg_public(),
            wg_port: 51830,
            endpoints: vec!["192.168.1.10:51830".parse().unwrap()],
        };
        SignedAnnouncement::sign(keys, cert, &ann).unwrap()
    }

    async fn send_announce(
        app: &Arc<App>,
        rec: &SignedAnnouncement,
        from: SocketAddr,
    ) -> StatusCode {
        use axum::extract::connect_info::MockConnectInfo;
        let body = AnnounceRequest {
            record: encode_record(rec),
        };
        let req = Request::post("/v1/announce")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        router(app.clone())
            .layer(MockConnectInfo(from))
            .oneshot(req)
            .await
            .unwrap()
            .status()
    }

    async fn get_peers(app: &Arc<App>) -> PeersResponse {
        let resp = router(app.clone())
            .oneshot(Request::get("/v1/peers").body(Body::empty()).unwrap())
            .await
            .unwrap();
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn announce_then_peers_carries_record_and_observed_ip() {
        let (app, _) = app().await;
        let (keys, cert) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        let from: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        assert_eq!(
            send_announce(&app, &signed(&keys, &cert, 1), from).await,
            StatusCode::OK
        );

        let table = get_peers(&app).await;
        assert_eq!(table.peers.len(), 1);
        assert_eq!(table.peers[0].observed_ip, Some(from.ip()));
        let rec = decode_record(&table.peers[0].record).unwrap();
        let (_, ann) = rec.verify(app.ca.cert_pem(), now()).unwrap();
        assert_eq!(ann.node, "home-1");

        // Older seq afterwards: accepted (idempotent) but does not replace.
        assert_eq!(
            send_announce(&app, &signed(&keys, &cert, 0), from).await,
            StatusCode::OK
        );
        let table = get_peers(&app).await;
        let (_, ann) = decode_record(&table.peers[0].record)
            .unwrap()
            .verify(app.ca.cert_pem(), now())
            .unwrap();
        assert_eq!(ann.seq, 1);
    }

    #[tokio::test]
    async fn tampered_or_foreign_records_are_rejected() {
        let (app, _) = app().await;
        let (keys, cert) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        let from: SocketAddr = "203.0.113.9:40000".parse().unwrap();

        let mut rec = signed(&keys, &cert, 1);
        let last = rec.payload.len() - 1;
        rec.payload[last] ^= 1;
        assert_eq!(send_announce(&app, &rec, from).await, StatusCode::FORBIDDEN);

        // Valid record, but from another CA's mesh.
        let (other, _) = self::app().await; // a second mesh with its own CA
        let (k2, c2) = enrolled(&other, "intruder", "t-x", vec![Role::Worker]).await;
        assert_eq!(
            send_announce(&app, &signed(&k2, &c2, 1), from).await,
            StatusCode::FORBIDDEN
        );
        assert!(get_peers(&app).await.peers.is_empty());
    }

    #[tokio::test]
    async fn agent_maps_registry_to_remotes() {
        let (app, _) = app().await;
        let (k1, c1) = enrolled(&app, "home-1", "t1", vec![Role::Worker]).await;
        let (k2, c2) = enrolled(&app, "lh-1", "t2", vec![Role::Lighthouse]).await;
        let mut reg = Registry::new();
        reg.merge(signed(&k1, &c1, 1), app.ca.cert_pem(), now())
            .unwrap();
        reg.merge(signed(&k2, &c2, 1), app.ca.cert_pem(), now())
            .unwrap();
        let observed = HashMap::from([("home-1".to_owned(), "203.0.113.9".parse().unwrap())]);

        let remotes = crate::agent::remotes(&reg, &observed, &ObservationSet::default(), "lh-1");
        assert_eq!(remotes.len(), 1, "never ourselves");
        let r = &remotes[0];
        assert_eq!(r.mesh_ip, c1.mesh_ip);
        assert!(!r.is_lighthouse);
        assert_eq!(
            r.endpoints,
            vec![
                "203.0.113.9:51830".parse().unwrap(),
                "192.168.1.10:51830".parse().unwrap()
            ],
            "observed first, then announced"
        );
        assert!(
            crate::agent::remotes(&reg, &observed, &ObservationSet::default(), "home-1")[0]
                .is_lighthouse
        );
    }

    fn observation(
        lh_keys: &NodeKeys,
        lh: &NodeCert,
        subject: &NodeCert,
        ep: &str,
    ) -> SignedObservation {
        let obs = orbitae_core::Observation {
            observer: lh.name.clone(),
            subject: subject.wg_pubkey,
            endpoint: ep.parse().unwrap(),
            observed_at: now(),
            ttl_secs: 120,
        };
        SignedObservation::sign(lh_keys, lh, &obs).unwrap()
    }

    async fn post_observations(app: &Arc<App>, recs: &[SignedObservation]) -> StatusCode {
        let body = ObservationsRequest {
            records: recs.iter().map(encode_observation).collect(),
        };
        let req = Request::post("/v1/observations")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        router(app.clone()).oneshot(req).await.unwrap().status()
    }

    #[tokio::test]
    async fn lighthouse_observations_are_served_and_preferred() {
        let (app, _) = app().await;
        let (lk, lh) = enrolled(&app, "lh-1", "t-lh", vec![Role::Lighthouse]).await;
        let (hk, home) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        let from: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        send_announce(&app, &signed(&hk, &home, 1), from).await;

        // The NAT rewrote home-1's WireGuard port 51830 to 61001.
        let obs = observation(&lk, &lh, &home, "203.0.113.9:61001");
        assert_eq!(
            post_observations(&app, &[obs]).await,
            StatusCode::NO_CONTENT
        );

        // A worker can't vouch for addresses.
        let forged = observation(&hk, &home, &lh, "198.51.100.66:1");
        assert_eq!(
            post_observations(&app, &[forged]).await,
            StatusCode::FORBIDDEN
        );

        let table = get_peers(&app).await;
        assert_eq!(table.observations.len(), 1);

        // What a node does with the table.
        let mut reg = Registry::new();
        let mut seen = ObservationSet::default();
        let mut observed = HashMap::new();
        for p in &table.peers {
            let rec = decode_record(&p.record).unwrap();
            let (_, ann) = rec.verify(app.ca.cert_pem(), now()).unwrap();
            observed.insert(ann.node, p.observed_ip.unwrap());
            reg.merge(rec, app.ca.cert_pem(), now()).unwrap();
        }
        for o in &table.observations {
            seen.merge(decode_observation(o).unwrap(), app.ca.cert_pem(), now())
                .unwrap();
        }
        let remotes = crate::agent::remotes(&reg, &observed, &seen, "other");
        assert_eq!(
            remotes[0].endpoints,
            vec![
                "203.0.113.9:61001".parse().unwrap(), // WireGuard-observed (real NAT port)
                "203.0.113.9:51830".parse().unwrap(), // HTTP source IP + announced port
                "192.168.1.10:51830".parse().unwrap(), // announced
            ]
        );
    }

    #[test]
    fn names_are_dns_labels() {
        assert!(valid_name("pve"));
        assert!(valid_name("home-1"));
        assert!(!valid_name("Home"));
        assert!(!valid_name("-x"));
        assert!(!valid_name("a.b"));
    }
}
