//! Lighthouse enrolment API.
//!
//! `POST /v1/enroll`: verify CSR → allocate (majority-committed, idempotent) →
//! issue certificate. `POST /v1/renew`: current certificate + CSR from the same
//! identity → the allocation is looked up (majority read) → fresh certificate
//! with the same IP and the *stored* roles. An identity whose allocation is
//! deleted can't renew: that's the revocation hook (certificates stay short).
//! An expired certificate can't renew either: re-enrol with a join token. `GET /readyz`: 200 only if the store can commit, so a
//! load balancer keeps minority lighthouses out of rotation.
//!
//! `POST /v1/tokens`: mint a one-time join token, for an operator holding
//! the admin token (`--admin-token-file`; off without it). Lets an installer
//! get tokens through a load-balanced endpoint instead of a lighthouse shell.
//!
//! `POST /v1/announce` / `GET /v1/peers`: the soft-state registry of signed
//! records. `POST /v1/observations`: endpoints this lighthouse's own `wg0`
//! sees nodes at (signed by its agent, served alongside the records). Works without quorum (it is not consensus): each lighthouse merges
//! verified records, and lighthouses pull each other's tables (`--gossip`), so
//! one behind a load balancer still ends up with every record.
//!
//! Transport: HTTPS with `--tls-cert`/`--tls-key` (SIGHUP reloads them), or
//! plain HTTP behind a TLS-terminating gateway (`--trusted-proxy`). See
//! [`crate::tls`] for what plain HTTP would expose.
//!
//! The join token travels in the request body, hence TLS here or in front;
//! the endpoints that check a secret are rate limited per client.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, MatchedPath, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::Ipv4Net;
use orbitae_alloc::{AllocError, AllocStore, Allocator, StoreError, TokenHash};
use orbitae_core::registry::Outcome;
use orbitae_core::{
    Authority, CsrInfo, IssueRequest, NodeCert, ObservationSet, Registry, Role, SignedAnnouncement,
    SignedObservation,
};

use crate::api::{
    AnnounceRequest, AnnounceResponse, EnrollRequest, EnrollResponse, ErrorBody,
    ObservationsRequest, PeerRecord, PeersResponse, RenewRequest, TokenRequest, TokenResponse,
    decode_observation, decode_record, encode_observation, encode_record,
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
    /// Testing only: certificate lifetime in seconds (overrides --cert-days).
    #[arg(long, hide = true)]
    cert_validity_secs: Option<i64>,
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
    /// Also gossip with every lighthouse found in the registry, over the
    /// mesh (`https://<mesh-ip>:<gossip-port>`): no static list of peers.
    /// Their TLS certificates must name their mesh IP.
    #[arg(long)]
    gossip_discover: bool,
    #[arg(long, default_value_t = 8443)]
    gossip_port: u16,
    /// CA for other lighthouses' TLS certificates when gossiping (default:
    /// public web roots).
    #[arg(long)]
    gossip_ca: Option<PathBuf>,
    /// Also pull from these load-balanced lighthouse endpoints (repeatable),
    /// verified against the public web roots whatever `--gossip-ca` says: a
    /// gateway in front of every lighthouse, such as a Cloudflare tunnel. A
    /// new lighthouse finds the others through it before its own registry
    /// knows any. Landing on ourselves is a harmless no-op merge.
    #[arg(long = "gossip-endpoint", value_delimiter = ',')]
    gossip_endpoints: Vec<String>,
    /// File holding the admin token that `POST /v1/tokens` requires (as
    /// `Authorization: Bearer`). Without it, that endpoint is off.
    #[arg(long)]
    admin_token_file: Option<PathBuf>,
    /// Requests per minute and client address for `POST /v1/enroll` and
    /// `POST /v1/tokens` (the endpoints that check a secret); 0 turns the
    /// limit off. Behind a gateway the client is the `X-Forwarded-For` one.
    #[arg(long, default_value_t = 30)]
    enroll_rate_limit: u32,
    /// Serve HTTPS with this certificate chain (PEM). Reloaded on SIGHUP.
    #[arg(long, requires = "tls_key")]
    tls_cert: Option<PathBuf>,
    #[arg(long, requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// A TLS-terminating gateway in front of us (CIDR, repeatable): requests
    /// from it are trusted for `X-Forwarded-For`.
    #[arg(long = "trusted-proxy", value_delimiter = ',')]
    trusted_proxies: Vec<ipnet::IpNet>,
    /// Serve Prometheus metrics on this address (`GET /metrics`). Off by
    /// default; keep it away from the public network.
    #[arg(long)]
    metrics_listen: Option<SocketAddr>,
}

pub struct App {
    pub allocator: Allocator<Arc<dyn AllocStore>>,
    pub ca: Authority,
    pub cert_validity: time::Duration,
    pub registry: Mutex<RegistryState>,
    /// Peers whose `X-Forwarded-For` we believe (our TLS gateway).
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// Hash of the admin token for `POST /v1/tokens` (None: endpoint off).
    pub admin_token: Option<TokenHash>,
    /// Per-client limit on the endpoints that check a secret.
    pub limiter: RateLimiter,
    /// Requests answered, by route and status code.
    requests: Mutex<BTreeMap<(String, u16), u64>>,
}

/// Fixed-window limiter per client address: `per_minute` requests in each
/// minute (0: unlimited). Memory-only; each lighthouse counts for itself.
#[derive(Default)]
pub struct RateLimiter {
    per_minute: u32,
    hits: Mutex<HashMap<IpAddr, (i64, u32)>>,
}

impl RateLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self {
            per_minute,
            hits: Mutex::default(),
        }
    }

    pub fn allow(&self, client: IpAddr, now: i64) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let mut hits = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        if hits.len() > 10_000 {
            hits.retain(|_, (start, _)| now - *start < 60);
        }
        let entry = hits.entry(client).or_insert((now, 0));
        if now - entry.0 >= 60 {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.per_minute
    }
}

/// The caller of an endpoint that checks a secret: refused (429) once it is
/// over the limit. The address is the peer's, or the `X-Forwarded-For` one
/// behind a trusted gateway. Unknown (tests, no connection info): allowed.
struct Limited;

impl FromRequestParts<Arc<App>> for Limited {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, app: &Arc<App>) -> Result<Self, Response> {
        // axum's extractor also understands the test helper's MockConnectInfo.
        let Ok(ConnectInfo(from)) = ConnectInfo::<SocketAddr>::from_request_parts(parts, app).await
        else {
            return Ok(Self);
        };
        let forwarded = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok());
        let client = crate::tls::client_ip(from.ip(), forwarded, &app.trusted_proxies)
            .unwrap_or_else(|| from.ip());
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        if app.limiter.allow(client, now) {
            return Ok(Self);
        }
        tracing::warn!(%client, "rate limited");
        let mut resp = error(StatusCode::TOO_MANY_REQUESTS, "too many requests");
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        Err(resp)
    }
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
    pub fn new(
        allocator: Allocator<Arc<dyn AllocStore>>,
        ca: Authority,
        cert_validity: time::Duration,
    ) -> Self {
        Self {
            allocator,
            ca,
            cert_validity,
            registry: Mutex::default(),
            trusted_proxies: Vec::new(),
            admin_token: None,
            limiter: RateLimiter::default(),
            requests: Mutex::default(),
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

/// Count answered requests. Only routes we serve are seen (`route_layer`), so
/// the labels stay bounded whatever clients ask for.
async fn count(
    State(app): State<Arc<App>>,
    path: MatchedPath,
    req: Request,
    next: Next,
) -> Response {
    let resp = next.run(req).await;
    let key = (path.as_str().to_owned(), resp.status().as_u16());
    let mut requests = app.requests.lock().unwrap_or_else(|e| e.into_inner());
    *requests.entry(key).or_default() += 1;
    resp
}

async fn render_metrics(app: Arc<App>) -> String {
    let store_up = app.allocator.store().ready().await;
    // The table the nodes would get: expired records are not counted.
    app.snapshot();
    let mut t = crate::metrics::Text::default();
    t.family("orbitae_lighthouse_info", "gauge", "Version running.");
    t.sample(
        "orbitae_lighthouse_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );
    t.gauge(
        "orbitae_lighthouse_store_up",
        "Whether the allocation store can commit.",
        u8::from(store_up),
    );
    {
        let reg = app.registry.lock().unwrap();
        let lighthouses = reg
            .records
            .iter()
            .filter(|e| e.cert.has_role(Role::Lighthouse))
            .count();
        t.gauge(
            "orbitae_lighthouse_registry_nodes",
            "Nodes with a live announcement.",
            reg.records.len(),
        );
        t.gauge(
            "orbitae_lighthouse_registry_lighthouses",
            "Lighthouses with a live announcement.",
            lighthouses,
        );
    }
    t.family(
        "orbitae_lighthouse_requests_total",
        "counter",
        "API requests answered.",
    );
    let requests = app.requests.lock().unwrap_or_else(|e| e.into_inner());
    for ((path, code), n) in requests.iter() {
        t.sample(
            "orbitae_lighthouse_requests_total",
            &[("path", path), ("code", &code.to_string())],
            n,
        );
    }
    t.finish()
}

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/v1/enroll", post(enroll))
        .route("/v1/tokens", post(mint_token))
        .route("/v1/renew", post(renew))
        .route("/v1/announce", post(announce))
        .route("/v1/peers", get(peers))
        .route("/v1/observations", post(observations))
        .route("/readyz", get(readyz))
        .route_layer(middleware::from_fn_with_state(app.clone(), count))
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

    let mut app = App::new(
        Allocator::new(store, args.pool),
        ca,
        args.cert_validity_secs
            .map(time::Duration::seconds)
            .unwrap_or(time::Duration::days(args.cert_days)),
    );
    app.trusted_proxies = args.trusted_proxies.clone();
    app.limiter = RateLimiter::new(args.enroll_rate_limit);
    if let Some(path) = &args.admin_token_file {
        let token = std::fs::read_to_string(path)?;
        let token = token.trim();
        anyhow::ensure!(!token.is_empty(), "{}: empty admin token", path.display());
        app.admin_token = Some(TokenHash::of(token));
    }
    let app = Arc::new(app);
    if !args.gossip.is_empty() || args.gossip_discover || !args.gossip_endpoints.is_empty() {
        let ca = args
            .gossip_ca
            .as_deref()
            .map(std::fs::read_to_string)
            .transpose()?;
        let timeout = Duration::from_secs(5);
        tokio::spawn(gossip(
            app.clone(),
            GossipClients {
                lighthouses: crate::tls::client(ca.as_deref(), timeout)?,
                endpoints: crate::tls::client(None, timeout)?,
            },
            Gossip {
                fixed: args.gossip.clone(),
                discover_port: args.gossip_discover.then_some(args.gossip_port),
                endpoints: args.gossip_endpoints.clone(),
            },
            Duration::from_secs(args.gossip_secs),
        ));
    }
    if let Some(listen) = args.metrics_listen {
        let app = app.clone();
        crate::metrics::serve(
            listen,
            Arc::new(move || Box::pin(render_metrics(app.clone()))),
        )
        .await?;
    }
    let svc = router(app).into_make_service_with_connect_info::<SocketAddr>();

    if let (Some(cert), Some(key)) = (args.tls_cert, args.tls_key) {
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await?;
        #[cfg(unix)]
        tokio::spawn(crate::tls::reload_on_sighup(config.clone(), cert, key));
        tracing::info!(listen = %args.listen, pool = %args.pool, "lighthouse API up (HTTPS)");
        axum_server::bind_rustls(args.listen, config)
            .serve(svc)
            .await?;
    } else {
        if args.trusted_proxies.is_empty() {
            tracing::warn!(
                "serving plain HTTP with no --trusted-proxy: join tokens travel in clear \
                 unless a TLS gateway sits in front (then say so with --trusted-proxy)"
            );
        }
        let listener = tokio::net::TcpListener::bind(args.listen).await?;
        tracing::info!(listen = %args.listen, pool = %args.pool, "lighthouse API up (HTTP)");
        axum::serve(listener, svc).await?;
    }
    Ok(())
}

/// Whom to gossip with: a fixed list, plus (if set) every lighthouse in the
/// registry at its mesh IP on this port.
struct Gossip {
    fixed: Vec<String>,
    discover_port: Option<u16>,
    /// Load-balanced endpoints (public web roots).
    endpoints: Vec<String>,
}

/// Lighthouses are checked against `--gossip-ca`, endpoints against the
/// public web roots.
struct GossipClients {
    lighthouses: reqwest::Client,
    endpoints: reqwest::Client,
}

impl Gossip {
    fn peers(&self, app: &App) -> Vec<String> {
        let mut peers = self.fixed.clone();
        if let Some(port) = self.discover_port {
            let reg = app.registry.lock().unwrap();
            for e in reg.records.iter() {
                if e.cert.has_role(Role::Lighthouse) {
                    // Ourselves included: a harmless no-op merge.
                    let url = format!("https://{}:{port}", e.cert.mesh_ip);
                    if !peers.contains(&url) {
                        peers.push(url);
                    }
                }
            }
        }
        peers
    }
}

/// Pull every other lighthouse's table and merge it. Records are
/// self-authenticating, so a peer lighthouse can't inject anything forged.
async fn gossip(app: Arc<App>, clients: GossipClients, who: Gossip, every: Duration) {
    let mut ticker = tokio::time::interval(every);
    loop {
        ticker.tick().await;
        let targets = who
            .peers(&app)
            .into_iter()
            .map(|p| (p, &clients.lighthouses))
            .chain(
                who.endpoints
                    .iter()
                    .map(|e| (e.clone(), &clients.endpoints)),
            );
        for (base, client) in targets {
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

async fn enroll(
    State(app): State<Arc<App>>,
    _: Limited,
    Json(req): Json<EnrollRequest>,
) -> Response {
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
        Err(AllocError::Unavailable) => return unavailable(),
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
        validity: app.cert_validity,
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
    headers: axum::http::HeaderMap,
    Json(req): Json<AnnounceRequest>,
) -> Response {
    let rec = match decode_record(&req.record) {
        Ok(r) => r,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("bad record: {e}")),
    };
    let forwarded = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
    let observed_ip = crate::tls::client_ip(from.ip(), forwarded, &app.trusted_proxies);
    match app.ingest(rec, observed_ip) {
        Ok(Outcome::Expired) => error(StatusCode::BAD_REQUEST, "record already expired"),
        // Stale is fine (a retry or reordering): the newer record stays.
        Ok(_) => Json(AnnounceResponse { observed_ip }).into_response(),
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

/// A fresh one-time join token: 32 random bytes, hex.
pub fn new_token() -> std::io::Result<String> {
    use std::io::Read;
    let mut raw = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    Ok(raw.iter().map(|b| format!("{b:02x}")).collect())
}

async fn mint_token(
    State(app): State<Arc<App>>,
    _: Limited,
    headers: axum::http::HeaderMap,
    Json(req): Json<TokenRequest>,
) -> Response {
    let Some(admin) = app.admin_token else {
        return error(
            StatusCode::NOT_FOUND,
            "token minting is off on this lighthouse",
        );
    };
    // Compared as hashes: timing reveals nothing about the token itself.
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| TokenHash::of(t.trim()));
    if given != Some(admin) {
        return error(StatusCode::UNAUTHORIZED, "admin token required");
    }
    if req.roles.is_empty() {
        return error(StatusCode::BAD_REQUEST, "a token needs at least one role");
    }
    let token = match new_token() {
        Ok(t) => t,
        Err(e) => {
            tracing::error!(error = %e, "no randomness");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    match app
        .allocator
        .store()
        .add_token(TokenHash::of(&token), req.roles.clone())
        .await
    {
        Ok(()) => {
            tracing::info!(roles = %Role::join(&req.roles), "join token minted");
            Json(TokenResponse { token }).into_response()
        }
        // Unknown outcome: the caller asks again. A token that did commit
        // was never sent to anyone, so nobody can use it.
        Err(StoreError::NoQuorum | StoreError::Ambiguous) => unavailable(),
        Err(e) => {
            tracing::error!(error = %e, "registering a token failed");
            error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
    }
}

fn unavailable() -> Response {
    let mut resp = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "not in the majority; retry",
    );
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    resp
}

async fn renew(State(app): State<Arc<App>>, Json(req): Json<RenewRequest>) -> Response {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let current = match NodeCert::verify_pem(&req.cert_pem, app.ca.cert_pem(), now) {
        Ok(c) => c,
        Err(e) => {
            return error(
                StatusCode::FORBIDDEN,
                format!("current certificate not accepted ({e}): re-enrol with a join token"),
            );
        }
    };
    let csr = match CsrInfo::verify_pem(&req.csr_pem) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::BAD_REQUEST, format!("invalid CSR: {e}")),
    };
    // The CSR signature proves the caller holds the certificate's identity key
    // (a certificate alone is public). The WireGuard key may rotate: the new
    // certificate binds whatever key this CSR carries.
    if csr.identity_key != current.identity_key {
        return error(
            StatusCode::FORBIDDEN,
            "CSR is not from the certificate's identity",
        );
    }
    if csr.name != current.name {
        return error(StatusCode::FORBIDDEN, "renewal cannot change the node name");
    }

    let grant = match app.allocator.store().lookup(csr.identity_id()).await {
        Ok(Some(g)) => g,
        Ok(None) => {
            return error(
                StatusCode::FORBIDDEN,
                "no allocation for this identity (revoked)",
            );
        }
        Err(StoreError::NoQuorum | StoreError::Ambiguous) => return unavailable(),
        Err(e) => {
            tracing::error!(error = %e, "allocation lookup failed");
            return error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    if grant.ip != current.mesh_ip {
        return error(
            StatusCode::CONFLICT,
            "certificate IP differs from the allocation",
        );
    }

    match app.ca.issue(&IssueRequest {
        csr_pem: req.csr_pem,
        name: csr.name.clone(),
        mesh_ip: grant.ip,
        roles: grant.roles,
        validity: app.cert_validity,
    }) {
        Ok(cert_pem) => {
            tracing::info!(node = %csr.name, ip = %grant.ip, "renewed");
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
    use orbitae_core::NodeKeys;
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
            time::Duration::days(30),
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

    async fn mint(app: &Arc<App>, bearer: Option<&str>, roles: Vec<Role>) -> (StatusCode, Vec<u8>) {
        let mut req = Request::post("/v1/tokens").header("content-type", "application/json");
        if let Some(b) = bearer {
            req = req.header("authorization", format!("Bearer {b}"));
        }
        let req = req
            .body(Body::from(
                serde_json::to_vec(&TokenRequest { roles }).unwrap(),
            ))
            .unwrap();
        let resp = router(app.clone()).oneshot(req).await.unwrap();
        let status = resp.status();
        let body = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, body)
    }

    #[tokio::test]
    async fn secret_checking_endpoints_are_rate_limited_per_client() {
        use axum::extract::connect_info::MockConnectInfo;
        let (mut app, _) = {
            let (app, mem) = app().await;
            (Arc::try_unwrap(app).ok().expect("sole owner"), mem)
        };
        app.limiter = RateLimiter::new(2);
        app.trusted_proxies = vec!["10.0.0.0/24".parse().unwrap()];
        let app = Arc::new(app);

        let bad = EnrollRequest {
            csr_pem: NodeKeys::generate().csr_pem("x").unwrap(),
            token: "nope".into(),
            roles: vec![Role::Worker],
        };
        let send = |from: &str, forwarded: Option<&str>| {
            let mut req = Request::post("/v1/enroll").header("content-type", "application/json");
            if let Some(f) = forwarded {
                req = req.header("x-forwarded-for", f);
            }
            let req = req
                .body(Body::from(serde_json::to_vec(&bad).unwrap()))
                .unwrap();
            let router =
                router(app.clone()).layer(MockConnectInfo(from.parse::<SocketAddr>().unwrap()));
            async move { router.oneshot(req).await.unwrap() }
        };

        // Two refusals for the secret, the third for the rate.
        assert_eq!(
            send("192.0.2.1:1", None).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send("192.0.2.1:2", None).await.status(),
            StatusCode::FORBIDDEN
        );
        let limited = send("192.0.2.1:3", None).await;
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limited.headers()[header::RETRY_AFTER], "60");
        // Another client is unaffected.
        assert_eq!(
            send("192.0.2.9:1", None).await.status(),
            StatusCode::FORBIDDEN
        );
        // Behind a trusted gateway the client is the forwarded address.
        for _ in 0..2 {
            assert_eq!(
                send("10.0.0.1:1", Some("198.51.100.7")).await.status(),
                StatusCode::FORBIDDEN
            );
        }
        assert_eq!(
            send("10.0.0.1:1", Some("198.51.100.7")).await.status(),
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            send("10.0.0.1:1", Some("198.51.100.8")).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn minting_tokens_needs_the_admin_token_and_yields_working_tokens() {
        let (app, _) = app().await;
        // Off unless configured.
        assert_eq!(
            mint(&app, Some("s3cret"), vec![Role::Worker]).await.0,
            StatusCode::NOT_FOUND
        );

        let mem = Arc::new(MemStore::new());
        let store: Arc<dyn AllocStore> = mem.clone();
        let mut app = App::new(
            Allocator::new(store, "10.100.0.0/16".parse().unwrap()),
            Authority::generate("test CA", "mesh").unwrap(),
            time::Duration::days(30),
        );
        app.admin_token = Some(TokenHash::of("s3cret"));
        let app = Arc::new(app);

        assert_eq!(
            mint(&app, None, vec![Role::Worker]).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            mint(&app, Some("nope"), vec![Role::Worker]).await.0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            mint(&app, Some("s3cret"), vec![]).await.0,
            StatusCode::BAD_REQUEST
        );

        let (status, body) = mint(&app, Some("s3cret"), vec![Role::Worker]).await;
        assert_eq!(status, StatusCode::OK);
        let TokenResponse { token } = serde_json::from_slice(&body).unwrap();

        // The token enrols a worker, once.
        let keys = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: keys.csr_pem("home-1").unwrap(),
            token: token.clone(),
            roles: vec![Role::Worker],
        };
        assert_eq!(post(&app, &req).await.0, StatusCode::OK);
        let other = NodeKeys::generate();
        let req = EnrollRequest {
            csr_pem: other.csr_pem("home-2").unwrap(),
            token,
            roles: vec![Role::Worker],
        };
        assert_eq!(post(&app, &req).await.0, StatusCode::FORBIDDEN);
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
    async fn discovered_gossip_targets_registered_lighthouses_on_the_mesh() {
        let (app, _) = app().await;
        let from: SocketAddr = "203.0.113.9:40000".parse().unwrap();
        let (k1, lh) = enrolled(&app, "lh-a", "t-lh", vec![Role::Lighthouse]).await;
        let (k2, wk) = enrolled(&app, "home-1", "t-wk", vec![Role::Worker]).await;
        assert_eq!(
            send_announce(&app, &signed(&k1, &lh, 1), from).await,
            StatusCode::OK
        );
        assert_eq!(
            send_announce(&app, &signed(&k2, &wk, 1), from).await,
            StatusCode::OK
        );

        let fixed = "https://lh.example:8443".to_owned();
        let who = Gossip {
            fixed: vec![fixed.clone()],
            discover_port: Some(8443),
            endpoints: vec![],
        };
        assert_eq!(
            who.peers(&app),
            vec![fixed.clone(), format!("https://{}:8443", lh.mesh_ip)],
            "lighthouses only, never workers"
        );
        let static_only = Gossip {
            fixed: vec![fixed.clone()],
            discover_port: None,
            endpoints: vec![],
        };
        assert_eq!(static_only.peers(&app), vec![fixed]);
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

    async fn post_renew(app: &Arc<App>, cert: &NodeCert, keys: &NodeKeys) -> (StatusCode, Vec<u8>) {
        let pem = pem_of(cert);
        let body = RenewRequest {
            cert_pem: pem,
            csr_pem: keys.csr_pem(&cert.name).unwrap(),
        };
        let req = Request::post("/v1/renew")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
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

    fn pem_of(cert: &NodeCert) -> String {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cert.der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        )
    }

    #[tokio::test]
    async fn renew_keeps_ip_and_identity() {
        let (app, _) = app().await;
        let (keys, cert) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        std::thread::sleep(std::time::Duration::from_millis(1100)); // so not_after moves
        let (status, body) = post_renew(&app, &cert, &keys).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let resp: EnrollResponse = serde_json::from_slice(&body).unwrap();
        let new = NodeCert::verify_pem(&resp.cert_pem, &resp.ca_pem, now()).unwrap();
        assert_eq!(new.mesh_ip, cert.mesh_ip);
        assert_eq!(new.identity_key, cert.identity_key);
        assert_eq!(new.roles, cert.roles);
        assert!(new.not_after_unix > cert.not_after_unix);
    }

    #[tokio::test]
    async fn renew_needs_the_identity_key_not_just_the_certificate() {
        let (app, _) = app().await;
        let (_, cert) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        // Someone who copied the (public) certificate, with their own key.
        let thief = NodeKeys::generate();
        assert_eq!(
            post_renew(&app, &cert, &thief).await.0,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn renew_refuses_unallocated_identities_and_minority() {
        let (app, mem) = app().await;
        // Validly signed by the CA, but no allocation exists (e.g. revoked by
        // deleting it from the store): no renewal.
        let keys = NodeKeys::generate();
        let pem = app
            .ca
            .issue(&IssueRequest {
                csr_pem: keys.csr_pem("ghost").unwrap(),
                name: "ghost".into(),
                mesh_ip: "10.100.9.9".parse().unwrap(),
                roles: vec![Role::Worker],
                validity: time::Duration::days(1),
            })
            .unwrap();
        let ghost = NodeCert::verify_pem(&pem, app.ca.cert_pem(), now()).unwrap();
        assert_eq!(
            post_renew(&app, &ghost, &keys).await.0,
            StatusCode::FORBIDDEN
        );

        let (k, c) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;
        mem.set_quorum(false);
        assert_eq!(
            post_renew(&app, &c, &k).await.0,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[tokio::test]
    async fn expired_certificates_must_re_enrol() {
        let (app, _) = app().await;
        let keys = NodeKeys::generate();
        let pem = app
            .ca
            .issue(&IssueRequest {
                csr_pem: keys.csr_pem("old").unwrap(),
                name: "old".into(),
                mesh_ip: "10.100.9.8".parse().unwrap(),
                roles: vec![Role::Worker],
                // Backdated 5 min by the issuer, so this is already expired.
                validity: time::Duration::minutes(-1),
            })
            .unwrap();
        let body = RenewRequest {
            cert_pem: pem,
            csr_pem: keys.csr_pem("old").unwrap(),
        };
        let req = Request::post("/v1/renew")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router(app.clone()).oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let msg = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&msg).contains("re-enrol"));
    }

    #[tokio::test]
    async fn behind_a_trusted_gateway_the_forwarded_client_ip_is_observed() {
        use axum::extract::connect_info::MockConnectInfo;
        let mem = Arc::new(MemStore::new());
        let store: Arc<dyn AllocStore> = mem.clone();
        let mut app = App::new(
            Allocator::new(store, "10.100.0.0/16".parse().unwrap()),
            Authority::generate("test CA", "mesh").unwrap(),
            time::Duration::days(30),
        );
        app.trusted_proxies = vec!["10.0.0.0/24".parse().unwrap()];
        let app = Arc::new(app);
        let (keys, cert) = enrolled(&app, "home-1", "t-home", vec![Role::Worker]).await;

        let body = AnnounceRequest {
            record: encode_record(&signed(&keys, &cert, 1)),
        };
        let req = Request::post("/v1/announce")
            .header("content-type", "application/json")
            .header("x-forwarded-for", "6.6.6.6, 198.51.100.7")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router(app.clone())
            .layer(MockConnectInfo(
                "10.0.0.5:44000".parse::<SocketAddr>().unwrap(),
            ))
            .oneshot(req)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            get_peers(&app).await.peers[0].observed_ip,
            Some("198.51.100.7".parse().unwrap()),
            "the client, not the gateway, and not the spoofable left part"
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

    #[tokio::test]
    async fn metrics_count_requests_and_the_registry() {
        let (app, _store) = app().await;
        let service = router(app.clone());
        for path in ["/readyz", "/readyz", "/nowhere"] {
            let req = Request::get(path).body(Body::empty()).unwrap();
            tower::ServiceExt::oneshot(service.clone(), req)
                .await
                .unwrap();
        }
        let text = render_metrics(app).await;
        assert!(
            text.contains(r#"orbitae_lighthouse_requests_total{path="/readyz",code="200"} 2"#),
            "{text}"
        );
        assert!(!text.contains("nowhere"), "{text}");
        assert!(text.contains("orbitae_lighthouse_registry_nodes 0"));
        assert!(text.contains("orbitae_lighthouse_store_up 1"));
    }
}
