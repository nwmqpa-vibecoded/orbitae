//! Lighthouse API transport security.
//!
//! TLS is **optional** on the lighthouse: either it serves HTTPS itself
//! (`--tls-cert`/`--tls-key`, reloaded on SIGHUP so ACME renewals apply
//! without a restart), or a gateway in front terminates TLS
//! (`--trusted-proxy`, which also makes `X-Forwarded-For` count).
//!
//! What plain HTTP would expose:
//! - `enroll`: the join token. Clients refuse `http://` to a non-loopback
//!   host unless `--allow-http`.
//! - everything else (announce, peers, observations, renew): only public or
//!   signed data. Records and certificates are verified end to end; an
//!   on-path attacker could withhold or watch them, not forge them.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};

/// HTTP client for lighthouse URLs. With `ca_pem`, *only* that CA is trusted
/// (pinning, e.g. a self-signed lighthouse); otherwise the public web roots
/// (a gateway with a Let's Encrypt certificate).
pub fn client(ca_pem: Option<&str>, timeout: Duration) -> anyhow::Result<reqwest::Client> {
    let mut b = reqwest::Client::builder().timeout(timeout);
    if let Some(pem) = ca_pem {
        b = b
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(pem.as_bytes())?);
    }
    Ok(b.build()?)
}

/// Where the lighthouse TLS CA comes from: an explicit file, else the one
/// saved in the state directory at enrolment, else none (public roots).
pub fn lighthouse_ca(explicit: Option<&Path>, state_dir: &Path) -> anyhow::Result<Option<String>> {
    if let Some(p) = explicit {
        return Ok(Some(std::fs::read_to_string(p)?));
    }
    let saved = state_dir.join(SAVED_CA);
    Ok(saved
        .exists()
        .then(|| std::fs::read_to_string(saved))
        .transpose()?)
}

pub const SAVED_CA: &str = "lighthouse-ca.pem";

/// Refuse to send a secret over plain HTTP, except to this host itself.
pub fn check_secret_url(url: &str, allow_http: bool) -> anyhow::Result<()> {
    let u = reqwest::Url::parse(url)?;
    match u.scheme() {
        "https" => Ok(()),
        "http" if allow_http => Ok(()),
        "http" => {
            let loopback = match u.host() {
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                Some(url::Host::Domain(d)) => d == "localhost",
                None => false,
            };
            anyhow::ensure!(
                loopback,
                "refusing to send the join token over plain HTTP to {url}; use https:// \
                 (or --allow-http if a trusted network makes that acceptable)"
            );
            Ok(())
        }
        other => anyhow::bail!("unsupported URL scheme `{other}`"),
    }
}

/// The client's address as seen by the lighthouse. Behind a trusted proxy,
/// take the rightmost `X-Forwarded-For` hop that isn't one of our proxies
/// (left of that, the client can write anything). `None`: unknown.
pub fn client_ip(peer: IpAddr, forwarded_for: Option<&str>, trusted: &[IpNet]) -> Option<IpAddr> {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(&peer) {
        return Some(peer);
    }
    forwarded_for?
        .split(',')
        .rev()
        .map(|h| h.trim().parse::<IpAddr>())
        .find(|h| h.as_ref().map_or(true, |ip| !is_trusted(ip)))
        .and_then(Result::ok)
}

/// Reload the certificate from disk on SIGHUP (e.g. after ACME renewal).
#[cfg(unix)]
pub async fn reload_on_sighup(
    config: axum_server::tls_rustls::RustlsConfig,
    cert: PathBuf,
    key: PathBuf,
) {
    use tokio::signal::unix::{SignalKind, signal};
    let Ok(mut hup) = signal(SignalKind::hangup()) else {
        tracing::warn!("no SIGHUP handler: TLS certificate reload disabled");
        return;
    };
    while hup.recv().await.is_some() {
        match config.reload_from_pem_file(&cert, &key).await {
            Ok(()) => tracing::info!(cert = %cert.display(), "TLS certificate reloaded"),
            Err(e) => tracing::error!(error = %e, "TLS reload failed; keeping the old certificate"),
        }
    }
}

/// Development helper: a private CA plus a server certificate for `names`
/// (DNS names or IPs). Writes `ca.pem` (give it to clients with
/// `--lighthouse-ca`), `tls.crt` and `tls.key`.
pub fn self_signed(out: &Path, names: &[String], days: i64) -> anyhow::Result<()> {
    let now = time::OffsetDateTime::now_utc();

    let ca_key = KeyPair::generate()?;
    let mut ca = CertificateParams::new(vec![])?;
    ca.distinguished_name
        .push(DnType::CommonName, "orbitae lighthouse TLS CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca.not_before = now - time::Duration::minutes(5);
    ca.not_after = now + time::Duration::days(days);
    let ca_cert = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key);

    let key = KeyPair::generate()?;
    let mut leaf = CertificateParams::new(vec![])?;
    leaf.distinguished_name.push(
        DnType::CommonName,
        names.first().map_or("lighthouse", String::as_str),
    );
    leaf.subject_alt_names = names
        .iter()
        .map(|n| match n.parse::<IpAddr>() {
            Ok(ip) => Ok(SanType::IpAddress(ip)),
            Err(_) => Ok(SanType::DnsName(n.as_str().try_into()?)),
        })
        .collect::<Result<_, rcgen::Error>>()?;
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.not_before = now - time::Duration::minutes(5);
    leaf.not_after = now + time::Duration::days(days);
    let cert = leaf.signed_by(&key, &issuer)?;

    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("ca.pem"), ca_cert.pem())?;
    std::fs::write(out.join("tls.crt"), cert.pem())?;
    crate::state::write_private(&out.join("tls.key"), key.serialize_pem().as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(s: &[&str]) -> Vec<IpNet> {
        s.iter().map(|n| n.parse().unwrap()).collect()
    }

    #[test]
    fn forwarded_for_only_counts_behind_trusted_proxies() {
        let proxy: IpAddr = "10.0.0.5".parse().unwrap();
        let direct: IpAddr = "203.0.113.9".parse().unwrap();
        let trusted = nets(&["10.0.0.0/24"]);
        // Not from our proxy: the header is ignored (anyone can send it).
        assert_eq!(client_ip(direct, Some("1.2.3.4"), &trusted), Some(direct));
        // From our proxy: rightmost untrusted hop; the client-written left part is ignored.
        assert_eq!(
            client_ip(proxy, Some("6.6.6.6, 198.51.100.7, 10.0.0.4"), &trusted),
            Some("198.51.100.7".parse().unwrap())
        );
        // From our proxy, header missing or garbage: unknown, not the proxy's IP.
        assert_eq!(client_ip(proxy, None, &trusted), None);
        assert_eq!(client_ip(proxy, Some("nonsense"), &trusted), None);
    }

    #[test]
    fn join_tokens_never_go_over_plain_http_by_accident() {
        assert!(check_secret_url("https://lh.example", false).is_ok());
        assert!(check_secret_url("http://127.0.0.1:8443", false).is_ok());
        assert!(check_secret_url("http://localhost:8443", false).is_ok());
        assert!(check_secret_url("http://lh.example", false).is_err());
        assert!(check_secret_url("http://10.77.4.2:18443", false).is_err());
        assert!(check_secret_url("http://10.77.4.2:18443", true).is_ok());
        assert!(check_secret_url("ftp://lh.example", true).is_err());
    }

    #[tokio::test]
    async fn https_with_pinned_ca_and_live_reload() {
        use axum::{Router, routing::get};
        use axum_server::tls_rustls::RustlsConfig;

        let dir = std::env::temp_dir().join(format!("orbitae-tls-test-{}", std::process::id()));
        let names = ["127.0.0.1".to_string(), "localhost".to_string()];
        self_signed(&dir.join("a"), &names, 1).unwrap();
        self_signed(&dir.join("b"), &names, 1).unwrap();
        let ca = |set: &str| std::fs::read_to_string(dir.join(set).join("ca.pem")).unwrap();
        let file = |set: &str, f: &str| dir.join(set).join(f);

        let config = RustlsConfig::from_pem_file(file("a", "tls.crt"), file("a", "tls.key"))
            .await
            .unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = axum_server::Handle::new();
        let app = Router::new().route("/readyz", get(|| async { "ok" }));
        let server = axum_server::from_tcp_rustls(listener, config.clone())
            .unwrap()
            .handle(handle.clone());
        tokio::spawn(server.serve(app.into_make_service()));

        let url = format!("https://127.0.0.1:{port}/readyz");
        let get = |ca: Option<String>| {
            let url = url.clone();
            async move {
                client(ca.as_deref(), Duration::from_secs(5))
                    .unwrap()
                    .get(&url)
                    .send()
                    .await
            }
        };
        assert!(get(Some(ca("a"))).await.is_ok(), "pinned CA accepted");
        assert!(
            get(None).await.is_err(),
            "public roots don't know a private CA"
        );
        assert!(
            get(Some(ca("b"))).await.is_err(),
            "pinning means only that CA"
        );

        // What SIGHUP does: new certificate, no restart, no dropped listener.
        config
            .reload_from_pem_file(file("b", "tls.crt"), file("b", "tls.key"))
            .await
            .unwrap();
        assert!(
            get(Some(ca("b"))).await.is_ok(),
            "reloaded certificate served"
        );
        assert!(get(Some(ca("a"))).await.is_err());

        handle.shutdown();
        let _ = std::fs::remove_dir_all(dir);
    }
}
