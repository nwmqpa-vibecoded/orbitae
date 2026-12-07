//! Prometheus metrics, in the text exposition format, on a listener of their
//! own (`--metrics-listen`): never on the API the nodes use, which is public.
//! Plain HTTP without authentication, so bind it where only your scrapers can
//! reach it (the mesh, or a firewalled address).

use std::fmt::Write;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;

/// One scrape's worth of text.
#[derive(Default)]
pub struct Text(String);

impl Text {
    /// A metric family: `kind` is `gauge` or `counter`.
    pub fn family(&mut self, name: &str, kind: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}\n# TYPE {name} {kind}");
    }

    pub fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        self.0.push_str(name);
        for (i, (k, v)) in labels.iter().enumerate() {
            let v = v
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n");
            let _ = write!(self.0, "{}{k}=\"{v}\"", if i == 0 { '{' } else { ',' });
        }
        if !labels.is_empty() {
            self.0.push('}');
        }
        let _ = writeln!(self.0, " {value}");
    }

    /// A family with a single unlabelled sample.
    pub fn gauge(&mut self, name: &str, help: &str, value: impl std::fmt::Display) {
        self.family(name, "gauge", help);
        self.sample(name, &[], value);
    }

    pub fn finish(self) -> String {
        self.0
    }
}

/// Produces the current scrape.
pub type Source = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = String> + Send>> + Send + Sync>;

async fn scrape(State(source): State<Source>) -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        source().await,
    )
}

/// Bind now (so a bad address fails at start), then serve in the background.
pub async fn serve(listen: SocketAddr, source: Source) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen)
        .await
        .map_err(|e| anyhow::anyhow!("metrics listener {listen}: {e}"))?;
    let app = Router::new()
        .route("/metrics", get(scrape))
        .with_state(source);
    tracing::info!(%listen, "metrics up");
    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!(error = %e, "metrics server stopped");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposition_format() {
        let mut t = Text::default();
        t.gauge("up_seconds", "How long.", 3);
        t.family("requests_total", "counter", "Requests.");
        t.sample("requests_total", &[("path", "/a\"b"), ("code", "200")], 2);
        assert_eq!(
            t.finish(),
            "# HELP up_seconds How long.\n# TYPE up_seconds gauge\nup_seconds 3\n\
             # HELP requests_total Requests.\n# TYPE requests_total counter\n\
             requests_total{path=\"/a\\\"b\",code=\"200\"} 2\n"
        );
    }
}
