//! Keychute server library. See docs/DESIGN.md and docs/IMPLEMENTATION.md.

pub mod api;
pub mod audit;
pub mod authn;
pub mod config;
pub mod crypto;
pub mod db;
pub mod injection;
pub mod notify;
pub mod policy;
pub mod proxy;
pub mod sigv4;
pub mod state;
pub mod summarizer;
pub mod ui;

use anyhow::Context;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

// Envoy Gateway's OIDC filter forwards the access token and keeps its session
// tokens in cookies.  An authenticated browser request can therefore exceed
// hyper's 16 KiB HTTP/2 default even though Envoy's own request-header budget
// still accepts it.  Keep the application ceiling aligned with the gateway so
// the backend cannot turn an otherwise valid approval POST into a bare 431.
const HTTP2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;

fn configure_http_server<A>(server: &mut axum_server::Server<A>) {
    server
        .http_builder()
        .http2()
        .max_header_list_size(HTTP2_MAX_HEADER_LIST_SIZE);
}

/// Resolves on SIGTERM (Kubernetes rollout / `docker stop`) or Ctrl-C.
///
/// SIGKILL is deliberately absent because it cannot be caught: the e2e harness
/// kills the server with `Child::kill()` (SIGKILL), so its restart tests —
/// including `restart_loses_passthrough_and_fails_closed` — keep their exact
/// meaning, with no drain and no chance to persist the ephemeral KEK.
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // Handler could not be installed; never fire this branch.
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "installing SIGTERM handler failed");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received Ctrl-C"),
        _ = terminate => tracing::info!("received SIGTERM"),
    }
}

/// Build the full HTTP router combining the `/v1` JSON API and the HTML UI.
///
/// `/v1`, `/v1/` and `/v1/{*rest}` are explicit routes on `api::router`, so
/// the router-level `fallback` only catches unknown non-API paths and renders
/// a human-friendly HTML 404 page. `method_not_allowed_fallback` inspects the
/// path so `/v1/*` keeps the marked JSON envelope while UI routes render HTML.
pub fn app(state: state::AppState) -> axum::Router {
    use axum::response::IntoResponse as _;

    api::router(state.clone())
        .merge(ui::router(state))
        .fallback(ui::not_found_response)
        .method_not_allowed_fallback(|uri: axum::http::Uri| async move {
            if api::is_api_path(uri.path()) {
                api::error::ApiFailure::MethodNotAllowed.into_response()
            } else {
                ui::method_not_allowed_response(uri).await
            }
        })
}

/// Run the server until shutdown.
pub async fn run(config: config::Config) -> anyhow::Result<()> {
    let state = state::AppState::init(config)
        .await
        .context("initializing")?;
    let app = app(state.clone());

    // Background sweeps: push outbox retry + request expiry + purge.
    let (sweeper_stop, sweeper_stopped) = tokio::sync::watch::channel(false);
    let sweeper = notify::spawn_sweeper(state.clone(), sweeper_stopped);

    let addr: std::net::SocketAddr = state.config.listen_addr.parse()?;
    let drain = Duration::from_secs(state.config.limits.drain_seconds);
    tracing::info!(
        %addr,
        tls = state.config.tls.is_some(),
        drain_seconds = drain.as_secs(),
        "keychute-server listening"
    );

    // One handle drives graceful shutdown for BOTH the TLS and plain paths: it
    // stops accepting new connections and gives in-flight responses `drain` to
    // finish before the remainder is closed.
    let handle = axum_server::Handle::new();
    let drain_started: std::sync::Arc<OnceLock<Instant>> = std::sync::Arc::new(OnceLock::new());
    let signal_task = tokio::spawn({
        let handle = handle.clone();
        let drain_started = drain_started.clone();
        async move {
            shutdown_signal().await;
            let _ = drain_started.set(Instant::now());
            tracing::info!(
                drain_seconds = drain.as_secs(),
                "shutdown signal received; draining in-flight requests"
            );
            // Stop the sweeper too: its next tick would only do work that is
            // about to be redone by the replacement process.
            let _ = sweeper_stop.send(true);
            handle.graceful_shutdown(Some(drain));
        }
    });

    let serve_result = match &state.config.tls {
        Some(tls) => {
            let rustls_config =
                axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path)
                    .await
                    .context("loading TLS cert/key")?;
            let mut server = axum_server::bind_rustls(addr, rustls_config);
            configure_http_server(&mut server);
            server.handle(handle).serve(app.into_make_service()).await
        }
        None => {
            let mut server = axum_server::bind(addr);
            configure_http_server(&mut server);
            server.handle(handle).serve(app.into_make_service()).await
        }
    };

    match drain_started.get() {
        Some(started) if started.elapsed() >= drain => tracing::warn!(
            drain_seconds = drain.as_secs(),
            "drain deadline reached; remaining in-flight requests were cut off"
        ),
        Some(started) => tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "in-flight requests drained; shutting down"
        ),
        // Server returned without a shutdown signal (bind/accept failure).
        None => signal_task.abort(),
    }
    // The sweeper was told to stop; do not let a sweep that is mid-push hold
    // the process open indefinitely.
    if tokio::time::timeout(Duration::from_secs(2), sweeper)
        .await
        .is_err()
    {
        tracing::warn!("background sweeper still busy at exit; abandoning it");
    }
    serve_result?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Router};

    #[tokio::test]
    async fn configured_http2_server_accepts_oidc_sized_headers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = axum_server::Handle::new();
        let mut server = axum_server::from_tcp(listener);
        configure_http_server(&mut server);
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        let task_handle = handle.clone();
        let task = tokio::spawn(async move {
            server
                .handle(task_handle)
                .serve(app.into_make_service())
                .await
        });

        let client = reqwest::Client::builder()
            .http2_prior_knowledge()
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{addr}/healthz"))
            .header("x-oidc-session-probe", "x".repeat(32 * 1024))
            .send()
            .await
            .unwrap();

        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        handle.graceful_shutdown(None);
        task.await.unwrap().unwrap();
    }
}
