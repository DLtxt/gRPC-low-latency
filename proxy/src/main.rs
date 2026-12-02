//! The proxy server.
//!
//! Two backends serve the same API and are selected with `PROXY_MODE`:
//!
//! * `pool` (default) -- M3's worker pool: N OS threads, N sessions, bounded queue.
//! * `single` -- M2's baseline: one session behind a mutex, blocking the runtime.
//!
//! Keeping the baseline runnable is what makes the improvement measurable: flipping one
//! variable with the gRPC stack, codec, and handlers held identical isolates the pool's
//! contribution far better than comparing two separately written programs.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use grpc_low_latency_proxy::approval::{self, ApproverKeys};
use grpc_low_latency_proxy::authz::Authorizer;
use grpc_low_latency_proxy::cache::{CacheConfig, PublicKeyCache};
use grpc_low_latency_proxy::grpc::{PooledService, SingleSessionService};
use grpc_low_latency_proxy::pkcs11::Purpose;
use grpc_low_latency_proxy::pkcs11::{Pool, PoolConfig, TokenConfig};
use grpc_low_latency_proxy::proto::v1::hsm_service_server::HsmServiceServer;
use grpc_low_latency_proxy::proto::v1::FILE_DESCRIPTOR_SET;
use grpc_low_latency_proxy::release::{ReleaseGuard, ReleasePolicy};
use grpc_low_latency_proxy::reload::{self, PolicyFile, PolicyReload, Reload, ReloadSettings};
use grpc_low_latency_proxy::resilience::{
    BreakerConfig, CircuitBreaker, RateLimitConfig, RateLimiter,
};
use grpc_low_latency_proxy::telemetry;
use grpc_low_latency_proxy::tls::{self, ReloadableTls, TlsSettings};
use grpc_low_latency_proxy::transfer::{TransferGuard, TransferPolicy};
use tonic::transport::server::Router;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<()> {
    init_tracing();

    // rustls refuses to pick a crypto provider when more than one is available, and
    // this crate makes two reachable: tonic's tls-ring feature, and the `ring` used
    // directly for in-process ECDSA verification (M5). Without an explicit choice the
    // server panics on the first TLS handshake -- which only shows up when TLS is on,
    // so local plaintext benchmarking never hit it.
    if rustls::crypto::ring::default_provider()
        .install_default()
        .is_err()
    {
        tracing::debug!("a rustls crypto provider was already installed");
    }

    // Installed before anything else records: metrics emitted before the recorder exists
    // are silently dropped, which shows up later as a dashboard panel that is empty for
    // no discoverable reason.
    let prometheus = telemetry::install()?;

    let token = TokenConfig::from_env()?;
    let listen_addr: std::net::SocketAddr = std::env::var("LISTEN_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:50051".to_string())
        .parse()
        .context("LISTEN_ADDR is not a valid socket address")?;

    // mTLS and the policy travel together: without a client certificate there is no
    // identity, and without an identity the policy cannot be evaluated. Enabling one
    // without the other would be security theatre, so they are configured as a unit.
    let security = load_security()?;
    let transfers = load_transfers(security.as_ref())?;
    let releases = load_releases(security.as_ref())?;
    let purpose_keys = approval::purpose_map(
        transfers
            .policy()
            .key_labels()
            .map(|label| (label.to_string(), Purpose::Transfer))
            .chain(
                releases
                    .policy()
                    .key_labels()
                    .map(|label| (label.to_string(), Purpose::Release)),
            ),
    )?;
    if let Some(security) = &security {
        approval::check_grants(&security.authorizer.policy(), &purpose_keys)
            .context("the authorization policy contradicts the transfer or release policy")?;
    }

    // From here on, new certificates and a new authorization policy are picked up without
    // a restart (M12). The policy reload re-runs the check above, and keeps the policy in
    // force if the new one fails it.
    let mut reloadable: Vec<Arc<dyn Reload>> = Vec::new();
    if let Some(security) = &security {
        reloadable.push(Arc::clone(&security.tls) as Arc<dyn Reload>);
        reloadable.push(Arc::new(PolicyReload::new(
            security.policy_path.clone(),
            Arc::clone(&security.authorizer),
            purpose_keys.clone(),
            security.policy_fingerprint,
        )));
    }
    reload::spawn(reloadable, ReloadSettings::from_env()?);

    let admission = AdmissionConfig::from_env();
    tracing::info!(
        max_concurrent_streams = ?admission.max_concurrent_streams,
        concurrency_limit_per_connection = ?admission.concurrency_limit_per_connection,
        request_timeout_ms = ?admission.request_timeout.map(|d| d.as_millis()),
        "admission control"
    );
    let lifetime = ConnectionLifetime::from_env()?;
    match lifetime.max_age {
        Some(max_age) => tracing::info!(
            max_age_secs = max_age.as_secs(),
            grace_secs = lifetime.grace.as_secs(),
            "connections are closed after max_age, then reconnect with a fresh handshake"
        ),
        None => tracing::info!(
            "connections live as long as their clients keep them (MAX_CONNECTION_AGE_SECS=0)"
        ),
    }

    let reflection = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(FILE_DESCRIPTOR_SET)
        .build_v1()
        .context("failed to build the gRPC reflection service")?;

    let mode = std::env::var("PROXY_MODE").unwrap_or_else(|_| "pool".to_string());
    tracing::info!(
        module = %token.module_path,
        token = %token.token_label,
        %mode,
        "opening PKCS#11 token"
    );

    match mode.as_str() {
        "pool" => {
            let pool_config = PoolConfig::from_env();
            let pool_workers = pool_config.workers;
            let pool = Arc::new(
                Pool::start(token, pool_config)
                    .map_err(|e| anyhow::anyhow!("failed to start worker pool: {e}"))?,
            );

            let authorizer = security.as_ref().map(|s| Arc::clone(&s.authorizer));
            let cache_config = CacheConfig::from_env();
            tracing::info!(
                ttl_secs = cache_config.ttl.as_secs(),
                negative_ttl_secs = cache_config.negative_ttl.as_secs(),
                max_entries = cache_config.max_entries,
                "public key cache enabled"
            );
            let cache = Arc::new(PublicKeyCache::new(cache_config));

            let breaker = Arc::new(CircuitBreaker::new(BreakerConfig::from_env()));

            let rate_limiter = RateLimitConfig::from_env().map(|config| {
                tracing::info!(
                    per_second = config.per_second,
                    burst = config.burst,
                    "per-identity rate limiting enabled"
                );
                Arc::new(RateLimiter::new(config))
            });
            if rate_limiter.is_none() {
                tracing::info!("rate limiting disabled (set RATE_LIMIT_PER_SECOND to enable)");
            }

            check_purpose_keys(&pool, &purpose_keys).await?;

            metrics::gauge!(telemetry::metrics::WORKERS).set(pool_workers as f64);
            telemetry::spawn_gauge_sampler(
                Arc::clone(&pool),
                Arc::clone(&cache),
                Arc::clone(&breaker),
                Arc::clone(&transfers),
                Arc::clone(&releases),
                std::time::Duration::from_secs(1),
            );

            let metrics_addr: std::net::SocketAddr = std::env::var("METRICS_ADDR")
                .unwrap_or_else(|_| "0.0.0.0:9090".to_string())
                .parse()
                .context("METRICS_ADDR is not a valid socket address")?;
            tokio::spawn(async move {
                if let Err(e) = telemetry::serve(prometheus, metrics_addr).await {
                    tracing::error!(error = %e, "metrics endpoint stopped");
                }
            });

            let service = PooledService::new(
                Arc::clone(&pool),
                authorizer,
                Arc::clone(&cache),
                rate_limiter.clone(),
                Arc::clone(&breaker),
                Arc::clone(&transfers),
                Arc::clone(&releases),
            );
            tracing::info!(%listen_addr, tls = security.is_some(), "gRPC server listening");

            let router = server_builder(&admission, &lifetime)
                .add_service(HsmServiceServer::new(service))
                .add_service(reflection);
            serve(router, listen_addr, security.as_ref())
                .await
                .context("gRPC server failed")?;

            report_pool_metrics(&pool);
            {
                use std::sync::atomic::Ordering;
                tracing::info!(
                    state = breaker.state().as_str(),
                    trips = breaker.trips.load(Ordering::Relaxed),
                    rejected = breaker.rejected.load(Ordering::Relaxed),
                    "circuit breaker metrics"
                );
                if let Some(limiter) = &rate_limiter {
                    tracing::info!(
                        allowed = limiter.allowed.load(Ordering::Relaxed),
                        rejected = limiter.rejected.load(Ordering::Relaxed),
                        "rate limiter metrics"
                    );
                }
            }
            {
                let m = cache.metrics();
                tracing::info!(
                    hits = m.hits.load(std::sync::atomic::Ordering::Relaxed),
                    misses = m.misses.load(std::sync::atomic::Ordering::Relaxed),
                    negative_hits = m.negative_hits.load(std::sync::atomic::Ordering::Relaxed),
                    hit_ratio = format!("{:.4}", m.hit_ratio()),
                    entries = cache.entry_count(),
                    "public key cache metrics"
                );
            }
            if let Some(security) = &security {
                let m = security.authorizer.metrics();
                tracing::info!(
                    allowed = m.allowed_total.load(std::sync::atomic::Ordering::Relaxed),
                    denied = m.denied_total.load(std::sync::atomic::Ordering::Relaxed),
                    unauthenticated = m
                        .unauthenticated_total
                        .load(std::sync::atomic::Ordering::Relaxed),
                    "authorization metrics"
                );
            }

            // Drain in-flight work before the module is finalized.
            match Arc::try_unwrap(pool) {
                Ok(pool) => pool.shutdown(),
                Err(_) => tracing::warn!("pool still referenced at shutdown; skipping drain"),
            }
        }

        "single" => {
            let service = SingleSessionService::connect(&token, purpose_keys.clone())?;
            tracing::info!(%listen_addr, tls = security.is_some(), "gRPC server listening (M2 baseline)");

            let router = server_builder(&admission, &lifetime)
                .add_service(HsmServiceServer::new(service))
                .add_service(reflection);
            serve(router, listen_addr, security.as_ref())
                .await
                .context("gRPC server failed")?;
        }

        other => anyhow::bail!("PROXY_MODE must be 'pool' or 'single', got '{other}'"),
    }

    tracing::info!("shutdown complete");
    Ok(())
}

/// Queue wait against service time is the pair that makes the pool legible: service time
/// is what the token costs, queue wait is what the design costs under load.
fn report_pool_metrics(pool: &Pool) {
    use grpc_low_latency_proxy::pkcs11::metrics::PoolMetrics;

    let m = pool.metrics();
    tracing::info!(
        submitted = PoolMetrics::get(&m.jobs_submitted),
        completed = PoolMetrics::get(&m.jobs_completed),
        failed = PoolMetrics::get(&m.jobs_failed),
        rejected_queue_full = PoolMetrics::get(&m.jobs_rejected_queue_full),
        timed_out = PoolMetrics::get(&m.jobs_timed_out),
        session_resets = PoolMetrics::get(&m.session_resets),
        handle_cache_hits = PoolMetrics::get(&m.handle_cache_hits),
        handle_cache_misses = PoolMetrics::get(&m.handle_cache_misses),
        mean_queue_wait_us = m.mean_queue_wait_micros(),
        mean_service_us = m.mean_service_micros(),
        "pool metrics"
    );
}

/// mTLS and the authorization policy, which only make sense together.
struct Security {
    tls: Arc<ReloadableTls>,
    handshake_timeout: Duration,
    authorizer: Arc<Authorizer>,
    policy_path: std::path::PathBuf,
    /// Of the policy file the authorizer was loaded from, so the first reload check can
    /// tell whether it has changed since.
    policy_fingerprint: [u8; 32],
}

/// Admission control applied at the transport, before a request becomes a task.
///
/// M6 measured where overload latency actually accrues: with the pool's bounded queue
/// as the only defence, queue wait was 308 us and HSM service 259 us, while the p99 of
/// *accepted* requests reached ~9 ms. Roughly 97% of that was spent before the request
/// ever reached the shedding point -- in HTTP/2 stream handling and Tokio scheduling
/// under heavy contention.
///
/// Shedding at the pool queue protects the pool. It does not protect the tail, because
/// by then the damage is done. These limits push the refusal upstream:
///
/// * `max_concurrent_streams` bounds how many requests HTTP/2 will accept at once, so
///   excess waits at the protocol level instead of becoming a scheduled task.
/// * `concurrency_limit_per_connection` bounds in-flight handler work.
/// * `load_shed` turns "at the limit" into an immediate rejection rather than a queue.
struct AdmissionConfig {
    max_concurrent_streams: Option<u32>,
    concurrency_limit_per_connection: Option<usize>,
    request_timeout: Option<std::time::Duration>,
}

impl AdmissionConfig {
    fn from_env() -> Self {
        fn env_parse<T: std::str::FromStr>(key: &str) -> Option<T> {
            std::env::var(key).ok()?.parse().ok()
        }
        Self {
            max_concurrent_streams: env_parse("MAX_CONCURRENT_STREAMS"),
            concurrency_limit_per_connection: env_parse("CONCURRENCY_LIMIT_PER_CONNECTION"),
            request_timeout: env_parse::<u64>("REQUEST_TIMEOUT_MS")
                .map(std::time::Duration::from_millis),
        }
    }
}

/// How long a connection may live (M12).
///
/// A TLS handshake checks a client's certificate once. After that the connection is
/// trusted for as long as it stays open, which for a gRPC client can be indefinitely:
/// a certificate revoked or expired since would go on working over it. Capping the age
/// closes every connection in time, gracefully -- HTTP/2 GOAWAY, in-flight requests
/// finish -- and the client's reconnect is checked against the current certificates and
/// revocation list.
struct ConnectionLifetime {
    max_age: Option<Duration>,
    grace: Duration,
}

impl ConnectionLifetime {
    /// `MAX_CONNECTION_AGE_SECS` (default 3600; 0 means no limit) and
    /// `MAX_CONNECTION_AGE_GRACE_SECS` (default 30): how long requests still in flight
    /// get before the connection is closed regardless.
    fn from_env() -> Result<Self> {
        let secs = |variable: &str, default: u64| -> Result<u64> {
            match std::env::var(variable) {
                Ok(value) => value.parse().with_context(|| {
                    format!("{variable} must be a whole number of seconds, got '{value}'")
                }),
                Err(_) => Ok(default),
            }
        };
        let max_age = secs("MAX_CONNECTION_AGE_SECS", 3_600)?;
        Ok(Self {
            max_age: (max_age > 0).then(|| Duration::from_secs(max_age)),
            grace: Duration::from_secs(secs("MAX_CONNECTION_AGE_GRACE_SECS", 30)?),
        })
    }
}

/// A server builder with connection lifetime and admission control applied. TLS is not
/// configured here: with mTLS on, `serve` hands tonic connections that have already
/// completed their handshakes.
fn server_builder(admission: &AdmissionConfig, lifetime: &ConnectionLifetime) -> Server {
    let mut builder = Server::builder();

    if let Some(max_age) = lifetime.max_age {
        builder = builder
            .max_connection_age(max_age)
            .max_connection_age_grace(lifetime.grace);
    }

    if let Some(streams) = admission.max_concurrent_streams {
        builder = builder.max_concurrent_streams(Some(streams));
    }

    if let Some(limit) = admission.concurrency_limit_per_connection {
        // load_shed is what makes the limit protect the tail rather than merely cap
        // it: without it, requests over the limit wait in a tower queue, which is the
        // unbounded-queueing failure this whole milestone exists to avoid.
        builder = builder
            .concurrency_limit_per_connection(limit)
            .load_shed(true);
    }

    if let Some(timeout) = admission.request_timeout {
        builder = builder.timeout(timeout);
    }

    builder
}

/// Serve until SIGINT or SIGTERM.
///
/// Plaintext goes through tonic's own listener, exactly as before M12, so the benchmark
/// baseline is untouched. With mTLS the proxy accepts connections and completes their
/// handshakes itself (`tls::incoming`), which is what lets certificates change underneath
/// a running server.
async fn serve(
    router: Router,
    listen_addr: std::net::SocketAddr,
    security: Option<&Security>,
) -> Result<()> {
    let Some(security) = security else {
        router
            .serve_with_shutdown(listen_addr, shutdown_signal())
            .await?;
        return Ok(());
    };

    let listener = tls::bind(listen_addr).await?;
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = stop.send(true);
    });
    let incoming = tls::incoming(
        listener,
        Arc::clone(&security.tls),
        security.handshake_timeout,
        stopped.clone(),
    );
    let mut stopped = stopped;
    router
        .serve_with_incoming_shutdown(incoming, async move {
            tls::until_stopped(&mut stopped).await;
        })
        .await?;
    Ok(())
}

/// Load certificates and the authorization policy.
///
/// Defaults to requiring mTLS. Running without it is possible -- the benchmark A/B needs
/// a plaintext baseline to measure TLS cost against -- but it must be asked for
/// explicitly and it announces itself loudly, because a server that silently accepts
/// anonymous callers is the failure this whole milestone exists to prevent.
fn load_security() -> Result<Option<Security>> {
    let enabled = std::env::var("PROXY_TLS").unwrap_or_else(|_| "on".to_string());
    if enabled == "off" {
        tracing::warn!(
            "PROXY_TLS=off: serving PLAINTEXT with NO client authentication and NO \
             authorization policy. Every caller is anonymous and every key is reachable. \
             This is for benchmarking only."
        );
        return Ok(None);
    }

    let policy_path = std::path::PathBuf::from(
        std::env::var("AUTHZ_POLICY").unwrap_or_else(|_| "policy/authz.toml".to_string()),
    );

    // Client certificates are required, not merely requested: the verifier rejects a
    // handshake without one, so an unauthenticated caller never reaches a handler.
    let settings = TlsSettings::from_env()?;
    if settings.paths.crl.is_none() {
        tracing::warn!(
            "TLS_REVOCATION=off: revoked client certificates are accepted until they expire. \
             Suits short-lived certificates (SPIRE's last an hour); remove an identity from \
             the authorization policy to cut it off sooner."
        );
    }
    let tls = ReloadableTls::load(&settings)?;

    // Read once, so the policy in force and the fingerprint the first reload compares
    // against describe the same bytes.
    let policy_file = PolicyFile::read(&policy_path);
    let policy = policy_file.parse(&policy_path)?;
    tracing::info!(
        policy = %policy_path.display(),
        identities = policy.identity_count(),
        grants = policy.grant_count(),
        "mTLS enabled; authorization policy loaded"
    );

    Ok(Some(Security {
        tls,
        handshake_timeout: settings.handshake_timeout,
        authorizer: Arc::new(Authorizer::new(policy)),
        policy_path,
        policy_fingerprint: policy_file.fingerprint(),
    }))
}

/// Load the transfer policy and, with mTLS on, the approver keys it names.
///
/// Unlike the authorization policy this is loaded with mTLS off too: it is what makes a
/// transfer key refuse the generic `Sign` RPC, and that refusal must not depend on how
/// the transport is configured. Without mTLS the transfer RPCs themselves are refused,
/// so the approver keys are not needed and not read.
///
/// An absent file at the default path means no transfer keys. An absent file that was
/// asked for by name is an error: a typo in `TRANSFER_POLICY` must not quietly remove
/// every limit.
fn load_transfers(security: Option<&Security>) -> Result<Arc<TransferGuard>> {
    let (path, explicit) = policy_path("TRANSFER_POLICY", "policy/transfers.toml");
    let policy = if explicit || std::path::Path::new(&path).exists() {
        TransferPolicy::load(&path)?
    } else {
        tracing::info!(policy = %path, "no transfer policy; no keys are transfer keys");
        TransferPolicy::empty()
    };

    if security.is_none() {
        if policy.key_count() > 0 {
            tracing::warn!(
                transfer_keys = policy.key_count(),
                "PROXY_TLS=off: transfer keys refuse Sign and SignTransfer alike"
            );
        }
        return Ok(Arc::new(TransferGuard::new(policy, ApproverKeys::none())));
    }

    let approver_keys = load_approver_keys(policy.approver_names(), "transfers");
    tracing::info!(
        policy = %path,
        transfer_keys = policy.key_count(),
        approver_keys = approver_keys.len(),
        "transfer policy loaded"
    );
    Ok(Arc::new(TransferGuard::new(policy, approver_keys)))
}

/// Load the release policy, on the same terms as the transfer policy: with mTLS off too,
/// because it is what makes a release key refuse `Sign`, and an absent file is an error
/// only when `RELEASE_POLICY` names it.
fn load_releases(security: Option<&Security>) -> Result<Arc<ReleaseGuard>> {
    let (path, explicit) = policy_path("RELEASE_POLICY", "policy/releases.toml");
    let policy = if explicit || std::path::Path::new(&path).exists() {
        ReleasePolicy::load(&path)?
    } else {
        tracing::info!(policy = %path, "no release policy; no keys are release keys");
        ReleasePolicy::empty()
    };

    if security.is_none() {
        if policy.key_count() > 0 {
            tracing::warn!(
                release_keys = policy.key_count(),
                "PROXY_TLS=off: release keys refuse Sign and SignRelease alike"
            );
        }
        return Ok(Arc::new(ReleaseGuard::new(policy, ApproverKeys::none())));
    }

    let approver_keys = load_approver_keys(policy.approver_names(), "releases");
    tracing::info!(
        policy = %path,
        release_keys = policy.key_count(),
        approver_keys = approver_keys.len(),
        "release policy loaded"
    );
    Ok(Arc::new(ReleaseGuard::new(policy, approver_keys)))
}

/// The policy file named by `variable`, and whether it was named explicitly.
fn policy_path(variable: &str, default: &str) -> (String, bool) {
    match std::env::var(variable) {
        Ok(path) => (path, true),
        Err(_) => (default.to_string(), false),
    }
}

/// Approver public keys, from beside the TLS material. The private halves are the
/// approvers' own, and the proxy has no setting that would point it at them.
fn load_approver_keys<'a>(names: impl IntoIterator<Item = &'a str>, held: &str) -> ApproverKeys {
    let cert_dir = std::env::var("CERT_DIR").unwrap_or_else(|_| "certs".to_string());
    let key_dir = std::path::Path::new(&cert_dir).join("approvers");
    let (approver_keys, problems) = ApproverKeys::load(&key_dir, names);
    for problem in &problems {
        // Not fatal: without the key, that approver's signatures cannot verify, so a
        // held request fails closed while everything else keeps working.
        tracing::warn!(
            "{problem}; held {held} cannot count this approver (run scripts/gen-certs.sh)"
        );
    }
    approver_keys
}

/// Refuse to start if a policy and the token disagree about a key.
///
/// A key a policy treats as a transfer or release key, but the token does not mark for
/// that purpose, would be refused by its signing RPC -- the workers sign only with keys
/// marked for the purpose -- and, unmarked, would still be a blind signer to any other
/// software holding the PIN. That is a provisioning mistake, and startup is the time to
/// find it.
async fn check_purpose_keys(
    pool: &Pool,
    keys: &std::collections::HashMap<String, Purpose>,
) -> Result<()> {
    use grpc_low_latency_proxy::pkcs11::{JobRequest, JobResponse, PoolError};

    for (label, &purpose) in keys {
        let outcome = pool
            .submit(JobRequest::DescribeKey {
                key_label: label.clone(),
            })
            .await;
        match outcome {
            Ok(JobResponse::KeyDescription { purpose: marked }) if marked == Some(purpose) => {
                tracing::info!(key = %label, purpose = purpose.as_str(), "key is marked for its purpose")
            }
            Ok(JobResponse::KeyDescription { purpose: marked }) => anyhow::bail!(
                "'{label}' is a {} key in its policy, but the token marks it as {}; provision \
                 it with `provision`, or remove it from the policy",
                purpose.as_str(),
                marked.map_or("an ordinary key".to_string(), |other| format!(
                    "a {} key",
                    other.as_str()
                ))
            ),
            Err(PoolError::KeyNotFound(_)) => tracing::warn!(
                key = %label,
                "{} key is not on the token; {} will fail until it is provisioned",
                purpose.as_str(),
                purpose.rpc()
            ),
            Ok(other) => anyhow::bail!("unexpected response describing '{label}': {other:?}"),
            Err(e) => anyhow::bail!("could not check {} key '{label}': {e}", purpose.as_str()),
        }
    }
    Ok(())
}

fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,grpc_low_latency_proxy=debug"));

    fmt().with_env_filter(filter).with_target(true).init();
}

/// Resolve on SIGINT or SIGTERM. SIGTERM matters because that is what Docker sends;
/// without it every `docker compose down` would be a 10-second timeout and a kill.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install SIGINT handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT, shutting down"),
        _ = terminate => tracing::info!("received SIGTERM, shutting down"),
    }
}
