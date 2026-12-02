//! Accepting TLS connections with material that can change underneath (M12).
//!
//! tonic's own TLS support takes one certificate for the life of the server, and cannot
//! check a revocation list. So the proxy accepts connections itself and hands tonic the
//! finished TLS streams. Each new connection takes whichever configuration is current
//! at that moment; connections already open keep theirs until they close, which
//! `MAX_CONNECTION_AGE_SECS` guarantees happens.
//!
//! What tonic did that this must keep doing:
//!
//! * handshakes run concurrently, each in its own task, so one slow client cannot hold
//!   up everyone connecting behind it;
//! * `TCP_NODELAY` is set, or small gRPC frames wait on Nagle's algorithm and every
//!   latency figure in best_results.md moves;
//! * ALPN offers `h2` (set in material.rs).
//!
//! And one thing it did not: a handshake deadline. Without one, a client that connects
//! and sends nothing holds a socket and a task forever.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::ServerConfig;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_stream::wrappers::ReceiverStream;

use super::material::{build, Material, Snapshot, Summary, TlsPaths};
use super::TlsSettings;
use crate::reload::{lock, settle, Check, Reload, Tracker, Verdict};
use crate::telemetry::metrics::{
    TLS_CERT_NOT_AFTER, TLS_CERT_NOT_BEFORE, TLS_CRL_NEXT_UPDATE, TLS_CRL_REVOKED, TLS_HANDSHAKES,
};

/// The TLS configuration being served, and how to replace it.
pub struct ReloadableTls {
    paths: TlsPaths,
    provider: Arc<CryptoProvider>,
    current: RwLock<Arc<ServerConfig>>,
    tracker: Mutex<Tracker>,
}

impl ReloadableTls {
    /// Load the material, waiting up to `settings.wait_for_files` for it to appear and
    /// load cleanly. With SPIRE the proxy can start before spiffe-helper has written its
    /// first certificate.
    pub fn load(settings: &TlsSettings) -> Result<Arc<Self>> {
        // Named rather than taken from the process default, so the choice of crypto is
        // visible here and cannot change with what else installs a default.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let paths = settings.paths.clone();
        let deadline = Instant::now() + settings.wait_for_files;
        let mut waited = false;

        let (snapshot, material) = loop {
            let read = || Snapshot::read(&paths);
            let snapshot = settle(read(), read, Snapshot::fingerprint);
            match build(&snapshot, &provider) {
                Ok(material) => break (snapshot, material),
                Err(e) if Instant::now() < deadline => {
                    if !waited {
                        tracing::info!(
                            wait_secs = settings.wait_for_files.as_secs(),
                            "waiting for TLS material: {e:#}"
                        );
                        waited = true;
                    }
                    std::thread::sleep(Duration::from_secs(1));
                }
                Err(e) => return Err(e.context(
                    "cannot load the TLS material; run scripts/gen-certs.sh, or set PROXY_TLS=off",
                )),
            }
        };

        announce(&material.summary, "TLS material loaded");
        Ok(Arc::new(Self {
            paths,
            provider,
            current: RwLock::new(material.config),
            tracker: Mutex::new(Tracker::serving(snapshot.fingerprint())),
        }))
    }

    /// The configuration a connection accepted now should use.
    pub fn config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn install(&self, material: &Material) {
        *self.current.write().unwrap_or_else(PoisonError::into_inner) =
            Arc::clone(&material.config);
    }
}

impl Reload for ReloadableTls {
    fn name(&self) -> &'static str {
        "tls"
    }

    fn what(&self) -> &'static str {
        "TLS material"
    }

    fn check(&self, forced: bool) -> Check {
        let read = || Snapshot::read(&self.paths);
        let first = read();
        match lock(&self.tracker).verdict(first.fingerprint(), forced) {
            Verdict::Unchanged => return Check::Unchanged,
            Verdict::Restored => return Check::Restored,
            Verdict::StillFailing => return Check::StillFailing,
            Verdict::Load => {}
        }
        let snapshot = settle(first, read, Snapshot::fingerprint);
        match build(&snapshot, &self.provider) {
            Ok(material) => {
                self.install(&material);
                lock(&self.tracker).served(snapshot.fingerprint());
                announce(&material.summary, "");
                Check::Reloaded(material.summary.describe())
            }
            Err(error) => {
                lock(&self.tracker).refused(snapshot.fingerprint());
                Check::Failed(error)
            }
        }
    }
}

/// Publish the expiry gauges for `summary`, warn about anything close to expiry, and,
/// given a message, log what was loaded.
fn announce(summary: &Summary, message: &str) {
    use metrics::gauge;

    gauge!(TLS_CERT_NOT_BEFORE, "cert" => "server").set(summary.server.not_before as f64);
    gauge!(TLS_CERT_NOT_AFTER, "cert" => "server").set(summary.server.not_after as f64);
    if let Some(ca) = summary.latest_client_ca() {
        gauge!(TLS_CERT_NOT_BEFORE, "cert" => "client_ca").set(ca.not_before as f64);
        gauge!(TLS_CERT_NOT_AFTER, "cert" => "client_ca").set(ca.not_after as f64);
    }
    if let Some(crl) = &summary.crl {
        gauge!(TLS_CRL_REVOKED).set(crl.revoked as f64);
        if let Some(next) = crl.next_update {
            gauge!(TLS_CRL_NEXT_UPDATE).set(next as f64);
        }
    }

    if !message.is_empty() {
        tracing::info!("{message}: {}", summary.describe());
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    for warning in summary.warnings(now) {
        tracing::warn!("{warning}");
    }
}

/// Connections whose handshake finished and that tonic has not yet picked up. tonic
/// takes them as fast as they come; this only bounds a burst.
const ACCEPTED_BACKLOG: usize = 256;

/// Accept connections on `listener` and complete their TLS handshakes, yielding each
/// finished stream for `Router::serve_with_incoming_shutdown`.
///
/// Stops accepting when `stop` turns true, the same signal that starts tonic's graceful
/// shutdown, so no connection is accepted that nobody will serve.
pub fn incoming(
    listener: TcpListener,
    tls: Arc<ReloadableTls>,
    handshake_timeout: Duration,
    mut stop: watch::Receiver<bool>,
) -> ReceiverStream<std::io::Result<TlsStream<TcpStream>>> {
    let (accepted, stream) = mpsc::channel(ACCEPTED_BACKLOG);
    for result in ["ok", "failed", "timeout"] {
        metrics::counter!(TLS_HANDSHAKES, "result" => result).increment(0);
    }

    tokio::spawn(async move {
        loop {
            let (tcp, peer) = tokio::select! {
                () = until_stopped(&mut stop) => break,
                () = accepted.closed() => break,
                connection = listener.accept() => match connection {
                    Ok(connection) => connection,
                    Err(e) => {
                        // Out of file descriptors, most likely. Retrying at once would
                        // spin on the same error.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            if let Err(e) = tcp.set_nodelay(true) {
                tracing::debug!(%peer, error = %e, "could not set TCP_NODELAY");
            }
            let acceptor = TlsAcceptor::from(tls.config());
            tokio::spawn(handshake(
                acceptor,
                tcp,
                peer,
                handshake_timeout,
                accepted.clone(),
            ));
        }
        tracing::debug!("stopped accepting connections");
    });

    ReceiverStream::new(stream)
}

async fn handshake(
    acceptor: TlsAcceptor,
    tcp: TcpStream,
    peer: SocketAddr,
    timeout: Duration,
    accepted: mpsc::Sender<std::io::Result<TlsStream<TcpStream>>>,
) {
    match tokio::time::timeout(timeout, acceptor.accept(tcp)).await {
        Ok(Ok(stream)) => {
            metrics::counter!(TLS_HANDSHAKES, "result" => "ok").increment(1);
            // Fails only once the server has stopped taking connections.
            let _ = accepted.send(Ok(stream)).await;
        }
        Ok(Err(e)) => {
            // Refused client certificates are logged, with who and why, by the verifier.
            metrics::counter!(TLS_HANDSHAKES, "result" => "failed").increment(1);
            tracing::debug!(%peer, error = %e, "TLS handshake failed");
        }
        Err(_) => {
            metrics::counter!(TLS_HANDSHAKES, "result" => "timeout").increment(1);
            tracing::debug!(%peer, timeout_ms = timeout.as_millis() as u64, "TLS handshake timed out");
        }
    }
}

/// Resolve once `stop` is true.
pub async fn until_stopped(stop: &mut watch::Receiver<bool>) {
    // The guard `borrow_and_update` returns is dropped with the condition, before the
    // await: it is not Send, and the accept loop runs on any worker.
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            // The sender is gone without saying stop; nothing can stop this any more.
            std::future::pending::<()>().await;
        }
    }
}

/// Bind `addr` for [`incoming`].
pub async fn bind(addr: SocketAddr) -> Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to listen on {addr}"))
}
