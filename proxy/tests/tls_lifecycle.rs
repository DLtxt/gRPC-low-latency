//! Certificates renewed and revoked under a running server (M12).
//!
//! Real handshakes against the proxy's own accept loop, with certificates made by the
//! scripts that make them in practice -- scripts/gen-certs.sh and scripts/revoke-cert.sh
//! -- so a disagreement between the scripts and the server shows up here.
//!
//! Needs OpenSSL 3 on PATH, which the scripts do; skips without it.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use grpc_low_latency_proxy::reload::{Check, Reload};
use grpc_low_latency_proxy::tls::{self, ReloadableTls, TlsPaths, TlsSettings};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_stream::StreamExt;

fn openssl3() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|out| String::from_utf8_lossy(&out.stdout).starts_with("OpenSSL 3"))
}

/// A scratch PKI made by the project's own scripts.
struct Pki {
    root: PathBuf,
}

impl Pki {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tls-lifecycle-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let pki = Self { root };
        pki.script("gen-certs.sh", &[]);
        pki
    }

    fn certs(&self) -> PathBuf {
        self.root.join("certs")
    }

    fn file(&self, name: &str) -> PathBuf {
        self.certs().join(name)
    }

    fn script(&self, script: &str, args: &[&str]) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../scripts")
            .join(script);
        let out = Command::new(&path)
            .args(args)
            .env("CERT_DIR", self.certs())
            .env("CA_DIR", self.root.join("ca"))
            .env("APPROVER_KEY_DIR", self.root.join("approvers"))
            .env("APPROVERS", "")
            .env("WORKLOADS", "payments batch")
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{script} {args:?} failed:\n{text}");
        text
    }

    fn settings(&self) -> TlsSettings {
        TlsSettings {
            paths: TlsPaths {
                cert: self.file("server.crt"),
                key: self.file("server.key"),
                client_ca: self.file("ca.crt"),
                crl: Some(self.file("ca.crl")),
            },
            handshake_timeout: Duration::from_secs(5),
            wait_for_files: Duration::ZERO,
        }
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// The accept loop, serving `tls`. Each accepted connection is sent "ok", so a client
/// that reads it knows the server accepted its certificate.
async fn serve(
    tls: Arc<ReloadableTls>,
    handshake_timeout: Duration,
) -> (SocketAddr, watch::Sender<bool>) {
    let listener = tls::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = watch::channel(false);
    let mut incoming = tls::incoming(listener, tls, handshake_timeout, stopped);
    tokio::spawn(async move {
        while let Some(Ok(mut stream)) = incoming.next().await {
            tokio::spawn(async move {
                let _ = stream.write_all(b"ok").await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    (addr, stop)
}

/// Connect as the client whose certificate and key are `cert` and `key`, trusting
/// `ca`. The server's certificate on success; the error text on refusal.
async fn connect(addr: SocketAddr, ca: &Path, cert: &Path, key: &Path) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(ca).unwrap() {
        roots.add(ca.unwrap()).unwrap();
    }
    let chain: Vec<_> = CertificateDer::pem_file_iter(cert)
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_file(key).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(chain, key)
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];

    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let attempt = async {
        let mut stream = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await?;
        // With TLS 1.3 the client finishes first and hears about a refused certificate
        // on its first read, so a handshake alone proves nothing.
        let mut reply = [0u8; 2];
        stream.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        let (_, session) = stream.get_ref();
        Ok::<_, std::io::Error>(session.peer_certificates().unwrap()[0].to_vec())
    };
    tokio::time::timeout(Duration::from_secs(5), attempt)
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_renew_and_revoke_under_a_running_server() {
    if !openssl3() {
        eprintln!("skipping: needs OpenSSL 3 on PATH");
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pki = Pki::new("main");
    let tls = ReloadableTls::load(&pki.settings()).unwrap();
    let (addr, _stop) = serve(Arc::clone(&tls), Duration::from_secs(5)).await;
    let ca = pki.file("ca.crt");
    let client = |name: &str| {
        (
            pki.file(&format!("{name}.crt")),
            pki.file(&format!("{name}.key")),
        )
    };

    // Both workloads connect.
    let (payments_crt, payments_key) = client("payments");
    let first_server_cert = connect(addr, &ca, &payments_crt, &payments_key)
        .await
        .unwrap();
    let (batch_crt, batch_key) = client("batch");
    connect(addr, &ca, &batch_crt, &batch_key).await.unwrap();

    // Nothing changed, nothing reloaded.
    assert!(matches!(tls.check(false), Check::Unchanged));

    // Revoke batch. Keep a copy of its certificate and key, the way a thief would.
    let stolen_crt = pki.root.join("stolen-batch.crt");
    let stolen_key = pki.root.join("stolen-batch.key");
    std::fs::copy(&batch_crt, &stolen_crt).unwrap();
    std::fs::copy(&batch_key, &stolen_key).unwrap();
    pki.script("revoke-cert.sh", &["batch"]);
    // Still accepted until the server loads the new list...
    connect(addr, &ca, &stolen_crt, &stolen_key).await.unwrap();
    assert!(matches!(tls.check(false), Check::Reloaded(_)));
    // ...and refused after, while the replacement and everyone else carry on.
    let refused = connect(addr, &ca, &stolen_crt, &stolen_key)
        .await
        .unwrap_err();
    assert!(refused.contains("CertificateRevoked"), "{refused}");
    connect(addr, &ca, &batch_crt, &batch_key).await.unwrap();
    connect(addr, &ca, &payments_crt, &payments_key)
        .await
        .unwrap();

    // A new server certificate is served from the next connection on.
    pki.script("revoke-cert.sh", &["--reason", "superseded", "server"]);
    assert!(matches!(tls.check(false), Check::Reloaded(_)));
    let renewed_server_cert = connect(addr, &ca, &payments_crt, &payments_key)
        .await
        .unwrap();
    assert_ne!(first_server_cert, renewed_server_cert);

    // A broken key is refused once and reported once; the server keeps serving what it
    // had, and recovers when the file is put right.
    let key = std::fs::read(pki.file("server.key")).unwrap();
    std::fs::write(pki.file("server.key"), b"not a key").unwrap();
    let Check::Failed(error) = tls.check(false) else {
        panic!("a broken key should fail to load");
    };
    assert!(format!("{error:#}").contains("server.key"), "{error:#}");
    assert!(matches!(tls.check(false), Check::StillFailing));
    assert!(
        matches!(tls.check(true), Check::Failed(_)),
        "SIGHUP retries"
    );
    assert_eq!(
        connect(addr, &ca, &payments_crt, &payments_key)
            .await
            .unwrap(),
        renewed_server_cert
    );
    std::fs::write(pki.file("server.key"), key).unwrap();
    assert!(matches!(tls.check(false), Check::Restored));

    // A key from another certificate is caught before it is served.
    std::fs::copy(&payments_key, pki.file("server.key")).unwrap();
    let Check::Failed(error) = tls.check(false) else {
        panic!("a mismatched key should fail to load");
    };
    assert!(
        format!("{error:#}").contains("does not belong"),
        "{error:#}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_fails_closed() {
    if !openssl3() {
        eprintln!("skipping: needs OpenSSL 3 on PATH");
        return;
    }
    let pki = Pki::new("closed");

    // With revocation on, no list means no start, rather than silently checking nothing.
    let mut settings = pki.settings();
    settings.paths.crl = Some(pki.file("missing.crl"));
    let error = ReloadableTls::load(&settings)
        .err()
        .expect("no CRL, no load");
    assert!(format!("{error:#}").contains("missing.crl"), "{error:#}");

    // A list from another CA does not count, even one with the same name -- which is
    // what a list left over from a replaced CA looks like. Served, it would have every
    // client of this CA refused.
    let other = Pki::new("other");
    settings.paths.crl = Some(other.file("ca.crl"));
    let error = ReloadableTls::load(&settings)
        .err()
        .expect("foreign CRL, no load");
    assert!(
        format!("{error:#}").contains("not signed by that CA's key"),
        "{error:#}"
    );

    // Turned off on purpose, it loads.
    settings.paths.crl = None;
    ReloadableTls::load(&settings).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn silent_clients_are_cut_off() {
    if !openssl3() {
        eprintln!("skipping: needs OpenSSL 3 on PATH");
        return;
    }
    let pki = Pki::new("timeout");
    let tls = ReloadableTls::load(&pki.settings()).unwrap();
    let (addr, _stop) = serve(tls, Duration::from_millis(300)).await;

    // Connect and say nothing: the server hangs up once the handshake deadline passes.
    let mut silent = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(3), silent.read(&mut buf))
        .await
        .expect("the server should close a silent connection");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");

    // A client that does speak still gets in.
    connect(
        addr,
        &pki.file("ca.crt"),
        &pki.file("payments.crt"),
        &pki.file("payments.key"),
    )
    .await
    .unwrap();
}
