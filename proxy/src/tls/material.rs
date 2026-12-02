//! The server's TLS material: reading it from disk, checking it, and building the rustls
//! configuration it describes.
//!
//! Everything a handshake needs is checked here, before the configuration is used, so a
//! mistake surfaces as a refused load -- a log line, a metric, and the previous material
//! kept in service -- rather than as every client being turned away.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, ensure, Context, Result};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sha2::{Digest, Sha256};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::{CertificateRevocationList, FromDer, X509Certificate};

use super::verifier::ObservedVerifier;

/// Where the material lives.
#[derive(Clone, Debug)]
pub struct TlsPaths {
    /// The server's certificate, then any intermediates.
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Every CA whose client certificates are accepted.
    pub client_ca: PathBuf,
    /// Revocation lists, one per CA. `None` turns revocation checking off.
    pub crl: Option<PathBuf>,
}

impl TlsPaths {
    pub fn files(&self) -> impl Iterator<Item = &Path> {
        [&self.cert, &self.key, &self.client_ca]
            .into_iter()
            .chain(&self.crl)
            .map(PathBuf::as_path)
    }
}

/// One file as it was read, or why it could not be.
struct FileRead {
    path: PathBuf,
    bytes: std::io::Result<Vec<u8>>,
}

impl FileRead {
    fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            bytes: std::fs::read(path),
        }
    }

    fn bytes(&self, what: &str) -> Result<&[u8]> {
        self.bytes
            .as_deref()
            .map_err(|e| anyhow!("cannot read the {what} at {}: {e}", self.path.display()))
    }
}

/// Every file, read in one pass, with a digest over all of them.
///
/// The digest is how a reload tells "nothing changed" from "something changed", and
/// covers files that could not be read too, so the same missing file is reported once
/// rather than on every check.
pub struct Snapshot {
    cert: FileRead,
    key: FileRead,
    client_ca: FileRead,
    crl: Option<FileRead>,
    fingerprint: [u8; 32],
}

impl Snapshot {
    pub fn read(paths: &TlsPaths) -> Self {
        let cert = FileRead::new(&paths.cert);
        let key = FileRead::new(&paths.key);
        let client_ca = FileRead::new(&paths.client_ca);
        let crl = paths.crl.as_deref().map(FileRead::new);

        let mut digest = Sha256::new();
        for file in [&cert, &key, &client_ca].into_iter().chain(&crl) {
            digest.update(file.path.as_os_str().as_encoded_bytes());
            match &file.bytes {
                Ok(bytes) => {
                    digest.update([1]);
                    digest.update((bytes.len() as u64).to_le_bytes());
                    digest.update(bytes);
                }
                Err(e) => {
                    digest.update([0]);
                    digest.update(e.kind().to_string());
                }
            }
        }

        Self {
            cert,
            key,
            client_ca,
            crl,
            fingerprint: digest.finalize().into(),
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

/// A certificate, as much of it as is worth reporting.
#[derive(Clone, Debug)]
pub struct CertInfo {
    /// The SPIFFE ID or other URI SAN, else the DNS names, else the Common Name.
    pub name: String,
    /// Upper-case hex, as `openssl x509 -serial` and scripts/revoke-cert.sh print it.
    pub serial: String,
    pub not_before: i64,
    pub not_after: i64,
}

/// The revocation lists, taken together.
#[derive(Clone, Debug)]
pub struct CrlInfo {
    pub lists: usize,
    pub revoked: usize,
    /// The soonest any of them says it will be replaced.
    pub next_update: Option<i64>,
}

#[derive(Clone, Debug)]
pub struct Summary {
    pub server: CertInfo,
    pub client_cas: Vec<CertInfo>,
    pub crl: Option<CrlInfo>,
}

impl Summary {
    /// The CA in the bundle that expires last: how long the bundle as a whole can still
    /// verify anything. During a CA rollover the bundle carries an old CA close to
    /// expiry by design, so the earliest expiry would raise false alarms.
    pub fn latest_client_ca(&self) -> Option<&CertInfo> {
        self.client_cas.iter().max_by_key(|ca| ca.not_after)
    }

    /// One line for the log.
    pub fn describe(&self) -> String {
        let mut line = format!(
            "server certificate {} (serial {}, valid until {})",
            self.server.name,
            self.server.serial,
            utc(self.server.not_after)
        );
        if let Some(ca) = self.latest_client_ca() {
            line.push_str(&format!(
                "; {} client CA{} (latest valid until {})",
                self.client_cas.len(),
                if self.client_cas.len() == 1 { "" } else { "s" },
                utc(ca.not_after)
            ));
        }
        match &self.crl {
            Some(crl) => line.push_str(&format!(
                "; revocation checked: {} revoked{}",
                crl.revoked,
                crl.next_update
                    .map(|t| format!(", list due for renewal {}", utc(t)))
                    .unwrap_or_default()
            )),
            None => line.push_str("; revocation not checked"),
        }
        line
    }

    /// Problems worth a warning even though the material loaded: certificates that have
    /// expired, are not valid yet, or are close enough to expiry that renewal should
    /// already have happened.
    pub fn warnings(&self, now: i64) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut check = |what: &str, cert: &CertInfo| {
            if now >= cert.not_after {
                warnings.push(format!(
                    "the {what} ({}) expired at {}",
                    cert.name,
                    utc(cert.not_after)
                ));
            } else if now < cert.not_before {
                warnings.push(format!(
                    "the {what} ({}) is not valid until {}; check the clocks",
                    cert.name,
                    utc(cert.not_before)
                ));
            } else if renewal_overdue(cert, now) {
                warnings.push(format!(
                    "the {what} ({}) expires at {}, and should have been renewed by now",
                    cert.name,
                    utc(cert.not_after)
                ));
            }
        };
        check("server certificate", &self.server);
        if let Some(ca) = self.latest_client_ca() {
            check("client CA", ca);
        }
        if let Some(next) = self.crl.as_ref().and_then(|crl| crl.next_update) {
            if now >= next {
                warnings.push(format!(
                    "the revocation list was due to be replaced at {}; it is still used",
                    utc(next)
                ));
            }
        }
        warnings
    }
}

/// Less than a fifth of the certificate's lifetime is left. Renewal happens at a third
/// (scripts/gen-certs.sh; SPIRE at a half), so this means renewal did not happen. The
/// Prometheus alert uses the same rule.
fn renewal_overdue(cert: &CertInfo, now: i64) -> bool {
    let lifetime = cert.not_after - cert.not_before;
    lifetime > 0 && (cert.not_after - now) * 5 < lifetime
}

/// Built material, ready to serve.
pub struct Material {
    pub config: Arc<ServerConfig>,
    pub summary: Summary,
}

/// Check the material in `snapshot` and build the configuration it describes.
pub fn build(snapshot: &Snapshot, provider: &Arc<CryptoProvider>) -> Result<Material> {
    let cert_path = snapshot.cert.path.display();
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(snapshot.cert.bytes("server certificate")?)
            .collect::<Result<_, _>>()
            .with_context(|| format!("{cert_path} is not a PEM certificate chain"))?;
    ensure!(!chain.is_empty(), "{cert_path} holds no certificate");
    let server = cert_info(&chain[0]).with_context(|| format!("{cert_path}: bad certificate"))?;

    let key_path = snapshot.key.path.display();
    let key = PrivateKeyDer::from_pem_slice(snapshot.key.bytes("server key")?)
        .with_context(|| format!("{key_path} holds no private key in PEM"))?;

    let ca_path = snapshot.client_ca.path.display();
    let cas: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(snapshot.client_ca.bytes("client CA bundle")?)
            .collect::<Result<_, _>>()
            .with_context(|| format!("{ca_path} is not a PEM certificate bundle"))?;
    ensure!(!cas.is_empty(), "{ca_path} holds no CA certificate");
    let mut roots = RootCertStore::empty();
    let mut client_cas = Vec::with_capacity(cas.len());
    for (i, ca) in cas.iter().enumerate() {
        roots
            .add(ca.clone())
            .with_context(|| format!("{ca_path}: certificate {} is not a usable CA", i + 1))?;
        client_cas
            .push(cert_info(ca).with_context(|| format!("{ca_path}: certificate {}", i + 1))?);
    }

    let mut verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone());
    let mut crl_info = None;
    if let Some(file) = &snapshot.crl {
        let crls = revocation_lists(file, &cas)?;
        crl_info = Some(crls.info);
        // Defaults kept on purpose: a certificate whose issuer has no list is refused
        // (revocation_lists already insists every CA has one), and a list past its
        // nextUpdate is still used, with a warning and an alert, rather than taken as
        // a reason to refuse every client (docs/m12-cert-lifecycle.md).
        verifier = verifier.with_crls(crls.lists);
    }
    let verifier = verifier
        .build()
        .context("could not build the client certificate verifier")?;

    let mut config = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("the crypto provider supports no safe TLS version")?
        .with_client_cert_verifier(Arc::new(ObservedVerifier::new(verifier)))
        .with_single_cert(chain, key)
        .map_err(|e| match e {
            rustls::Error::InconsistentKeys(_) => {
                anyhow!("the private key in {key_path} does not belong to the certificate in {cert_path}")
            }
            other => anyhow!(other).context(format!("cannot serve {cert_path} with {key_path}")),
        })?;
    // gRPC is HTTP/2 only, and its clients insist on agreeing that during the handshake.
    config.alpn_protocols = vec![b"h2".to_vec()];

    Ok(Material {
        config: Arc::new(config),
        summary: Summary {
            server,
            client_cas,
            crl: crl_info,
        },
    })
}

struct RevocationLists {
    lists: Vec<CertificateRevocationListDer<'static>>,
    info: CrlInfo,
}

/// Read the revocation lists and insist on a valid one from every CA.
///
/// rustls refuses a certificate whose issuer has no list -- correctly, since its status
/// is unknown -- and one whose issuer's list does not verify. Either would look like
/// every client from that CA being rejected one by one, so both refuse the load instead,
/// and say why. The likeliest cause of the second is a list left over from a CA that
/// was replaced: the new CA has the same name and a different key.
fn revocation_lists(file: &FileRead, cas: &[CertificateDer<'_>]) -> Result<RevocationLists> {
    let path = file.path.display();
    let lists: Vec<CertificateRevocationListDer<'static>> =
        CertificateRevocationListDer::pem_slice_iter(file.bytes("revocation list")?)
            .collect::<Result<_, _>>()
            .with_context(|| format!("{path} is not a PEM revocation list"))?;
    ensure!(
        !lists.is_empty(),
        "{path} holds no revocation list; run scripts/gen-certs.sh, or set TLS_REVOCATION=off"
    );

    let mut parsed = Vec::with_capacity(lists.len());
    for (i, der) in lists.iter().enumerate() {
        let (_, crl) = CertificateRevocationList::from_der(der.as_ref())
            .map_err(|e| anyhow!("{path}: revocation list {} does not parse: {e}", i + 1))?;
        parsed.push(crl);
    }

    for ca in cas {
        let (_, ca) = X509Certificate::from_der(ca.as_ref())
            .map_err(|e| anyhow!("a client CA does not parse: {e}"))?;
        let subject = ca.subject();
        let mut from_ca = parsed
            .iter()
            .filter(|crl| crl.issuer().as_raw() == subject.as_raw())
            .peekable();
        ensure!(
            from_ca.peek().is_some(),
            "{path} has no revocation list from the CA '{subject}', so every certificate it \
             issued would be refused; run scripts/gen-certs.sh, or set TLS_REVOCATION=off"
        );
        ensure!(
            from_ca.any(|crl| crl.verify_signature(ca.public_key()).is_ok()),
            "the revocation list in {path} names '{subject}' as its issuer, but is not signed \
             by that CA's key (left over from a replaced CA?), so every certificate it issued \
             would be refused; run scripts/gen-certs.sh, or set TLS_REVOCATION=off"
        );
    }

    let info = CrlInfo {
        lists: parsed.len(),
        revoked: parsed
            .iter()
            .map(|crl| crl.iter_revoked_certificates().count())
            .sum(),
        next_update: parsed
            .iter()
            .filter_map(|crl| crl.next_update())
            .map(|next| next.timestamp())
            .min(),
    };
    drop(parsed);
    Ok(RevocationLists { lists, info })
}

/// Name, serial and validity of a DER certificate.
pub(crate) fn cert_info(der: &CertificateDer<'_>) -> Result<CertInfo> {
    let (_, cert) =
        X509Certificate::from_der(der.as_ref()).map_err(|e| anyhow!("does not parse: {e}"))?;
    let validity = cert.validity();
    Ok(CertInfo {
        name: cert_name(&cert),
        serial: serial_hex(cert.raw_serial()),
        not_before: validity.not_before.timestamp(),
        not_after: validity.not_after.timestamp(),
    })
}

fn cert_name(cert: &X509Certificate<'_>) -> String {
    let mut uris = Vec::new();
    let mut dns = Vec::new();
    for extension in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = extension.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::URI(uri) => uris.push((*uri).to_string()),
                    GeneralName::DNSName(name) => dns.push((*name).to_string()),
                    _ => {}
                }
            }
        }
    }
    if let Some(uri) = uris.into_iter().next() {
        return uri;
    }
    if !dns.is_empty() {
        return dns.join(", ");
    }
    cert.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map_or_else(|| cert.subject().to_string(), str::to_string)
}

/// The serial as OpenSSL prints it: upper-case hex, without the sign byte DER adds.
fn serial_hex(raw: &[u8]) -> String {
    let start = raw
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(raw.len().saturating_sub(1));
    raw[start..].iter().map(|b| format!("{b:02X}")).collect()
}

/// Seconds since the epoch as "YYYY-MM-DDTHH:MM:SSZ".
pub fn utc(secs: i64) -> String {
    // Howard Hinnant's days-to-civil algorithm, so a log line needs no date library.
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(utc(1_796_175_849), "2026-12-02T01:44:09Z");
        assert_eq!(utc(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn serial_drops_the_sign_byte_only() {
        assert_eq!(serial_hex(&[0x00, 0xA1, 0x02]), "A102");
        assert_eq!(serial_hex(&[0x7F]), "7F");
        assert_eq!(serial_hex(&[0x00]), "00");
    }

    #[test]
    fn overdue_at_a_fifth() {
        let cert = |not_before, not_after| CertInfo {
            name: String::new(),
            serial: String::new(),
            not_before,
            not_after,
        };
        // 100-second lifetime: overdue with less than 20 seconds left.
        assert!(!renewal_overdue(&cert(0, 100), 80));
        assert!(renewal_overdue(&cert(0, 100), 81));
        assert!(!renewal_overdue(&cert(0, 0), 0));
    }

    #[test]
    fn missing_files_change_the_fingerprint_but_not_between_reads() {
        let dir = std::env::temp_dir().join(format!("tls-material-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let paths = TlsPaths {
            cert: dir.join("server.crt"),
            key: dir.join("server.key"),
            client_ca: dir.join("ca.crt"),
            crl: None,
        };
        let missing = Snapshot::read(&paths).fingerprint();
        assert_eq!(missing, Snapshot::read(&paths).fingerprint());
        std::fs::write(&paths.cert, b"x").unwrap();
        assert_ne!(missing, Snapshot::read(&paths).fingerprint());
        let err = build(
            &Snapshot::read(&paths),
            &Arc::new(rustls::crypto::ring::default_provider()),
        )
        .err()
        .expect("garbage does not load");
        assert!(format!("{err:#}").contains("server.crt"), "{err:#}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
