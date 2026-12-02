//! The server side of mTLS: certificates that are renewed while the proxy runs, and
//! client certificates checked against a revocation list (M12,
//! docs/m12-cert-lifecycle.md).
//!
//! * [`material`] reads the files and builds a rustls configuration from them.
//! * [`server`] serves whichever configuration is current, and swaps in a new one when
//!   the files change (driven by `crate::reload`).
//! * [`verifier`] reports which client certificates were refused, and why.

pub mod material;
pub mod server;
pub mod verifier;

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

pub use material::TlsPaths;
pub use server::{bind, incoming, until_stopped, ReloadableTls};

/// Where the TLS material is and how connections are handled, from the environment.
#[derive(Clone, Debug)]
pub struct TlsSettings {
    pub paths: TlsPaths,
    /// How long a client has to complete its handshake.
    pub handshake_timeout: Duration,
    /// How long to wait at startup for the material to appear and load.
    pub wait_for_files: Duration,
}

impl TlsSettings {
    /// | Variable | Default |
    /// |---|---|
    /// | `TLS_CERT_FILE` | `$CERT_DIR/server.crt` |
    /// | `TLS_KEY_FILE` | `$CERT_DIR/server.key` |
    /// | `TLS_CLIENT_CA_FILE` | `$CERT_DIR/ca.crt` |
    /// | `TLS_REVOCATION` | `on` |
    /// | `TLS_CRL_FILE` | `$CERT_DIR/ca.crl` |
    /// | `TLS_HANDSHAKE_TIMEOUT_MS` | `5000` |
    /// | `TLS_WAIT_FOR_FILES_SECS` | `0` |
    pub fn from_env() -> Result<Self> {
        let cert_dir = PathBuf::from(std::env::var("CERT_DIR").unwrap_or_else(|_| "certs".into()));
        let file = |variable: &str, default: &str| -> PathBuf {
            std::env::var_os(variable)
                .map(PathBuf::from)
                .unwrap_or_else(|| cert_dir.join(default))
        };

        // On unless asked otherwise. Off suits certificates that expire before a
        // revocation would matter -- SPIRE's, which live an hour -- and is said out loud
        // at startup, because it means a stolen key works until its certificate ends.
        let revocation = match std::env::var("TLS_REVOCATION").as_deref() {
            Err(_) | Ok("on") => true,
            Ok("off") => false,
            Ok(other) => bail!("TLS_REVOCATION must be 'on' or 'off', got '{other}'"),
        };

        Ok(Self {
            paths: TlsPaths {
                cert: file("TLS_CERT_FILE", "server.crt"),
                key: file("TLS_KEY_FILE", "server.key"),
                client_ca: file("TLS_CLIENT_CA_FILE", "ca.crt"),
                crl: revocation.then(|| file("TLS_CRL_FILE", "ca.crl")),
            },
            handshake_timeout: Duration::from_millis(number("TLS_HANDSHAKE_TIMEOUT_MS", 5_000)?),
            wait_for_files: Duration::from_secs(number("TLS_WAIT_FOR_FILES_SECS", 0)?),
        })
    }

    pub fn files(&self) -> impl Iterator<Item = &Path> {
        self.paths.files()
    }
}

fn number(variable: &str, default: u64) -> Result<u64> {
    match std::env::var(variable) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("{variable} must be a whole number, got '{value}'")),
        Err(_) => Ok(default),
    }
}
