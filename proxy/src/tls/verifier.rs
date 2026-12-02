//! Client certificate verification that says who was refused, and why.
//!
//! The refusal happens inside rustls, which hands back only an alert; the server's own
//! log would otherwise say no more than "handshake failed". A revoked certificate still
//! being presented is exactly the event someone needs to see, so this wraps the verifier
//! and reports the certificate's identity and serial alongside the reason.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{CertificateError, DigitallySignedStruct, DistinguishedName, SignatureScheme};

use crate::telemetry::metrics::TLS_CLIENT_CERTS_REFUSED;

#[derive(Debug)]
pub struct ObservedVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl ObservedVerifier {
    pub fn new(inner: Arc<dyn ClientCertVerifier>) -> Self {
        Self { inner }
    }
}

impl ClientCertVerifier for ObservedVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
            .inspect_err(|error| refused(end_entity, reason(error), error))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls12_signature(message, cert, dss)
            .inspect_err(|error| refused(cert, "no_proof_of_key", error))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner
            .verify_tls13_signature(message, cert, dss)
            .inspect_err(|error| refused(cert, "no_proof_of_key", error))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
}

/// A bounded label for why a certificate was refused.
pub(crate) fn reason(error: &rustls::Error) -> &'static str {
    let rustls::Error::InvalidCertificate(error) = error else {
        return "invalid";
    };
    match error {
        CertificateError::Revoked => "revoked",
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => "expired",
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            "not_yet_valid"
        }
        CertificateError::UnknownIssuer | CertificateError::BadSignature => "untrusted",
        CertificateError::UnknownRevocationStatus
        | CertificateError::ExpiredRevocationList
        | CertificateError::ExpiredRevocationListContext { .. } => "revocation_unknown",
        CertificateError::InvalidPurpose | CertificateError::InvalidPurposeContext { .. } => {
            "wrong_purpose"
        }
        _ => "invalid",
    }
}

fn refused(cert: &CertificateDer<'_>, reason: &'static str, error: &rustls::Error) {
    metrics::counter!(TLS_CLIENT_CERTS_REFUSED, "reason" => reason).increment(1);
    let (identity, serial) = match super::material::cert_info(cert) {
        Ok(info) => (info.name, info.serial),
        Err(_) => ("(unparseable)".to_string(), String::new()),
    };
    // A revoked certificate still in use is an incident: someone holds a key that was
    // meant to be dead. Everything else is more often a stale file or a clock.
    if reason == "revoked" {
        tracing::warn!(%identity, %serial, reason, %error, "refused a revoked client certificate");
    } else {
        tracing::info!(%identity, %serial, reason, %error, "refused a client certificate");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_bounded_and_specific() {
        let cert = |e| rustls::Error::InvalidCertificate(e);
        assert_eq!(reason(&cert(CertificateError::Revoked)), "revoked");
        assert_eq!(reason(&cert(CertificateError::Expired)), "expired");
        assert_eq!(reason(&cert(CertificateError::UnknownIssuer)), "untrusted");
        assert_eq!(
            reason(&cert(CertificateError::UnknownRevocationStatus)),
            "revocation_unknown"
        );
        assert_eq!(reason(&cert(CertificateError::BadEncoding)), "invalid");
        assert_eq!(reason(&rustls::Error::DecryptError), "invalid");
    }
}
