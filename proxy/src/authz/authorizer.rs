//! Binding identity extraction and policy evaluation into one check.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use tonic::{Request, Status};

use super::identity::IdentityExtractor;
use super::policy::{Operation, Policy};

#[derive(Default, Debug)]
pub struct AuthzMetrics {
    pub allowed_total: AtomicU64,
    pub denied_total: AtomicU64,
    pub unauthenticated_total: AtomicU64,
}

pub struct Authorizer {
    extractor: IdentityExtractor,
    /// Replaced whole when the policy file is reloaded (M12). Every request takes the
    /// read lock for one lookup; a reload takes the write lock for one pointer swap, so
    /// a request sees the old policy or the new one, never a mixture.
    policy: RwLock<Arc<Policy>>,
    metrics: AuthzMetrics,
}

impl Authorizer {
    pub fn new(policy: Policy) -> Self {
        Self {
            extractor: IdentityExtractor::new(),
            policy: RwLock::new(Arc::new(policy)),
            metrics: AuthzMetrics::default(),
        }
    }

    pub fn metrics(&self) -> &AuthzMetrics {
        &self.metrics
    }

    /// The policy in force now.
    pub fn policy(&self) -> Arc<Policy> {
        Arc::clone(&self.policy.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Put `policy` in force for every request from now on, returning the one it replaces.
    pub fn replace_policy(&self, policy: Policy) -> Arc<Policy> {
        let mut current = self.policy.write().unwrap_or_else(PoisonError::into_inner);
        std::mem::replace(&mut *current, Arc::new(policy))
    }

    /// Establish the caller's identity and check it against the policy.
    ///
    /// The denial message names the identity, key, and operation. That is deliberate:
    /// this is not a secret being protected from the caller -- they already know which
    /// key they asked for -- and a vague "permission denied" turns a one-line policy fix
    /// into a debugging session.
    pub fn authorize<T>(
        &self,
        request: &Request<T>,
        key_label: &str,
        operation: Operation,
    ) -> Result<Arc<str>, Status> {
        let identity = self.extractor.identify(request).inspect_err(|_| {
            self.metrics
                .unauthenticated_total
                .fetch_add(1, Ordering::Relaxed);
        })?;

        let allowed = self
            .policy
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_allowed(&identity, key_label, operation);
        if allowed {
            self.metrics.allowed_total.fetch_add(1, Ordering::Relaxed);
            return Ok(identity);
        }

        self.metrics.denied_total.fetch_add(1, Ordering::Relaxed);

        // The structured fields are what plan.md 4.5 wants exported as
        // hsm_authz_denied_total{identity, key_label, op}; M7 wires them to Prometheus.
        tracing::warn!(
            identity = %identity,
            key_label,
            op = operation.as_str(),
            "authorization denied"
        );

        Err(Status::permission_denied(format!(
            "identity '{identity}' is not permitted to {} key '{key_label}'",
            operation.as_str()
        )))
    }
}
