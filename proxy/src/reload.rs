//! Picking up renewed certificates, a new revocation list, and a changed authorization
//! policy without a restart (M12).
//!
//! Two triggers. SIGHUP checks at once. A timer (`RELOAD_CHECK_SECS`, default 30) checks
//! on its own, so a renewal lands with nobody there to send the signal: gen-certs.sh run
//! from cron, or spiffe-helper rewriting SPIRE certificates every half hour.
//!
//! A check reads the files and compares a digest with what is being served, so it costs
//! a few small reads. Only a change is loaded. A load that fails leaves the previous
//! material or policy in service, says why once, and holds
//! `hsm_config_reload_failing{config}` at 1 until the files are fixed.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use sha2::{Digest, Sha256};

use crate::approval;
use crate::authz::{Authorizer, Policy};
use crate::pkcs11::Purpose;
use crate::telemetry::metrics::{CONFIG_LOADED_AT, CONFIG_RELOADS, CONFIG_RELOAD_FAILING};

/// What one check found.
pub enum Check {
    /// The files are what is being served.
    Unchanged,
    /// The files changed and were loaded. Carries a line for the log.
    Reloaded(String),
    /// The files changed and could not be loaded. The previous version is still served.
    Failed(anyhow::Error),
    /// The files are as they were when they last failed to load.
    StillFailing,
    /// The files failed to load before, and are now back to what is being served.
    Restored,
}

/// Something the proxy serves from files that can change while it runs.
pub trait Reload: Send + Sync + 'static {
    /// The `config` label on the reload metrics.
    fn name(&self) -> &'static str;
    /// What it is, for log lines.
    fn what(&self) -> &'static str;
    /// Read the files and load them if they changed. Blocking: it does file IO.
    ///
    /// `forced` retries files that failed to load before, which otherwise are not
    /// retried until they change again.
    fn check(&self, forced: bool) -> Check;
}

/// What is being served, and what last failed to load, by content digest.
#[derive(Default)]
pub struct Tracker {
    served: Option<[u8; 32]>,
    refused: Option<[u8; 32]>,
}

/// What a check should do with what it read.
pub enum Verdict {
    Unchanged,
    Restored,
    StillFailing,
    Load,
}

impl Tracker {
    pub fn serving(fingerprint: [u8; 32]) -> Self {
        Self {
            served: Some(fingerprint),
            refused: None,
        }
    }

    pub fn verdict(&mut self, fingerprint: [u8; 32], forced: bool) -> Verdict {
        if self.served == Some(fingerprint) {
            if self.refused.take().is_some() {
                Verdict::Restored
            } else {
                Verdict::Unchanged
            }
        } else if self.refused == Some(fingerprint) && !forced {
            Verdict::StillFailing
        } else {
            Verdict::Load
        }
    }

    pub fn served(&mut self, fingerprint: [u8; 32]) {
        self.served = Some(fingerprint);
        self.refused = None;
    }

    pub fn refused(&mut self, fingerprint: [u8; 32]) {
        self.refused = Some(fingerprint);
    }
}

pub fn lock(tracker: &Mutex<Tracker>) -> std::sync::MutexGuard<'_, Tracker> {
    tracker.lock().unwrap_or_else(PoisonError::into_inner)
}

const SETTLE_INTERVAL: Duration = Duration::from_millis(200);
const SETTLE_ROUNDS: usize = 10;

/// Re-read until two reads agree, so a load does not land between one file and the next.
///
/// Writers replace files one at a time. gen-certs.sh renames a new key into place a
/// moment before its certificate, and spiffe-helper writes three files in turn. A load in
/// between would see a key that does not match its certificate and report a failure
/// that fixes itself a millisecond later.
pub fn settle<T>(first: T, read: impl Fn() -> T, fingerprint: impl Fn(&T) -> [u8; 32]) -> T {
    let mut current = first;
    for _ in 0..SETTLE_ROUNDS {
        std::thread::sleep(SETTLE_INTERVAL);
        let next = read();
        if fingerprint(&next) == fingerprint(&current) {
            return next;
        }
        current = next;
    }
    current
}

/// How often to check without being asked.
pub struct ReloadSettings {
    pub interval: Option<Duration>,
}

impl ReloadSettings {
    /// `RELOAD_CHECK_SECS`, default 30. 0 turns the timer off; SIGHUP still works.
    pub fn from_env() -> Result<Self> {
        let secs = match std::env::var("RELOAD_CHECK_SECS") {
            Ok(value) => value.parse::<u64>().with_context(|| {
                format!("RELOAD_CHECK_SECS must be a whole number of seconds, got '{value}'")
            })?,
            Err(_) => 30,
        };
        Ok(Self {
            interval: (secs > 0).then(|| Duration::from_secs(secs)),
        })
    }
}

/// Check `sources` on SIGHUP and on the timer, for as long as the process runs.
///
/// Installs the SIGHUP handler even with nothing to reload, so the signal is never the
/// default "terminate" -- which is what it was before reloading existed.
pub fn spawn(sources: Vec<Arc<dyn Reload>>, settings: ReloadSettings) {
    for source in &sources {
        let name = source.name();
        metrics::counter!(CONFIG_RELOADS, "config" => name, "result" => "ok").increment(0);
        metrics::counter!(CONFIG_RELOADS, "config" => name, "result" => "error").increment(0);
        metrics::gauge!(CONFIG_RELOAD_FAILING, "config" => name).set(0.0);
        metrics::gauge!(CONFIG_LOADED_AT, "config" => name).set(now());
    }

    #[cfg(unix)]
    let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
        Ok(signal) => Some(signal),
        Err(e) => {
            tracing::warn!(error = %e, "cannot listen for SIGHUP; reloads happen on the timer only");
            None
        }
    };
    #[cfg(not(unix))]
    let mut hangup: Option<()> = None;

    let mut ticker = settings
        .interval
        .filter(|_| !sources.is_empty())
        .map(|period| {
            let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker
        });

    if !sources.is_empty() {
        tracing::info!(
            check_secs = settings.interval.map_or(0, |d| d.as_secs()),
            "reloading TLS material and the authorization policy on SIGHUP{}",
            if settings.interval.is_some() {
                " and on a timer"
            } else {
                " only (RELOAD_CHECK_SECS=0)"
            }
        );
    }

    tokio::spawn(async move {
        loop {
            let forced = tokio::select! {
                () = next_hangup(&mut hangup) => true,
                () = next_tick(&mut ticker) => false,
            };
            if forced {
                if sources.is_empty() {
                    tracing::info!("SIGHUP: nothing to reload with PROXY_TLS=off");
                    continue;
                }
                tracing::info!("SIGHUP: checking the TLS material and the authorization policy");
            }
            for source in &sources {
                let checking = Arc::clone(source);
                match tokio::task::spawn_blocking(move || checking.check(forced)).await {
                    Ok(check) => report(source.as_ref(), check, forced),
                    Err(e) => {
                        tracing::error!(config = source.name(), error = %e, "reload check panicked")
                    }
                }
            }
        }
    });
}

#[cfg(unix)]
async fn next_hangup(hangup: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(signal) = hangup {
        if signal.recv().await.is_some() {
            return;
        }
    }
    std::future::pending().await
}

#[cfg(not(unix))]
async fn next_hangup(_: &mut Option<()>) {
    std::future::pending().await
}

async fn next_tick(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(ticker) => {
            ticker.tick().await;
        }
        None => std::future::pending().await,
    }
}

fn report(source: &dyn Reload, check: Check, forced: bool) {
    let (name, what) = (source.name(), source.what());
    match check {
        Check::Unchanged => {
            if forced {
                tracing::info!(config = name, "{what}: unchanged");
            }
        }
        Check::StillFailing => {}
        Check::Restored => {
            metrics::gauge!(CONFIG_RELOAD_FAILING, "config" => name).set(0.0);
            tracing::info!(
                config = name,
                "{what}: the files are back to what is being served"
            );
        }
        Check::Reloaded(summary) => {
            metrics::counter!(CONFIG_RELOADS, "config" => name, "result" => "ok").increment(1);
            metrics::gauge!(CONFIG_RELOAD_FAILING, "config" => name).set(0.0);
            metrics::gauge!(CONFIG_LOADED_AT, "config" => name).set(now());
            tracing::info!(config = name, "reloaded the {what}: {summary}");
        }
        Check::Failed(error) => {
            metrics::counter!(CONFIG_RELOADS, "config" => name, "result" => "error").increment(1);
            metrics::gauge!(CONFIG_RELOAD_FAILING, "config" => name).set(1.0);
            tracing::error!(
                config = name,
                "could not reload the {what}, so the previous one is still in service: {error:#}"
            );
        }
    }
}

fn now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// The authorization policy file, as read.
pub struct PolicyFile {
    bytes: std::io::Result<Vec<u8>>,
    fingerprint: [u8; 32],
}

impl PolicyFile {
    pub fn read(path: &Path) -> Self {
        let bytes = std::fs::read(path);
        let mut digest = Sha256::new();
        match &bytes {
            Ok(bytes) => {
                digest.update([1]);
                digest.update(bytes);
            }
            Err(e) => {
                digest.update([0]);
                digest.update(e.kind().to_string());
            }
        }
        Self {
            bytes,
            fingerprint: digest.finalize().into(),
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn parse(&self, path: &Path) -> Result<Policy> {
        let bytes = self
            .bytes
            .as_deref()
            .map_err(|e| anyhow!("failed to read policy file {}: {e}", path.display()))?;
        let text = std::str::from_utf8(bytes)
            .with_context(|| format!("policy file {} is not UTF-8", path.display()))?;
        Policy::parse(text)
            .with_context(|| format!("failed to parse policy file {}", path.display()))
    }
}

/// The authorization policy (`AUTHZ_POLICY`), reloaded into the running authorizer.
///
/// The fast way to cut a workload off: every request is authorized, so removing an
/// identity from the policy refuses its next request, on connections it already holds
/// too. A revoked certificate is only refused at the next handshake.
pub struct PolicyReload {
    path: PathBuf,
    authorizer: Arc<Authorizer>,
    purpose_keys: HashMap<String, Purpose>,
    tracker: Mutex<Tracker>,
}

impl PolicyReload {
    /// `served` is the fingerprint of the file the authorizer's policy was loaded from.
    pub fn new(
        path: PathBuf,
        authorizer: Arc<Authorizer>,
        purpose_keys: HashMap<String, Purpose>,
        served: [u8; 32],
    ) -> Self {
        Self {
            path,
            authorizer,
            purpose_keys,
            tracker: Mutex::new(Tracker::serving(served)),
        }
    }

    fn load(&self, file: &PolicyFile) -> Result<Policy> {
        let policy = file.parse(&self.path)?;
        // The same check as at startup: a policy that grants raw signing on a transfer
        // or release key would let a caller skip that key's rules.
        approval::check_grants(&policy, &self.purpose_keys)
            .context("the new policy contradicts the transfer or release policy")?;
        Ok(policy)
    }
}

impl Reload for PolicyReload {
    fn name(&self) -> &'static str {
        "authz"
    }

    fn what(&self) -> &'static str {
        "authorization policy"
    }

    fn check(&self, forced: bool) -> Check {
        let read = || PolicyFile::read(&self.path);
        let first = read();
        match lock(&self.tracker).verdict(first.fingerprint(), forced) {
            Verdict::Unchanged => return Check::Unchanged,
            Verdict::Restored => return Check::Restored,
            Verdict::StillFailing => return Check::StillFailing,
            Verdict::Load => {}
        }
        let file = settle(first, read, PolicyFile::fingerprint);
        match self.load(&file) {
            Ok(policy) => {
                let change = describe_change(&self.authorizer.policy(), &policy);
                self.authorizer.replace_policy(policy);
                lock(&self.tracker).served(file.fingerprint());
                Check::Reloaded(change)
            }
            Err(error) => {
                lock(&self.tracker).refused(file.fingerprint());
                Check::Failed(error)
            }
        }
    }
}

fn describe_change(old: &Policy, new: &Policy) -> String {
    let before: BTreeSet<&str> = old.identities().into_iter().collect();
    let after: BTreeSet<&str> = new.identities().into_iter().collect();
    let mut line = format!(
        "{} identities with {} grants (was {} with {})",
        new.identity_count(),
        new.grant_count(),
        old.identity_count(),
        old.grant_count()
    );
    let list = |names: Vec<&&str>| names.into_iter().copied().collect::<Vec<_>>().join(", ");
    let added: Vec<_> = after.difference(&before).collect();
    if !added.is_empty() {
        line.push_str(&format!("; added {}", list(added)));
    }
    let removed: Vec<_> = before.difference(&after).collect();
    if !removed.is_empty() {
        line.push_str(&format!("; removed {}", list(removed)));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracker_reports_each_failure_once() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut tracker = Tracker::serving(a);
        assert!(matches!(tracker.verdict(a, false), Verdict::Unchanged));
        assert!(matches!(tracker.verdict(b, false), Verdict::Load));
        tracker.refused(b);
        assert!(matches!(tracker.verdict(b, false), Verdict::StillFailing));
        assert!(matches!(tracker.verdict(b, true), Verdict::Load));
        assert!(matches!(tracker.verdict(a, false), Verdict::Restored));
        assert!(matches!(tracker.verdict(a, false), Verdict::Unchanged));
        tracker.served(b);
        assert!(matches!(tracker.verdict(b, false), Verdict::Unchanged));
    }

    #[test]
    fn settle_waits_for_two_reads_to_agree() {
        let reads = std::cell::Cell::new(0u8);
        let read = || {
            reads.set(reads.get() + 1);
            // Changes on the first two re-reads, then holds still.
            [reads.get().min(3); 32]
        };
        let settled = settle(read(), read, |value| *value);
        assert_eq!(settled, [3; 32]);
        assert_eq!(reads.get(), 4);
    }

    #[test]
    fn describes_identities_added_and_removed() {
        let old = Policy::parse(
            r#"
            [[workloads]]
            identity = "a"
            grants = [{ key_label = "k", operations = ["sign"] }]
            [[workloads]]
            identity = "b"
            grants = [{ key_label = "k", operations = ["sign"] }]
            "#,
        )
        .unwrap();
        let new = Policy::parse(
            r#"
            [[workloads]]
            identity = "a"
            grants = [{ key_label = "k", operations = ["sign"] }]
            [[workloads]]
            identity = "c"
            grants = [{ key_label = "k", operations = ["sign", "verify"] }]
            "#,
        )
        .unwrap();
        assert_eq!(
            describe_change(&old, &new),
            "2 identities with 3 grants (was 2 with 2); added c; removed b"
        );
    }
}
