//! Privacy-safe unified security audit telemetry (`XmlSecurityAuditEvent`,
//! [`XmlSecurityAuditSink`], and listener-gated [`XmlSecurityTelemetry`]) ported from
//! `CoreXml.Cryptography.XmlSecurityAuditEvent`.
//!
//! Records strictly non-PHI operational metadata (component, operation, outcome, stage,
//! constant failure code, profile/algorithm identifiers, security tier, SHA-256 hashes,
//! trace correlation ID, elapsed microseconds, and UTC Unix timestamp). Raw XML payloads,
//! assertions, tokens, claims, private keys, signatures, and clinical fragments are never logged.

use std::fmt;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::XmlAlgorithmSecurityTier;
use crate::error::XmlSecurityFailureKind;

/// Structured `tracing` target used by [`XmlSecurityTelemetry`] across `corexml-crypto`,
/// `corexml-saml2`, `corexml-as4`, `corexml-xades`, and `corexml-soap`.
pub const COREXML_SECURITY_TELEMETRY_TARGET: &str = "corexml.security";

/// Privacy-safe structured security audit event emitted for XML cryptography, SAML 2.0,
/// AS4, XAdES, and SOAP WS-Security verification and decryption decisions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSecurityAuditEvent {
    /// Constant component label (e.g. `"xmldsig"`, `"xmlenc"`, `"saml2"`, `"as4"`, `"xades"`, `"ws-security"`).
    pub component: &'static str,
    /// Constant operation label (e.g. `"verify"`, `"decrypt"`, `"decrypt-detached"`, `"validate"`).
    pub operation: &'static str,
    /// Whether the security operation succeeded.
    pub succeeded: bool,
    /// Constant stage label (e.g. `"accepted"`, `"verify"`, `"decrypt"`, `"replay"`, `"validate"`).
    pub stage: &'static str,
    /// Structured failure category when `succeeded == false`.
    pub failure_kind: Option<XmlSecurityFailureKind>,
    /// Constant diagnostic failure code when `succeeded == false`.
    pub failure_code: Option<&'static str>,
    /// Immutable security profile name applied to the operation, if applicable.
    pub profile_name: Option<String>,
    /// Verified cryptographic algorithm URI, if reached.
    pub algorithm_uri: Option<&'static str>,
    /// Security tier classification of the verified algorithm, if reached.
    pub security_tier: Option<XmlAlgorithmSecurityTier>,
    /// Uppercase hexadecimal SHA-256 thumbprint of the verified signer certificate, populated
    /// strictly on authenticated success (`None` on failure).
    pub signer_thumbprint_sha256: Option<String>,
    /// Uppercase hexadecimal SHA-256 digest of the replay cache key, never a raw identifier.
    pub replay_key_hash_sha256: Option<String>,
    /// Optional distributed trace or request correlation identifier.
    pub trace_id: Option<String>,
    /// Elapsed operation duration in microseconds.
    pub elapsed_micros: u64,
    /// UTC Unix timestamp (seconds) when the audit event was emitted.
    pub timestamp_unix: i64,
}

/// Sink receiving privacy-safe [`XmlSecurityAuditEvent`] records.
pub trait XmlSecurityAuditSink: fmt::Debug + Send + Sync {
    /// Records a single audit event.
    fn record(&self, event: &XmlSecurityAuditEvent);
}

/// Bounded, thread-safe in-memory [`XmlSecurityAuditSink`] for testing and audit inspection.
#[derive(Debug)]
pub struct CollectingXmlSecurityAuditSink {
    max_events: usize,
    events: Mutex<Vec<XmlSecurityAuditEvent>>,
}

impl Default for CollectingXmlSecurityAuditSink {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl CollectingXmlSecurityAuditSink {
    /// Creates a bounded collecting sink retaining up to `max_events` records (oldest evicted first).
    #[must_use]
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(1),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns a cloned snapshot of all collected audit events in emission order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<XmlSecurityAuditEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns the number of currently retained audit events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    /// Returns `true` when no audit events have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl XmlSecurityAuditSink for CollectingXmlSecurityAuditSink {
    fn record(&self, event: &XmlSecurityAuditEvent) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= self.max_events {
                guard.remove(0);
            }
            guard.push(event.clone());
        }
    }
}

/// Listener-gated telemetry emitter shared across `corexml-crypto`, `corexml-saml2`,
/// `corexml-as4`, `corexml-xades`, and `corexml-soap`.
///
/// When no [`XmlSecurityAuditSink`] is configured and no `tracing` subscriber is enabled for
/// [`COREXML_SECURITY_TELEMETRY_TARGET`], all helpers return immediately with zero heap allocations.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlSecurityTelemetry;

impl XmlSecurityTelemetry {
    /// Returns `true` if any active `tracing` subscriber collects [`COREXML_SECURITY_TELEMETRY_TARGET`]
    /// at `INFO` or `WARN` level.
    #[must_use]
    pub fn is_tracing_enabled() -> bool {
        tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::INFO)
            || tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::WARN)
    }

    /// Starts a wall-clock timer only when an audit sink or `tracing` subscriber is active.
    #[must_use]
    pub fn start_timer(has_sink: bool) -> Option<Instant> {
        if has_sink || Self::is_tracing_enabled() {
            Some(Instant::now())
        } else {
            None
        }
    }

    /// Maps an [`XmlAlgorithmSecurityTier`] to a constant low-cardinality telemetry label.
    #[must_use]
    pub const fn format_security_tier(tier: XmlAlgorithmSecurityTier) -> &'static str {
        match tier {
            XmlAlgorithmSecurityTier::PostQuantum => "PostQuantum",
            XmlAlgorithmSecurityTier::Hybrid => "Hybrid",
            XmlAlgorithmSecurityTier::ClassicalStrong => "ClassicalStrong",
            XmlAlgorithmSecurityTier::LegacyCompat => "LegacyCompat",
        }
    }

    /// Returns the current UTC Unix timestamp in seconds.
    #[must_use]
    pub fn current_unix_secs() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    /// Records a successful security decision via low-cardinality `tracing` (when enabled) and
    /// optional [`XmlSecurityAuditSink`].
    #[allow(clippy::too_many_arguments)]
    pub fn record_success(
        component: &'static str,
        operation: &'static str,
        profile_name: Option<&str>,
        algorithm_uri: Option<&'static str>,
        security_tier: Option<XmlAlgorithmSecurityTier>,
        signer_thumbprint_sha256: Option<String>,
        replay_key_hash_sha256: Option<String>,
        started: Option<Instant>,
        sink: Option<&dyn XmlSecurityAuditSink>,
        timestamp_unix: Option<i64>,
    ) {
        let tracing_on =
            tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::INFO);
        if sink.is_none() && !tracing_on {
            return;
        }
        let elapsed_micros = started
            .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
            .unwrap_or(0);
        let tier_str = security_tier.map(Self::format_security_tier).unwrap_or("");

        // Strictly low-cardinality, non-PHI fields only in tracing events.
        if tracing_on {
            tracing::info!(
                target: COREXML_SECURITY_TELEMETRY_TARGET,
                component = component,
                operation = operation,
                outcome = "succeeded",
                stage = "accepted",
                algorithm_uri = algorithm_uri.unwrap_or(""),
                security_tier = tier_str,
                elapsed_micros = elapsed_micros,
                "corexml_security_decision"
            );
        }

        if let Some(s) = sink {
            let event = XmlSecurityAuditEvent {
                component,
                operation,
                succeeded: true,
                stage: "accepted",
                failure_kind: None,
                failure_code: None,
                profile_name: profile_name.map(str::to_owned),
                algorithm_uri,
                security_tier,
                signer_thumbprint_sha256,
                replay_key_hash_sha256,
                trace_id: None,
                elapsed_micros,
                timestamp_unix: timestamp_unix.unwrap_or_else(Self::current_unix_secs),
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                s.record(&event);
            }));
        }
    }

    /// Records a failed security decision via low-cardinality `tracing` (when enabled) and
    /// optional [`XmlSecurityAuditSink`]. Never populates signer thumbprints on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn record_failure(
        component: &'static str,
        operation: &'static str,
        stage: &'static str,
        failure_kind: XmlSecurityFailureKind,
        failure_code: &'static str,
        profile_name: Option<&str>,
        started: Option<Instant>,
        sink: Option<&dyn XmlSecurityAuditSink>,
        timestamp_unix: Option<i64>,
    ) {
        let tracing_on =
            tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::WARN);
        if sink.is_none() && !tracing_on {
            return;
        }
        let elapsed_micros = started
            .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        if tracing_on {
            tracing::warn!(
                target: COREXML_SECURITY_TELEMETRY_TARGET,
                component = component,
                operation = operation,
                outcome = "failed",
                stage = stage,
                failure_code = failure_code,
                elapsed_micros = elapsed_micros,
                "corexml_security_decision"
            );
        }

        if let Some(s) = sink {
            let event = XmlSecurityAuditEvent {
                component,
                operation,
                succeeded: false,
                stage,
                failure_kind: Some(failure_kind),
                failure_code: Some(failure_code),
                profile_name: profile_name.map(str::to_owned),
                algorithm_uri: None,
                security_tier: None,
                signer_thumbprint_sha256: None,
                replay_key_hash_sha256: None,
                trace_id: None,
                elapsed_micros,
                timestamp_unix: timestamp_unix.unwrap_or_else(Self::current_unix_secs),
            };
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                s.record(&event);
            }));
        }
    }
}
