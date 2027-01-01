//! Privacy-safe structured security audit telemetry (`SoapSecurityAuditEvent` and
//! [`SoapSecurityAuditSink`]) ported from `CoreXml.CoreWCF.Security.SoapSecurityAuditEvent`.
//!
//! Audit records carry strictly non-PHI operational metadata (component, operation, outcome,
//! stage, constant failure code, algorithm URI, security tier, SHA-256 hashes of signer
//! certificates and replay keys, stripped endpoint path, trace ID, and elapsed microseconds).
//! Raw SOAP bodies, SAML assertions, tokens, claims, keys, and clinical payloads are never logged.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use corexml_crypto::{
    COREXML_SECURITY_TELEMETRY_TARGET, XmlAlgorithmSecurityTier, XmlSecurityAuditEvent,
    XmlSecurityAuditSink, XmlSecurityFailureKind,
};
use tracing::{info, warn};

use crate::error::SoapSecurityFailureKind;

/// Privacy-safe structured security audit event emitted by SOAP security validators,
/// attachment processors, XUA validators, and Tower middleware layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapSecurityAuditEvent {
    /// Constant component label (e.g., `"ws-security"`, `"soap-pipeline"`, `"swa-mtom"`, `"xua-saml2"`).
    pub component: &'static str,
    /// Constant operation label (e.g., `"validate"`, `"protect"`, `"validate-attachments"`, `"validate-xua"`).
    pub operation: &'static str,
    /// Whether the security operation succeeded.
    pub succeeded: bool,
    /// Constant security stage label (e.g., `"accepted"`, `"preflight"`, `"decrypt"`, `"signature"`,
    /// `"timestamp"`, `"replay"`, `"xua"`, `"attachments"`, `"must-understand"`).
    pub stage: &'static str,
    /// Structured failure category when `succeeded == false`.
    pub failure_kind: Option<SoapSecurityFailureKind>,
    /// Constant diagnostic failure code when `succeeded == false`.
    pub failure_code: Option<&'static str>,
    /// HTTP request path with any query string stripped (never contains query parameters).
    pub endpoint_path: Option<String>,
    /// Verified cryptographic signature algorithm URI, if reached.
    pub algorithm_uri: Option<&'static str>,
    /// Security tier classification of the verified algorithm, if reached.
    pub security_tier: Option<XmlAlgorithmSecurityTier>,
    /// Uppercase hexadecimal SHA-256 thumbprint of the verified signer certificate, if available.
    pub signer_thumbprint_sha256: Option<String>,
    /// Uppercase hexadecimal SHA-256 digest of the replay key (`MessageID` or `Assertion/@ID`),
    /// never the raw identifier.
    pub replay_key_hash_sha256: Option<String>,
    /// Optional distributed trace or request correlation identifier.
    pub trace_id: Option<String>,
    /// Elapsed validation/protection duration in microseconds.
    pub elapsed_micros: u64,
    /// UTC Unix timestamp (seconds) when the audit event was emitted.
    pub timestamp_unix: i64,
}

/// Sink receiving privacy-safe [`SoapSecurityAuditEvent`] records.
pub trait SoapSecurityAuditSink: fmt::Debug + Send + Sync {
    /// Records a single audit event.
    fn record(&self, event: &SoapSecurityAuditEvent);
}

/// Audit sink forwarding low-cardinality non-PHI fields to `tracing` on target
/// [`corexml_crypto::COREXML_SECURITY_TELEMETRY_TARGET`].
#[derive(Debug, Clone, Copy, Default)]
pub struct TracingAuditSink;

impl SoapSecurityAuditSink for TracingAuditSink {
    fn record(&self, event: &SoapSecurityAuditEvent) {
        if event.succeeded {
            if tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::INFO) {
                info!(
                    target: COREXML_SECURITY_TELEMETRY_TARGET,
                    component = event.component,
                    operation = event.operation,
                    outcome = "succeeded",
                    stage = event.stage,
                    endpoint_path = event.endpoint_path.as_deref().unwrap_or(""),
                    algorithm_uri = event.algorithm_uri.unwrap_or(""),
                    elapsed_micros = event.elapsed_micros,
                    "corexml_soap_security_audit"
                );
            }
        } else if tracing::enabled!(target: COREXML_SECURITY_TELEMETRY_TARGET, tracing::Level::WARN)
        {
            warn!(
                target: COREXML_SECURITY_TELEMETRY_TARGET,
                component = event.component,
                operation = event.operation,
                outcome = "failed",
                stage = event.stage,
                failure_code = event.failure_code.unwrap_or(""),
                endpoint_path = event.endpoint_path.as_deref().unwrap_or(""),
                elapsed_micros = event.elapsed_micros,
                "corexml_soap_security_audit"
            );
        }
    }
}

impl SoapSecurityAuditEvent {
    /// Converts this SOAP security audit event into the unified
    /// [`corexml_crypto::XmlSecurityAuditEvent`] schema.
    #[must_use]
    pub fn to_xml_security_audit_event(&self) -> XmlSecurityAuditEvent {
        let mapped_kind = self.failure_kind.map(|k| match k {
            SoapSecurityFailureKind::ReplayDetected
            | SoapSecurityFailureKind::TimestampInvalid
            | SoapSecurityFailureKind::SecurityViolation => {
                XmlSecurityFailureKind::AuthenticationFailed
            }
            SoapSecurityFailureKind::LimitExceeded => XmlSecurityFailureKind::LimitExceeded,
            SoapSecurityFailureKind::UnsupportedAlgorithm => {
                XmlSecurityFailureKind::UnsupportedAlgorithm
            }
            SoapSecurityFailureKind::Soap11Unsupported
            | SoapSecurityFailureKind::MustUnderstandNotUnderstood
            | SoapSecurityFailureKind::Bsp11Violation
            | SoapSecurityFailureKind::UnsupportedMediaType => {
                XmlSecurityFailureKind::ProfileMismatch
            }
            SoapSecurityFailureKind::InvalidMessage | SoapSecurityFailureKind::DtdProhibited => {
                XmlSecurityFailureKind::InvalidInput
            }
        });
        XmlSecurityAuditEvent {
            component: self.component,
            operation: self.operation,
            succeeded: self.succeeded,
            stage: self.stage,
            failure_kind: mapped_kind,
            failure_code: self.failure_code,
            profile_name: None,
            algorithm_uri: self.algorithm_uri,
            security_tier: self.security_tier,
            signer_thumbprint_sha256: self.signer_thumbprint_sha256.clone(),
            replay_key_hash_sha256: self.replay_key_hash_sha256.clone(),
            trace_id: self.trace_id.clone(),
            elapsed_micros: self.elapsed_micros,
            timestamp_unix: self.timestamp_unix,
        }
    }
}

impl From<&SoapSecurityAuditEvent> for XmlSecurityAuditEvent {
    fn from(value: &SoapSecurityAuditEvent) -> Self {
        value.to_xml_security_audit_event()
    }
}

/// Adapter forwarding [`SoapSecurityAuditEvent`] records into a unified
/// [`corexml_crypto::XmlSecurityAuditSink`].
#[derive(Debug, Clone)]
pub struct XmlSecurityAuditSinkAdapter(pub Arc<dyn XmlSecurityAuditSink>);

impl SoapSecurityAuditSink for XmlSecurityAuditSinkAdapter {
    fn record(&self, event: &SoapSecurityAuditEvent) {
        let unified = event.to_xml_security_audit_event();
        self.0.record(&unified);
    }
}

/// Bounded thread-safe in-memory [`SoapSecurityAuditSink`] useful for testing and inspection.
#[derive(Debug)]
pub struct CollectingAuditSink {
    max_events: usize,
    events: Mutex<Vec<SoapSecurityAuditEvent>>,
}

impl Default for CollectingAuditSink {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl CollectingAuditSink {
    /// Creates a bounded collecting sink retaining up to `max_events` records.
    #[must_use]
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(1),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns a cloned snapshot of all collected audit events in emission order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<SoapSecurityAuditEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns the number of collected audit events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` when no audit events have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl SoapSecurityAuditSink for CollectingAuditSink {
    fn record(&self, event: &SoapSecurityAuditEvent) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= self.max_events {
                guard.remove(0);
            }
            guard.push(event.clone());
        }
    }
}

pub(crate) fn sha256_hex_upper(bytes: &[u8]) -> String {
    let dig = digest(&SHA256, bytes);
    let mut out = String::with_capacity(64);
    for b in dig.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

pub(crate) fn strip_query_from_path(raw: &str) -> String {
    raw.split('?').next().unwrap_or("").to_owned()
}

pub(crate) fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn emit_audit(sink: Option<&dyn SoapSecurityAuditSink>, event: SoapSecurityAuditEvent) {
    if let Some(s) = sink {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.record(&event);
        }));
    }
}
