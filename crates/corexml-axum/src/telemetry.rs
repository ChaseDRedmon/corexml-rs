//! Privacy-safe, listener-gated operational telemetry for `corexml-axum` extractors and
//! responders.
//!
//! Emits strictly low-cardinality non-PHI operational labels (`extractor`, `outcome`,
//! `status_code`, `elapsed_micros`) via `tracing` only when a subscriber is active on
//! [`COREXML_AXUM_TELEMETRY_TARGET`], alongside lock-free `AtomicU64` counters.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Structured `tracing` target used by [`AxumXmlTelemetry`].
pub const COREXML_AXUM_TELEMETRY_TARGET: &str = "corexml.axum";

/// Point-in-time snapshot of process-wide [`AxumXmlTelemetry`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AxumXmlTelemetrySnapshot {
    /// Successful XML request extractions (`CoreXml` / `SerdeXml`).
    pub extract_ok: u64,
    /// Rejected XML request extractions (`CoreXml` / `SerdeXml`).
    pub extract_err: u64,
    /// Successful XML response serializations (`CoreXml` / `SerdeXml`).
    pub respond_ok: u64,
    /// Failed XML response serializations (`CoreXml` / `SerdeXml`).
    pub respond_err: u64,
    /// Successful SOAP Axum extractions (`FramedSoap` / `ParsedSoap` / `AuthenticatedSoap`).
    pub soap_ok: u64,
    /// Rejected SOAP Axum extractions (`FramedSoap` / `ParsedSoap` / `AuthenticatedSoap`).
    pub soap_err: u64,
}

#[repr(align(64))]
struct CachePaddedAtomicU64(AtomicU64);

impl CachePaddedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }

    #[inline]
    fn fetch_add(&self, v: u64, ord: Ordering) -> u64 {
        self.0.fetch_add(v, ord)
    }

    #[inline]
    fn load(&self, ord: Ordering) -> u64 {
        self.0.load(ord)
    }
}

static EXTRACT_OK: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static EXTRACT_ERR: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static RESPOND_OK: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static RESPOND_ERR: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static SOAP_OK: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static SOAP_ERR: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);

/// Listener-gated, zero-allocation-when-unobserved operational telemetry for `corexml-axum`.
#[derive(Debug, Clone, Copy, Default)]
pub struct AxumXmlTelemetry;

impl AxumXmlTelemetry {
    /// Returns `true` when an active `tracing` subscriber listens to
    /// [`COREXML_AXUM_TELEMETRY_TARGET`] at `INFO` or `WARN`.
    #[must_use]
    pub fn is_tracing_enabled() -> bool {
        tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::INFO)
            || tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::WARN)
    }

    /// Starts a wall-clock timer strictly when a `tracing` subscriber is active.
    #[must_use]
    pub fn start_timer() -> Option<Instant> {
        Self::is_tracing_enabled().then(Instant::now)
    }

    /// Records a `CoreXml` or `SerdeXml` extraction outcome.
    pub fn record_extract(
        extractor: &'static str,
        succeeded: bool,
        status_code: u16,
        started: Option<Instant>,
    ) {
        if succeeded {
            EXTRACT_OK.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::INFO) {
                let elapsed_micros = elapsed_us(started);
                tracing::info!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = extractor,
                    outcome = "succeeded",
                    status_code = status_code,
                    elapsed_micros = elapsed_micros,
                    "corexml_axum_extract"
                );
            }
        } else {
            EXTRACT_ERR.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::WARN) {
                let elapsed_micros = elapsed_us(started);
                tracing::warn!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = extractor,
                    outcome = "failed",
                    status_code = status_code,
                    elapsed_micros = elapsed_micros,
                    "corexml_axum_extract"
                );
            }
        }
    }

    /// Records a `CoreXml` or `SerdeXml` response serialization outcome.
    pub fn record_respond(
        responder: &'static str,
        succeeded: bool,
        status_code: u16,
        started: Option<Instant>,
    ) {
        if succeeded {
            RESPOND_OK.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::INFO) {
                let elapsed_micros = elapsed_us(started);
                tracing::info!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = responder,
                    outcome = "succeeded",
                    status_code = status_code,
                    elapsed_micros = elapsed_micros,
                    "corexml_axum_respond"
                );
            }
        } else {
            RESPOND_ERR.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::WARN) {
                let elapsed_micros = elapsed_us(started);
                tracing::warn!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = responder,
                    outcome = "failed",
                    status_code = status_code,
                    elapsed_micros = elapsed_micros,
                    "corexml_axum_respond"
                );
            }
        }
    }

    /// Records a SOAP Axum extractor (`FramedSoap`, `ParsedSoap`, `AuthenticatedSoap`) outcome.
    pub fn record_soap_extract(extractor: &'static str, succeeded: bool, status_code: u16) {
        if succeeded {
            SOAP_OK.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::INFO) {
                tracing::info!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = extractor,
                    outcome = "succeeded",
                    status_code = status_code,
                    "corexml_axum_soap_extract"
                );
            }
        } else {
            SOAP_ERR.fetch_add(1, Ordering::Relaxed);
            if tracing::enabled!(target: COREXML_AXUM_TELEMETRY_TARGET, tracing::Level::WARN) {
                tracing::warn!(
                    target: COREXML_AXUM_TELEMETRY_TARGET,
                    extractor = extractor,
                    outcome = "failed",
                    status_code = status_code,
                    "corexml_axum_soap_extract"
                );
            }
        }
    }

    /// Returns a point-in-time [`AxumXmlTelemetrySnapshot`] of all counters.
    #[must_use]
    pub fn snapshot() -> AxumXmlTelemetrySnapshot {
        AxumXmlTelemetrySnapshot {
            extract_ok: EXTRACT_OK.load(Ordering::Relaxed),
            extract_err: EXTRACT_ERR.load(Ordering::Relaxed),
            respond_ok: RESPOND_OK.load(Ordering::Relaxed),
            respond_err: RESPOND_ERR.load(Ordering::Relaxed),
            soap_ok: SOAP_OK.load(Ordering::Relaxed),
            soap_err: SOAP_ERR.load(Ordering::Relaxed),
        }
    }
}

fn elapsed_us(started: Option<Instant>) -> u64 {
    started
        .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
