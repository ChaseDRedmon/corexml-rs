//! Privacy-safe, zero-allocation, zero-overhead-on-happy-path operational telemetry for XML
//! quota and security rejections in `corexml-core`.
//!
//! Uses lock-free `AtomicU64` counters incremented strictly on error paths (`#[cold]`), adding
//! zero instructions to valid XML parsing and writing hot loops and never recording raw XML
//! payloads, element names, or clinical/PII strings.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::XmlProcessingFailureKind;

/// Classification of bounded XML quota and security rejections tracked by [`XmlTelemetry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlQuotaRejectionKind {
    /// Maximum element nesting depth exceeded (`max_depth`).
    MaxDepth,
    /// Maximum attributes per element exceeded (`max_attributes_per_element`).
    MaxAttributes,
    /// Maximum XML name length exceeded (`max_name_length`).
    MaxNameLength,
    /// Maximum document, buffer, or token size exceeded (`max_document_bytes` / size caps).
    MaxSize,
    /// Maximum namespace declarations exceeded (`max_namespace_declarations`).
    MaxNamespaceDeclarations,
    /// Prohibited `<!DOCTYPE ...>` declaration rejected.
    DtdProhibited,
    /// Unsupported XML version in declaration rejected.
    UnsupportedXmlVersion,
}

impl XmlQuotaRejectionKind {
    /// Maps an [`XmlProcessingFailureKind`] to a tracked [`XmlQuotaRejectionKind`], if
    /// applicable.
    #[must_use]
    pub const fn from_failure_kind(kind: XmlProcessingFailureKind) -> Option<Self> {
        match kind {
            XmlProcessingFailureKind::MaxDepthExceeded => Some(Self::MaxDepth),
            XmlProcessingFailureKind::MaxAttributesExceeded => Some(Self::MaxAttributes),
            XmlProcessingFailureKind::MaxNameLengthExceeded => Some(Self::MaxNameLength),
            XmlProcessingFailureKind::MaxSizeExceeded => Some(Self::MaxSize),
            XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                Some(Self::MaxNamespaceDeclarations)
            }
            XmlProcessingFailureKind::DtdProhibited => Some(Self::DtdProhibited),
            XmlProcessingFailureKind::UnsupportedXmlVersion => Some(Self::UnsupportedXmlVersion),
            _ => None,
        }
    }
}

/// Point-in-time snapshot of process-wide [`XmlTelemetry`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XmlTelemetrySnapshot {
    /// Cumulative `MaxDepthExceeded` rejections.
    pub max_depth: u64,
    /// Cumulative `MaxAttributesExceeded` rejections.
    pub max_attributes: u64,
    /// Cumulative `MaxNameLengthExceeded` rejections.
    pub max_name_length: u64,
    /// Cumulative `MaxSizeExceeded` rejections.
    pub max_size: u64,
    /// Cumulative `MaxNamespaceDeclarationsExceeded` rejections.
    pub max_namespace_declarations: u64,
    /// Cumulative `DtdProhibited` rejections.
    pub dtd_prohibited: u64,
    /// Cumulative `UnsupportedXmlVersion` rejections.
    pub unsupported_xml_version: u64,
}

impl XmlTelemetrySnapshot {
    /// Total cumulative quota and security rejections across all categories.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.max_depth
            .saturating_add(self.max_attributes)
            .saturating_add(self.max_name_length)
            .saturating_add(self.max_size)
            .saturating_add(self.max_namespace_declarations)
            .saturating_add(self.dtd_prohibited)
            .saturating_add(self.unsupported_xml_version)
    }
}

static MAX_DEPTH_COUNT: AtomicU64 = AtomicU64::new(0);
static MAX_ATTRIBUTES_COUNT: AtomicU64 = AtomicU64::new(0);
static MAX_NAME_LENGTH_COUNT: AtomicU64 = AtomicU64::new(0);
static MAX_SIZE_COUNT: AtomicU64 = AtomicU64::new(0);
static MAX_NAMESPACE_DECLS_COUNT: AtomicU64 = AtomicU64::new(0);
static DTD_PROHIBITED_COUNT: AtomicU64 = AtomicU64::new(0);
static UNSUPPORTED_XML_VERSION_COUNT: AtomicU64 = AtomicU64::new(0);

/// Lock-free, zero-allocation operational telemetry for `corexml-core` quota and security
/// rejections.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlTelemetry;

impl XmlTelemetry {
    /// Increments the counter for `kind` using `Ordering::Relaxed`.
    #[cold]
    pub fn record_quota_rejection(kind: XmlQuotaRejectionKind) {
        let counter = match kind {
            XmlQuotaRejectionKind::MaxDepth => &MAX_DEPTH_COUNT,
            XmlQuotaRejectionKind::MaxAttributes => &MAX_ATTRIBUTES_COUNT,
            XmlQuotaRejectionKind::MaxNameLength => &MAX_NAME_LENGTH_COUNT,
            XmlQuotaRejectionKind::MaxSize => &MAX_SIZE_COUNT,
            XmlQuotaRejectionKind::MaxNamespaceDeclarations => &MAX_NAMESPACE_DECLS_COUNT,
            XmlQuotaRejectionKind::DtdProhibited => &DTD_PROHIBITED_COUNT,
            XmlQuotaRejectionKind::UnsupportedXmlVersion => &UNSUPPORTED_XML_VERSION_COUNT,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records `kind` if it corresponds to a tracked [`XmlQuotaRejectionKind`].
    #[cold]
    pub fn record_failure_kind(kind: XmlProcessingFailureKind) {
        if let Some(q) = XmlQuotaRejectionKind::from_failure_kind(kind) {
            Self::record_quota_rejection(q);
        }
    }

    /// Returns a point-in-time [`XmlTelemetrySnapshot`] of all counters.
    #[must_use]
    pub fn snapshot() -> XmlTelemetrySnapshot {
        XmlTelemetrySnapshot {
            max_depth: MAX_DEPTH_COUNT.load(Ordering::Relaxed),
            max_attributes: MAX_ATTRIBUTES_COUNT.load(Ordering::Relaxed),
            max_name_length: MAX_NAME_LENGTH_COUNT.load(Ordering::Relaxed),
            max_size: MAX_SIZE_COUNT.load(Ordering::Relaxed),
            max_namespace_declarations: MAX_NAMESPACE_DECLS_COUNT.load(Ordering::Relaxed),
            dtd_prohibited: DTD_PROHIBITED_COUNT.load(Ordering::Relaxed),
            unsupported_xml_version: UNSUPPORTED_XML_VERSION_COUNT.load(Ordering::Relaxed),
        }
    }
}
