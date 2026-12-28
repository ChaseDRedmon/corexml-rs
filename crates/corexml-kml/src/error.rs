//! Constants, errors, deny-by-default SSRF `KmlLinkPolicy`, and options for `corexml-kml`.

use corexml_linking::{AllowlistedLinkPolicy, ExternalLinkPolicy};
use thiserror::Error;

/// OGC KML 2.2/2.3 namespace URI.
pub const KML_22_NAMESPACE: &str = "http://www.opengis.net/kml/2.2";
/// Google Earth `gx:` extension namespace URI.
pub const GX_NAMESPACE: &str = "http://www.google.com/kml/ext/2.2";
/// Default main KML entry path inside KMZ archives.
pub const MAIN_KML_ENTRY_PATH: &str = "doc.kml";

/// Failure categories emitted by `corexml-kml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KmlFailureKind {
    /// Malformed XML or prohibited DTD.
    InvalidXml,
    /// Unexpected root element, namespace, or KML structure.
    InvalidStructure,
    /// Out-of-range or non-finite coordinate value.
    InvalidCoordinate,
    /// `<NetworkLink>` target blocked by SSRF policy.
    NetworkLinkDenied,
    /// Invalid or unsafe KMZ ZIP archive.
    InvalidArchive,
    /// Configured byte, depth, feature, or coordinate limit exceeded.
    LimitExceeded,
}

/// Error returned by KML/KMZ operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct KmlError {
    /// Failure category.
    pub kind: KmlFailureKind,
    /// Diagnostic description.
    pub message: String,
    /// Optional URI or archive entry path.
    pub uri: Option<String>,
}

impl KmlError {
    /// Constructs a new [`KmlError`].
    #[must_use]
    pub fn new(kind: KmlFailureKind, message: impl Into<String>, uri: Option<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            uri,
        }
    }
}

/// Deny-by-default SSRF guard governing KML `<NetworkLink>` references.
#[derive(Debug, Clone, Default)]
pub struct KmlLinkPolicy {
    /// Allowlisted external link policy (empty = deny all external links).
    pub allowlist: Option<AllowlistedLinkPolicy>,
    /// Permit external `<NetworkLink>` URIs when matched by `allowlist` (default `false`).
    pub allow_external_network_links: bool,
}

impl KmlLinkPolicy {
    /// Returns a policy denying all external `<NetworkLink>` targets.
    #[must_use]
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Validates a `<NetworkLink>` href against the SSRF policy.
    pub fn check_href(&self, href: &str, _base_uri: Option<&str>) -> Result<(), KmlError> {
        let lower = href.to_ascii_lowercase();
        let is_external = href.contains("://")
            || lower.starts_with("file:")
            || lower.starts_with("javascript:")
            || lower.starts_with("data:");
        if !is_external {
            if href.contains("..") || href.starts_with('/') || href.contains('\\') {
                return Err(KmlError::new(
                    KmlFailureKind::NetworkLinkDenied,
                    "Traversal or absolute path rejected in NetworkLink href.",
                    Some(href.to_owned()),
                ));
            }
            return Ok(());
        }
        if !self.allow_external_network_links {
            return Err(KmlError::new(
                KmlFailureKind::NetworkLinkDenied,
                "External NetworkLink target denied by default SSRF policy.",
                Some(href.to_owned()),
            ));
        }
        let Some(policy) = &self.allowlist else {
            return Err(KmlError::new(
                KmlFailureKind::NetworkLinkDenied,
                "External NetworkLink target denied because no allowlist is configured.",
                Some(href.to_owned()),
            ));
        };
        policy.check_link(href, None).map_err(|_| {
            KmlError::new(
                KmlFailureKind::NetworkLinkDenied,
                "External NetworkLink target rejected by allowlist policy.",
                Some(href.to_owned()),
            )
        })
    }
}

/// Quotas and security switches for [`crate::KmlReader`] and [`crate::KmlWriter`].
#[derive(Debug, Clone)]
pub struct KmlOptions {
    /// Maximum UTF-8 KML input bytes (default 32 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes: usize,
    /// Maximum KML features processed (default 100,000).
    pub max_features: u64,
    /// Maximum coordinates processed (default 1,000,000).
    pub max_coordinates: u64,
    /// Require `http://www.opengis.net/kml/2.2` namespace on `<kml>` (default `true`).
    pub require_kml_namespace: bool,
    /// Optional base URI for link resolution.
    pub base_uri: Option<String>,
    /// SSRF policy applied to `<NetworkLink>` elements.
    pub link_policy: KmlLinkPolicy,
}

impl Default for KmlOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 32 * 1024 * 1024,
            max_depth: 64,
            max_attributes: 64,
            max_features: 100_000,
            max_coordinates: 1_000_000,
            require_kml_namespace: true,
            base_uri: None,
            link_policy: KmlLinkPolicy::deny_all(),
        }
    }
}
