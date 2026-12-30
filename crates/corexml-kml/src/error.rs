//! Constants, errors, deny-by-default SSRF `KmlLinkPolicy`, and options for `corexml-kml`.

use corexml_linking::{
    AllowlistedLinkPolicy, AllowlistedLinkResolverPolicy, ExternalLinkPolicy, XmlLinkUriDecision,
};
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
    /// Returns a policy denying all external `<NetworkLink>` targets (only `#fragment` allowed).
    #[must_use]
    pub fn deny_all() -> Self {
        Self::default()
    }

    /// Evaluates a `<NetworkLink>` `href` without performing any network I/O, returning an
    /// explicit [`XmlLinkUriDecision`].
    #[must_use]
    pub fn evaluate(&self, href: &str, base_uri: Option<&str>) -> XmlLinkUriDecision {
        if has_control_chars(href) {
            return deny_decision(
                "CXML_KML_INVALID_URI",
                "NetworkLink href contains prohibited control characters.",
            );
        }
        let trimmed = href.trim();
        if trimmed.is_empty() {
            return deny_decision("CXML_KML_EMPTY_LINK", "NetworkLink href is empty.");
        }
        if trimmed.starts_with('#') {
            return allow_decision("CXML_KML_FRAGMENT_OK", "Same-document fragment allowed.");
        }
        if !self.allow_external_network_links {
            return deny_decision(
                "CXML_KML_NETWORK_LINK_DENIED",
                "NetworkLink target blocked by deny-by-default policy.",
            );
        }
        let Some(policy) = &self.allowlist else {
            return deny_decision(
                "CXML_KML_NETWORK_LINK_DENIED",
                "External NetworkLink target denied because no allowlist is configured.",
            );
        };
        let resolved = match resolve_network_link_uri(trimmed, base_uri) {
            Ok(uri) => uri,
            Err(decision) => return decision,
        };
        match policy.check_link(&resolved, None) {
            Ok(()) => allow_decision(
                "CXML_KML_ALLOWED",
                "NetworkLink target permitted by allowlist policy.",
            ),
            Err(_) => deny_decision(
                "CXML_KML_POLICY_DENIED",
                "External NetworkLink target rejected by allowlist policy.",
            ),
        }
    }

    /// Evaluates a `<NetworkLink>` `href` directly against a full
    /// [`AllowlistedLinkResolverPolicy`] (including CIDR/host/loopback/private-IP guards).
    #[must_use]
    pub fn evaluate_with_resolver_policy(
        policy: &AllowlistedLinkResolverPolicy,
        href: &str,
        base_uri: Option<&str>,
    ) -> XmlLinkUriDecision {
        if has_control_chars(href) {
            return deny_decision(
                "CXML_KML_INVALID_URI",
                "NetworkLink href contains prohibited control characters.",
            );
        }
        let trimmed = href.trim();
        if trimmed.is_empty() {
            return deny_decision("CXML_KML_EMPTY_LINK", "NetworkLink href is empty.");
        }
        if trimmed.starts_with('#') {
            return allow_decision("CXML_KML_FRAGMENT_OK", "Same-document fragment allowed.");
        }
        let resolved = match resolve_network_link_uri(trimmed, base_uri) {
            Ok(uri) => uri,
            Err(decision) => return decision,
        };
        policy.evaluate_uri(&resolved)
    }

    /// Validates a `<NetworkLink>` href against the SSRF policy, returning [`KmlError`] if denied.
    pub fn check_href(&self, href: &str, base_uri: Option<&str>) -> Result<(), KmlError> {
        let decision = self.evaluate(href, base_uri);
        if decision.is_allowed {
            Ok(())
        } else {
            Err(KmlError::new(
                KmlFailureKind::NetworkLinkDenied,
                format!("{}: {}", decision.reason_code, decision.reason),
                Some(href.to_owned()),
            ))
        }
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

impl KmlOptions {
    /// Validates positive quota bounds on this [`KmlOptions`].
    pub fn validate(&self) -> Result<(), KmlError> {
        if self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_attributes == 0
            || self.max_features == 0
            || self.max_coordinates == 0
        {
            return Err(KmlError::new(
                KmlFailureKind::InvalidStructure,
                "KmlOptions quotas must all be positive.",
                None,
            ));
        }
        Ok(())
    }
}

const fn allow_decision(reason_code: &'static str, reason: &'static str) -> XmlLinkUriDecision {
    XmlLinkUriDecision {
        is_allowed: true,
        reason_code,
        reason,
    }
}

const fn deny_decision(reason_code: &'static str, reason: &'static str) -> XmlLinkUriDecision {
    XmlLinkUriDecision {
        is_allowed: false,
        reason_code,
        reason,
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x1F || b == 0x7F)
}

fn resolve_network_link_uri(
    trimmed: &str,
    base_uri: Option<&str>,
) -> Result<String, XmlLinkUriDecision> {
    if trimmed.contains('\\') {
        return Err(deny_decision(
            "CXML_KML_INVALID_URI",
            "Backslashes are prohibited in NetworkLink href.",
        ));
    }
    if trimmed.starts_with("//") {
        return Err(deny_decision(
            "CXML_KML_SCHEME_DENIED",
            "Protocol-relative NetworkLink URI is prohibited.",
        ));
    }

    if let Some(scheme) = extract_uri_scheme(trimmed) {
        let lower = scheme.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "file" | "javascript" | "data" | "gopher" | "ftp" | "jar" | "dict" | "ldap"
        ) {
            return Err(deny_decision(
                "CXML_KML_SCHEME_DENIED",
                "NetworkLink URI scheme is prohibited.",
            ));
        }
        if !trimmed.contains("://") {
            return Err(deny_decision(
                "CXML_KML_INVALID_URI",
                "NetworkLink URI must include an authority.",
            ));
        }
        return Ok(trimmed.to_owned());
    }

    let Some(base_raw) = base_uri.map(str::trim).filter(|b| !b.is_empty()) else {
        return Err(deny_decision(
            "CXML_KML_RELATIVE_URI_DENIED",
            "Relative NetworkLink has no absolute base URI.",
        ));
    };
    if has_control_chars(base_raw) || base_raw.contains('\\') {
        return Err(deny_decision(
            "CXML_KML_RELATIVE_URI_DENIED",
            "Base URI contains invalid characters.",
        ));
    }
    let Some((scheme_end, rest)) = base_raw.split_once("://") else {
        return Err(deny_decision(
            "CXML_KML_RELATIVE_URI_DENIED",
            "Base URI must be an absolute HTTP/HTTPS URI.",
        ));
    };
    let base_scheme = scheme_end.to_ascii_lowercase();
    if base_scheme != "http" && base_scheme != "https" {
        return Err(deny_decision(
            "CXML_KML_SCHEME_DENIED",
            "Base URI scheme must be http or https.",
        ));
    }
    let (authority, base_path_and_query) = match rest.find('/') {
        Some(idx) => (
            rest.get(..idx).unwrap_or(""),
            rest.get(idx..).unwrap_or("/"),
        ),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(deny_decision(
            "CXML_KML_RELATIVE_URI_DENIED",
            "Base URI is missing authority.",
        ));
    }
    let base_path = base_path_and_query
        .split_once('#')
        .map_or(base_path_and_query, |(p, _)| p);
    let base_path = base_path.split_once('?').map_or(base_path, |(p, _)| p);

    let (rel_path, rel_suffix) = split_path_suffix(trimmed);
    let combined = if rel_path.starts_with('/') {
        rel_path.to_owned()
    } else {
        let dir = match base_path.rfind('/') {
            Some(i) => base_path.get(..=i).unwrap_or("/"),
            None => "/",
        };
        format!("{dir}{rel_path}")
    };
    let normalized = normalize_uri_path(&combined)?;
    Ok(format!(
        "{base_scheme}://{authority}{normalized}{rel_suffix}"
    ))
}

fn extract_uri_scheme(s: &str) -> Option<&str> {
    let colon = s.find(':')?;
    let slash = s.find('/');
    let query = s.find('?');
    let hash = s.find('#');
    if slash.is_some_and(|i| i < colon)
        || query.is_some_and(|i| i < colon)
        || hash.is_some_and(|i| i < colon)
    {
        return None;
    }
    let cand = s.get(..colon)?;
    let first = cand.as_bytes().first()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if cand
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        Some(cand)
    } else {
        None
    }
}

fn split_path_suffix(s: &str) -> (&str, &str) {
    let q = s.find('?');
    let h = s.find('#');
    let split_at = match (q, h) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    match split_at {
        Some(i) => (s.get(..i).unwrap_or(""), s.get(i..).unwrap_or("")),
        None => (s, ""),
    }
}

fn normalize_uri_path(path: &str) -> Result<String, XmlLinkUriDecision> {
    let mut stack: Vec<&str> = Vec::new();
    let trailing_slash = path.ends_with('/');
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if stack.pop().is_none() {
                return Err(deny_decision(
                    "CXML_KML_RELATIVE_URI_DENIED",
                    "Relative NetworkLink escapes root path.",
                ));
            }
            continue;
        }
        stack.push(seg);
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && out != "/" {
        out.push('/');
    }
    Ok(out)
}
