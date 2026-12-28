//! W3C `xml:id` 1.0 normalization, validation, and exact-match security ID attribute rules.

use corexml_core::{ScrubbedString, Xml10Edition, is_ncname};

use crate::NodeId;

/// XML 1.0 reserved namespace URI (`http://www.w3.org/XML/1998/namespace`).
pub const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

/// XML Namespaces reserved namespace URI (`http://www.w3.org/2000/xmlns/`).
pub const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

/// WS-Security Utility 1.0 namespace URI.
pub const WSU_NS_URI: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

/// Controls how W3C `xml:id` 1.0 attributes are validated and indexed during parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlIdProcessingMode {
    /// Do not eagerly index or validate `xml:id` attributes during parsing (default).
    #[default]
    None,
    /// Normalize and index `xml:id` attributes without failing on invalid or duplicate values.
    Index,
    /// Strictly validate NCName syntax and reject duplicate `xml:id` values during parsing.
    Strict,
}

/// Classification of a W3C `xml:id` 1.0 validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlIdErrorKind {
    /// The normalized `xml:id` value is not a valid XML NCName.
    InvalidNcName,
    /// The normalized `xml:id` value duplicates an earlier `xml:id` in the same document.
    DuplicateId,
}

/// Single W3C `xml:id` 1.0 validation error reported on an element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlIdValidationError {
    /// Error category.
    pub kind: XmlIdErrorKind,
    /// Normalized `xml:id` value held in a zero-on-drop buffer.
    pub value: ScrubbedString,
    /// Preorder [`NodeId`] of the element carrying the offending `xml:id`.
    pub element_node: NodeId,
    /// Static privacy-safe diagnostic description.
    pub message: &'static str,
}

/// Aggregated result of validating W3C `xml:id` 1.0 attributes across a document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlIdValidationResult {
    /// Validation errors in document order.
    pub errors: Vec<XmlIdValidationError>,
}

impl XmlIdValidationResult {
    /// Returns `true` if every `xml:id` attribute is a unique, valid NCName.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

/// Exact-match expanded attribute rule identifying an XML ID attribute for security checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XmlIdAttributeRule {
    /// Exact attribute local name.
    pub local_name: &'static str,
    /// Exact attribute namespace URI (`""` for unqualified attributes).
    pub namespace_uri: &'static str,
}

impl XmlIdAttributeRule {
    /// Standard unqualified `Id` attribute.
    pub const ID: Self = Self {
        local_name: "Id",
        namespace_uri: "",
    };

    /// SAML 2.0 unqualified `ID` attribute.
    pub const SAML_ID: Self = Self {
        local_name: "ID",
        namespace_uri: "",
    };

    /// Lowercase unqualified `id` attribute.
    pub const LOWER_ID: Self = Self {
        local_name: "id",
        namespace_uri: "",
    };

    /// WS-Security Utility `wsu:Id` attribute.
    pub const WSU_ID: Self = Self {
        local_name: "Id",
        namespace_uri: WSU_NS_URI,
    };

    /// SAML 1.x / legacy `AssertionID` attribute.
    pub const ASSERTION_ID: Self = Self {
        local_name: "AssertionID",
        namespace_uri: "",
    };

    /// W3C `xml:id` attribute.
    pub const XML_ID: Self = Self {
        local_name: "id",
        namespace_uri: XML_NS_URI,
    };

    /// Complete default rule set checked when rejecting cross-prefix duplicate security IDs.
    pub const ALL_SECURITY_ID_RULES: &'static [Self] = &[
        Self::ID,
        Self::SAML_ID,
        Self::LOWER_ID,
        Self::WSU_ID,
        Self::ASSERTION_ID,
        Self::XML_ID,
    ];

    /// Returns `true` when `(local_name, namespace_uri)` matches this rule exactly.
    #[must_use]
    pub fn matches(&self, local_name: &str, namespace_uri: &str) -> bool {
        self.local_name == local_name && self.namespace_uri == namespace_uri
    }
}

/// Applies W3C `xml:id` 1.0 §4 post-CDATA normalization: strips leading/trailing `' '` (`#x20`)
/// and collapses internal `' '` runs while preserving `#x9`/`#xA`/`#xD` from character references.
#[must_use]
pub fn normalize_xml_id_post_cdata(value: &str) -> ScrubbedString {
    let trimmed = value.trim_matches(' ');
    let mut out = ScrubbedString::with_capacity(trimmed.len());
    let mut last_was_space = false;
    for ch in trimmed.chars() {
        if ch == ' ' {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    out
}

/// Normalizes an `xml:id` value using full XML whitespace collapsing (`#x9`, `#xA`, `#xD`, `#x20`).
#[must_use]
pub fn normalize_xml_id(value: &str) -> ScrubbedString {
    let mut out = ScrubbedString::with_capacity(value.len());
    let mut pending_space = false;
    for ch in value.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
        }
    }
    out
}

/// Returns `true` if `normalized` is a valid non-empty XML `NCName` under `edition`.
#[must_use]
pub fn is_valid_xml_id(normalized: &str, edition: Xml10Edition) -> bool {
    !normalized.is_empty() && is_ncname(normalized, edition)
}
