//! Qualified XML names and SOAP 1.2 / WS-Addressing / WS-Security namespace constants.

use std::fmt;

/// W3C SOAP 1.2 Envelope namespace URI.
pub const SOAP_1_2_ENV_NS: &str = "http://www.w3.org/2003/05/soap-envelope";

/// W3C SOAP 1.1 Envelope namespace URI (explicitly rejected with `VersionMismatch`).
pub const SOAP_1_1_ENV_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";

/// HTTP `Content-Type` header value for SOAP 1.2 XML messages and faults.
pub const SOAP_1_2_CONTENT_TYPE: &str = "application/soap+xml; charset=utf-8";

/// SOAP 1.2 `next` intermediary/receiver role URI.
pub const SOAP_1_2_ROLE_NEXT: &str = "http://www.w3.org/2003/05/soap-envelope/role/next";

/// SOAP 1.2 `none` role URI (headers targeted at this role are never enforced).
pub const SOAP_1_2_ROLE_NONE: &str = "http://www.w3.org/2003/05/soap-envelope/role/none";

/// SOAP 1.2 `ultimateReceiver` role URI (default when `s:role` is absent).
pub const SOAP_1_2_ROLE_ULTIMATE_RECEIVER: &str =
    "http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver";

/// W3C WS-Addressing 1.0 Core namespace URI.
pub const WSA_NS: &str = "http://www.w3.org/2005/08/addressing";

/// WS-Addressing 1.0 anonymous endpoint address URI (indicates synchronous reply).
pub const WSA_ANONYMOUS_URI: &str = "http://www.w3.org/2005/08/addressing/anonymous";

/// WS-Addressing 1.0 `none` endpoint address URI (indicates no reply expected).
pub const WSA_NONE_URI: &str = "http://www.w3.org/2005/08/addressing/none";

/// Default WS-Addressing 1.0 `RelationshipType` URI when omitted on `wsa:RelatesTo`.
pub const WSA_DEFAULT_REPLY_RELATIONSHIP: &str = "http://www.w3.org/2005/08/addressing/reply";

/// OASIS WS-Security 1.0/1.1 `wsse` namespace URI.
pub const WSSE_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";

/// OASIS WS-Security Utility `wsu` namespace URI.
pub const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

/// Namespace-qualified XML name (`{namespace}local_name`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QName {
    /// XML namespace URI (empty string if unqualified).
    pub namespace: String,
    /// XML local name.
    pub local_name: String,
}

impl QName {
    /// Creates a new [`QName`] from namespace URI and local name.
    #[must_use]
    pub fn new(namespace: impl Into<String>, local_name: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
            local_name: local_name.into(),
        }
    }

    /// Returns the `{wsse}Security` header QName handled by Layer 4 (`corehie-ws-security`).
    #[must_use]
    pub fn wsse_security() -> Self {
        Self::new(WSSE_NS, "Security")
    }

    /// Returns `true` if this QName matches `namespace` and `local_name`.
    #[must_use]
    pub fn matches(&self, namespace: &str, local_name: &str) -> bool {
        self.namespace == namespace && self.local_name == local_name
    }
}

impl fmt::Display for QName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.namespace.is_empty() {
            f.write_str(&self.local_name)
        } else {
            write!(f, "{{{}}}{}", self.namespace, self.local_name)
        }
    }
}

/// Checks whether a string is an XML Name-safe ASCII/Unicode local name suitable
/// for serialized attribute/element names (defends against injection in dynamic QNames).
pub(crate) fn is_valid_xml_ncname(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_start = first == '_' || first.is_alphabetic();
    valid_start && chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}
