//! Canonical XML namespace, property, and URI constants for OASIS ebMS 3.0 and eDelivery AS4.

/// SOAP 1.2 Envelope namespace URI.
pub const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
/// OASIS ebMS 3.0 Core messaging namespace URI.
pub const EBMS3_NS: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/";
/// OASIS ebBP Signals 2.0 namespace URI.
pub const EBBP_SIGNALS20_NS: &str = "http://docs.oasis-open.org/ebxml-bp/ebbp-signals-2.0";
/// WS-Security 1.0 secext namespace URI.
pub const WSSE_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
/// WS-Security Utility 1.0 namespace URI.
pub const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
/// XML Signature namespace URI.
pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XML Encryption 1.0 namespace URI.
pub const XMLENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
/// XML Encryption 1.1 namespace URI.
pub const XMLENC11_NS: &str = "http://www.w3.org/2009/xmlenc11#";
/// WS-Security SwA Profile 1.1 Attachment-Content-Only encryption type URI.
pub const SWA11_ATTACHMENT_CONTENT_ONLY: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Only";
/// AS4 §3.1 `CompressionType` part property name.
pub const COMPRESSION_TYPE_PROP: &str = "CompressionType";
/// AS4 §3.1 `MimeType` part property name.
pub const MIME_TYPE_PROP: &str = "MimeType";
/// AS4 §3.1 GZip media type.
pub const APPLICATION_GZIP: &str = "application/gzip";
/// Default ebMS 3.0 MPC URI.
pub const DEFAULT_MPC: &str =
    "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/defaultMPC";
/// Default ebMS 3.0 test service URI.
pub const TEST_SERVICE: &str =
    "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/service";
/// Default ebMS 3.0 test action URI.
pub const TEST_ACTION: &str = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/test";
/// Default ebMS 3.0 role URI.
pub const DEFAULT_ROLE: &str =
    "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/defaultRole";
