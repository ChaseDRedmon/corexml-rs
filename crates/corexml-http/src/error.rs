//! Privacy-safe error types for `corexml-http`.

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};
use corexml_serialization::{XmlSerializerError, XmlSerializerErrorKind};
use thiserror::Error;

/// Structured failure classification for HTTP XML & MTOM adapters.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpXmlFailureKind {
    /// Malformed `Content-Type`, parameter syntax, or HTTP header value.
    InvalidMediaType,
    /// Media type is not an allowed XML or MTOM/XOP representation.
    UnsupportedMediaType,
    /// Invalid UTF-8/UTF-16/legacy byte sequence, conflicting BOM, or unsupported charset.
    InvalidEncoding,
    /// DTD declaration rejected fail-closed.
    DtdProhibited,
    /// Configured body, root XML, part, header, or total byte cap exceeded.
    LimitExceeded,
    /// Malformed `multipart/related` framing or duplicate Content-ID.
    InvalidMultipart,
    /// Declared MTOM `start` Content-ID part is absent.
    MissingStartPart,
    /// Content-ID resolution cycle detected.
    CycleDetected,
    /// XML serialization or deserialization failed.
    SerializationFailed,
    /// Underlying HTTP body or transport read failed.
    TransportFailed,
    /// Server returned a non-success HTTP status code.
    UnexpectedStatus,
}

/// Privacy-safe HTTP XML error (never echoes raw request/response bodies or PHI).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("HTTP XML error ({kind:?}): {code}")]
pub struct HttpXmlError {
    /// Structured failure kind.
    pub kind: HttpXmlFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl HttpXmlError {
    /// Constructs a new [`HttpXmlError`].
    #[must_use]
    pub const fn new(kind: HttpXmlFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

impl From<XmlProcessingError> for HttpXmlError {
    fn from(err: XmlProcessingError) -> Self {
        match err.kind {
            XmlProcessingFailureKind::DtdProhibited => Self::new(
                HttpXmlFailureKind::DtdProhibited,
                "CXML_HTTP_DTD_PROHIBITED",
            ),
            XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
                Self::new(HttpXmlFailureKind::LimitExceeded, "CXML_HTTP_LIMIT_XML")
            }
            XmlProcessingFailureKind::InvalidEncoding => Self::new(
                HttpXmlFailureKind::InvalidEncoding,
                "CXML_HTTP_BAD_ENCODING",
            ),
            _ => Self::new(
                HttpXmlFailureKind::SerializationFailed,
                "CXML_HTTP_MALFORMED_XML",
            ),
        }
    }
}

impl From<XmlSerializerError> for HttpXmlError {
    fn from(err: XmlSerializerError) -> Self {
        match err.kind {
            XmlSerializerErrorKind::DtdProhibited => Self::new(
                HttpXmlFailureKind::DtdProhibited,
                "CXML_HTTP_DTD_PROHIBITED",
            ),
            XmlSerializerErrorKind::XmlProcessing => {
                Self::new(HttpXmlFailureKind::SerializationFailed, "CXML_HTTP_XML_ERR")
            }
            XmlSerializerErrorKind::LimitExceeded => {
                Self::new(HttpXmlFailureKind::LimitExceeded, "CXML_HTTP_LIMIT_SERDE")
            }
            _ => Self::new(
                HttpXmlFailureKind::SerializationFailed,
                "CXML_HTTP_SERDE_FAILED",
            ),
        }
    }
}
