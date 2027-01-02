//! Error types and HTTP status mapping for MTOM/XOP framing.

use http::StatusCode;

/// Quota category enforced while parsing an inbound SOAP or MTOM/XOP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaKind {
    /// Single MIME part header line (unfolded) exceeded `max_header_line_bytes`.
    HeaderLineBytes,
    /// Number of headers in a single MIME part exceeded `max_headers_per_part`.
    HeadersPerPart,
    /// Total number of MIME parts (root plus attachments) exceeded `max_parts`.
    Parts,
    /// Root SOAP envelope byte length exceeded `max_root_xml_bytes`.
    RootXmlBytes,
    /// A single binary attachment part exceeded `max_attachment_bytes`.
    AttachmentBytes,
    /// Total inbound body bytes exceeded `max_total_bytes`.
    TotalBytes,
}

impl std::fmt::Display for QuotaKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderLineBytes => f.write_str("header line bytes"),
            Self::HeadersPerPart => f.write_str("headers per part"),
            Self::Parts => f.write_str("MIME parts"),
            Self::RootXmlBytes => f.write_str("root XML bytes"),
            Self::AttachmentBytes => f.write_str("attachment bytes"),
            Self::TotalBytes => f.write_str("total body bytes"),
        }
    }
}

/// Errors returned by inbound parsing, outbound encoding, attachment storage,
/// or the Tower framing layer.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum MtomError {
    /// Media type is missing or unsupported for SOAP/MTOM framing.
    #[error("unsupported media type: {0}")]
    UnsupportedMediaType(String),

    /// `Content-Type` header is syntactically malformed.
    #[error("malformed Content-Type header: {0}")]
    MalformedContentType(String),

    /// `multipart/related` header lacks a `boundary` parameter.
    #[error("missing multipart boundary parameter")]
    MissingBoundary,

    /// MIME boundary failed RFC 2046 validation.
    #[error("invalid MIME boundary: {0}")]
    InvalidBoundary(String),

    /// MIME framing structure is invalid.
    #[error("malformed MIME structure: {0}")]
    MalformedMime(String),

    /// A MIME part header is invalid or duplicated.
    #[error("invalid MIME header: {0}")]
    InvalidHeader(String),

    /// A `Content-ID` value is missing, malformed, or contains forbidden characters.
    #[error("invalid Content-ID: {0}")]
    InvalidContentId(String),

    /// An `<xop:Include href="..."/>` value is not a valid `cid:` URI.
    #[error("invalid XOP cid href: {0}")]
    InvalidCidHref(String),

    /// Duplicate normalized `Content-ID` encountered in a single message.
    #[error("duplicate Content-ID: {0}")]
    DuplicateContentId(String),

    /// The `multipart/related` start/root part is invalid.
    #[error("invalid start part: {0}")]
    InvalidStartPart(String),

    /// No root SOAP part was found in the `multipart/related` payload.
    #[error("missing root SOAP part")]
    MissingRootPart,

    /// Unsupported `Content-Transfer-Encoding` on a MIME part.
    #[error("unsupported Content-Transfer-Encoding: {0}")]
    ContentTransferEncodingUnsupported(String),

    /// Inbound HTTP body ended before the closing MIME boundary or header terminator.
    #[error("unexpected end of stream: {0}")]
    UnexpectedEof(String),

    /// A configured [`MtomQuotas`](super::MtomQuotas) limit was exceeded.
    #[error("quota exceeded for {kind}: limit {limit}, actual {actual}")]
    QuotaExceeded {
        /// Which quota was violated.
        kind: QuotaKind,
        /// Configured upper bound.
        limit: u64,
        /// Observed value when parsing aborted.
        actual: u64,
    },

    /// Error yielded by the inbound `http_body::Body`.
    #[error("inbound body error: {0}")]
    Body(String),

    /// Referenced attachment could not be found in the message or store.
    #[error("attachment not found: {0}")]
    AttachmentNotFound(String),

    /// Filesystem or async stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Attachment store error.
    #[error("attachment storage error: {0}")]
    Storage(String),

    /// Cryptographic error (RNG, encryption, or tamper/truncation detection).
    #[error("cryptographic error: {0}")]
    Crypto(String),
}

impl MtomError {
    /// Maps this error to an appropriate HTTP response status code.
    #[must_use]
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::UnsupportedMediaType(_) => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::QuotaExceeded { .. } => StatusCode::PAYLOAD_TOO_LARGE,
            Self::AttachmentNotFound(_) => StatusCode::NOT_FOUND,
            Self::MalformedContentType(_)
            | Self::MissingBoundary
            | Self::InvalidBoundary(_)
            | Self::MalformedMime(_)
            | Self::InvalidHeader(_)
            | Self::InvalidContentId(_)
            | Self::InvalidCidHref(_)
            | Self::DuplicateContentId(_)
            | Self::InvalidStartPart(_)
            | Self::MissingRootPart
            | Self::ContentTransferEncodingUnsupported(_)
            | Self::UnexpectedEof(_)
            | Self::Body(_) => StatusCode::BAD_REQUEST,
            Self::Io(_) | Self::Storage(_) | Self::Crypto(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    /// Returns a client-safe error message without exposing internal filesystem paths or details.
    #[must_use]
    pub fn client_message(&self) -> String {
        match self {
            Self::Io(_) | Self::Storage(_) | Self::Crypto(_) => {
                "internal attachment framing error".to_owned()
            }
            other => other.to_string(),
        }
    }
}
