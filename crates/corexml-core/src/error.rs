//! Privacy-safe error types mirroring CoreXml's `XmlProcessingFailureKind` and
//! `XmlProcessingException` without echoing raw payload or PHI fragments.

use thiserror::Error;

/// Classification of bounded XML processing failures.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlProcessingFailureKind {
    /// A general or unclassified XML processing failure.
    Unspecified,
    /// The configured maximum element nesting depth was exceeded.
    MaxDepthExceeded,
    /// The configured maximum attribute count per element was exceeded.
    MaxAttributesExceeded,
    /// The configured maximum XML name length was exceeded.
    MaxNameLengthExceeded,
    /// A configured document, character, or token size budget was exceeded.
    MaxSizeExceeded,
    /// A Document Type Definition (DTD) declaration was encountered while prohibited.
    DtdProhibited,
    /// The configured maximum XML namespace declaration count per element was exceeded.
    MaxNamespaceDeclarationsExceeded,
    /// The XML input is syntactically malformed or truncated.
    MalformedXml,
    /// The XML byte stream failed strict encoding or BOM consistency checks.
    InvalidEncoding,
    /// Duplicate raw or expanded `(namespace_uri, local_name)` attribute detected.
    DuplicateAttribute,
    /// Disallowed XML 1.0/1.1 character or invalid character reference encountered.
    IllegalCharacter,
    /// An unknown or disallowed named XML entity reference was encountered.
    UnknownEntity,
    /// The XML declaration specifies a syntactically valid XML version not supported by the
    /// configured parser mode (for example, `version="1.1"` in XML 1.0 mode or `version="2.0"`).
    UnsupportedXmlVersion,
}

impl XmlProcessingFailureKind {
    /// Returns a constant, privacy-safe summary message suitable for logs and telemetry.
    #[must_use]
    pub const fn safe_message(self) -> &'static str {
        match self {
            Self::Unspecified => "XML processing failed.",
            Self::MaxDepthExceeded => "Maximum XML element nesting depth exceeded.",
            Self::MaxAttributesExceeded => "Maximum XML attributes per element exceeded.",
            Self::MaxNameLengthExceeded => "Maximum XML name length exceeded.",
            Self::MaxSizeExceeded => "Maximum XML document or token size exceeded.",
            Self::DtdProhibited => "DTD declarations are prohibited.",
            Self::MaxNamespaceDeclarationsExceeded => {
                "Maximum XML namespace declarations per element exceeded."
            }
            Self::MalformedXml => "XML input is malformed.",
            Self::InvalidEncoding => "XML input failed strict UTF-8 or BOM encoding validation.",
            Self::DuplicateAttribute => "Element contains a duplicate XML attribute.",
            Self::IllegalCharacter => "XML input contains a disallowed character.",
            Self::UnknownEntity => "Unknown or disallowed XML entity reference.",
            Self::UnsupportedXmlVersion => "Unsupported XML version.",
        }
    }
}

/// Privacy-safe error returned by `corexml-core` operations.
///
/// Line and column coordinates are 1-indexed when known (`0` indicates unavailable).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}", self.format_display())]
pub struct XmlProcessingError {
    /// Failure classification.
    pub kind: XmlProcessingFailureKind,
    /// 1-indexed source line number (`0` if unavailable).
    pub line: u32,
    /// 1-indexed source column number (`0` if unavailable).
    pub column: u32,
    /// Bounded, privacy-safe static diagnostic message.
    pub message: &'static str,
}

impl XmlProcessingError {
    /// Creates an [`XmlProcessingError`] using the default safe message for `kind`.
    #[must_use]
    pub const fn new(kind: XmlProcessingFailureKind) -> Self {
        Self {
            kind,
            line: 0,
            column: 0,
            message: kind.safe_message(),
        }
    }

    /// Creates an [`XmlProcessingError`] with 1-indexed source coordinates.
    #[must_use]
    pub const fn at(kind: XmlProcessingFailureKind, line: u32, column: u32) -> Self {
        Self {
            kind,
            line,
            column,
            message: kind.safe_message(),
        }
    }

    /// Creates an [`XmlProcessingError`] with a constant, privacy-safe static diagnostic message.
    #[must_use]
    pub const fn with_static_message(
        kind: XmlProcessingFailureKind,
        message: &'static str,
    ) -> Self {
        Self {
            kind,
            line: 0,
            column: 0,
            message,
        }
    }

    /// Creates an [`XmlProcessingError`] with 1-indexed coordinates and a constant static message.
    #[must_use]
    pub const fn at_with_static_message(
        kind: XmlProcessingFailureKind,
        line: u32,
        column: u32,
        message: &'static str,
    ) -> Self {
        Self {
            kind,
            line,
            column,
            message,
        }
    }

    fn format_display(&self) -> String {
        if self.line > 0 && self.column > 0 {
            format!(
                "{} (line {}, column {})",
                self.message, self.line, self.column
            )
        } else {
            self.message.to_owned()
        }
    }
}
