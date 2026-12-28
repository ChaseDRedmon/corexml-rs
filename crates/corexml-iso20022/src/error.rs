//! Normative ISO 20022 constants, namespace helpers, diagnostics, and error types.

use std::fmt;

use thiserror::Error;

/// ISO 20022 namespace URI prefix.
pub const ISO20022_NS_PREFIX: &str = "urn:iso:std:iso:20022:tech:xsd:";

/// Business Application Header v02 (`head.001.001.02`) namespace URI.
pub const HEAD001_V02_NS: &str = "urn:iso:std:iso:20022:tech:xsd:head.001.001.02";

/// Business Application Header v03 (`head.001.001.03`) namespace URI.
pub const HEAD001_V03_NS: &str = "urn:iso:std:iso:20022:tech:xsd:head.001.001.03";

/// Business Application Header v04 (`head.001.001.04`) namespace URI.
pub const HEAD001_V04_NS: &str = "urn:iso:std:iso:20022:tech:xsd:head.001.001.04";

/// Default local name for the ISO 20022 Business Message envelope root element.
pub const DEFAULT_ENVELOPE_ROOT: &str = "BusinessMessage";

/// Local name of the Business Application Header element.
pub const APP_HDR_ELEMENT: &str = "AppHdr";

/// Local name of the ISO 20022 Document element.
pub const DOCUMENT_ELEMENT: &str = "Document";

/// XMLDSig namespace URI.
pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Default critical element local names where comments and processing instructions are prohibited.
pub const DEFAULT_CRITICAL_ELEMENTS: &[&str] = &[
    "BizMsgIdr",
    "MsgDefIdr",
    "BizSvc",
    "CreDt",
    "BICFI",
    "BIC",
    "Ccy",
    "InstdAmt",
    "IntrBkSttlmAmt",
    "Amt",
    "EqvtAmt",
    "CtrlSum",
    "IBAN",
    "Id",
    "EndToEndId",
    "TxId",
    "UETR",
    "InstrId",
    "MsgId",
    "NbOfTxs",
    "SttlmDt",
    "CreDtTm",
    "ReqdExctnDt",
    "ChrgBr",
    "LEI",
    "MmbId",
    "Cd",
    "Prtry",
];

/// Supported ISO 20022 document message families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso20022MessageFamily {
    /// Unknown or unsupported message family.
    Unknown,
    /// Payment initiation messages (`pain.*`).
    Pain,
    /// Payments clearing and settlement messages (`pacs.*`).
    Pacs,
    /// Cash management messages (`camt.*`).
    Camt,
    /// Securities settlement messages (`sese.*`).
    Sese,
    /// Securities events messages (`seev.*`).
    Seev,
}

/// Returns the BAH version suffix (`"02"`, `"03"`, or `"04"`) for supported `head.001` namespaces.
#[must_use]
pub fn try_get_app_hdr_version(namespace_uri: &str) -> Option<&'static str> {
    match namespace_uri {
        HEAD001_V02_NS => Some("02"),
        HEAD001_V03_NS => Some("03"),
        HEAD001_V04_NS => Some("04"),
        _ => None,
    }
}

/// Parses a supported ISO 20022 `<Document>` namespace URI into `(family, message_definition_id)`.
#[must_use]
pub fn try_parse_document_namespace(
    namespace_uri: &str,
) -> Option<(Iso20022MessageFamily, String)> {
    let msg_def = namespace_uri.strip_prefix(ISO20022_NS_PREFIX)?;
    if msg_def.len() < 15 {
        return None;
    }

    let family = if msg_def.starts_with("pain.") {
        Iso20022MessageFamily::Pain
    } else if msg_def.starts_with("pacs.") {
        Iso20022MessageFamily::Pacs
    } else if msg_def.starts_with("camt.") {
        Iso20022MessageFamily::Camt
    } else if msg_def.starts_with("sese.") {
        Iso20022MessageFamily::Sese
    } else if msg_def.starts_with("seev.") {
        Iso20022MessageFamily::Seev
    } else {
        return None;
    };

    let mut dot_count = 0usize;
    for b in msg_def.bytes() {
        if b == b'.' {
            dot_count = dot_count.saturating_add(1);
        } else if !(b.is_ascii_lowercase() || b.is_ascii_digit()) {
            return None;
        }
    }

    if dot_count != 3 || msg_def.ends_with('.') {
        return None;
    }

    Some((family, msg_def.to_owned()))
}

/// Structured error codes for ISO 20022 validation and security failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Iso20022ErrorCode {
    /// No error.
    None,
    /// A byte-order mark (UTF-8, UTF-16, or UTF-32) was detected and rejected.
    BomNotAllowed,
    /// A non-UTF-8 encoding declaration or stream was detected and rejected.
    InvalidEncoding,
    /// Invalid UTF-8 byte sequence detected.
    InvalidUtf8,
    /// XML syntax or envelope structure violation.
    MalformedEnvelope,
    /// Unsupported or missing `head.001` BAH namespace.
    UnsupportedAppHdrNamespace,
    /// Unsupported or missing ISO 20022 document namespace.
    UnsupportedDocumentNamespace,
    /// Required `<AppHdr>` element is missing.
    MissingAppHdr,
    /// Required `<Document>` element is missing.
    MissingDocument,
    /// Duplicate `<AppHdr>`, `<Document>`, or `<ds:Signature>` section detected.
    DuplicateEnvelopeSection,
    /// Unexpected sibling element inside the envelope root.
    UnexpectedEnvelopeElement,
    /// Comment or processing instruction detected inside a critical element.
    ForbiddenNodeInCriticalElement,
    /// Text violated the configured ISO 20022 character set.
    CharacterSetViolation,
    /// Decimal value violated lexical `xs:decimal` rules.
    DecimalFormatViolation,
    /// Decimal value exceeded maximum permitted total or fraction digits.
    DecimalPrecisionExceeded,
    /// Amount fraction digits exceeded the currency minor-unit scale.
    CurrencyScaleMismatch,
    /// Amount sign violated positive/non-negative policy.
    AmountSignViolation,
    /// Timestamp violated ISO 20022 `xs:dateTime` syntax or calendar bounds.
    DateTimeFormatViolation,
    /// Timestamp lacked an explicit timezone designator (`Z` or `+/-HH:MM`).
    TimezoneRequired,
    /// Currency code is unknown in the configured offline code list snapshot.
    UnknownCurrencyCode,
    /// External code list value is unknown in the configured offline code list snapshot.
    UnknownExternalCode,
    /// Offline XSD 1.0 schema validation failed.
    SchemaValidationFailed,
    /// HMAC Local Authentication (LAU) verification failed.
    LauVerificationFailed,
    /// A prohibited weak or legacy cryptographic algorithm was requested or encountered.
    WeakAlgorithmRejected,
    /// Dual-reference XMLDSig signature verification failed.
    SignatureVerificationFailed,
    /// BAH-Document swap or reference slot mismatch detected.
    EnvelopeSwapDetected,
    /// Unsigned or extra `<Document>` injection detected.
    UnsignedDocumentInjection,
    /// A configured resource bound was exceeded.
    LimitExceeded,
    /// A DTD (`<!DOCTYPE>`) declaration was detected and rejected.
    DtdProhibited,
}

/// Non-sensitive diagnostic describing a single ISO 20022 validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022ValidationDiagnostic {
    /// Structured error code.
    pub error_code: Iso20022ErrorCode,
    /// Non-sensitive diagnostic message (never echoing payload text).
    pub message: String,
    /// Element path where the violation occurred, if available.
    pub element_path: String,
    /// Zero-based character, byte, or code-point position, if applicable.
    pub position: Option<usize>,
    /// Offending Unicode scalar value (or byte), if applicable.
    pub offending_code_point: Option<u32>,
}

impl Iso20022ValidationDiagnostic {
    /// Creates a new diagnostic without position metadata.
    #[must_use]
    pub fn new(error_code: Iso20022ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error_code,
            message: message.into(),
            element_path: String::new(),
            position: None,
            offending_code_point: None,
        }
    }

    /// Attaches an element path to this diagnostic.
    #[must_use]
    pub fn with_path(mut self, element_path: impl Into<String>) -> Self {
        self.element_path = element_path.into();
        self
    }

    /// Attaches optional position and offending code point metadata.
    #[must_use]
    pub const fn with_position(
        mut self,
        position: Option<usize>,
        offending_code_point: Option<u32>,
    ) -> Self {
        self.position = position;
        self.offending_code_point = offending_code_point;
        self
    }
}

impl fmt::Display for Iso20022ValidationDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.element_path.is_empty() {
            write!(f, "[{:?}] {}", self.error_code, self.message)
        } else {
            write!(
                f,
                "[{:?}] {}: {}",
                self.error_code, self.element_path, self.message
            )
        }
    }
}

/// Error returned when an ISO 20022 validation or security rule fails closed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct Iso20022Error {
    /// Structured error code.
    pub error_code: Iso20022ErrorCode,
    /// Non-sensitive message.
    pub message: String,
    /// Element path where the failure occurred, if available.
    pub element_path: String,
    /// Zero-based position of the violation, if applicable.
    pub position: Option<usize>,
    /// Offending Unicode scalar value, if applicable.
    pub offending_code_point: Option<u32>,
}

impl Iso20022Error {
    /// Constructs a new [`Iso20022Error`].
    #[must_use]
    pub fn new(error_code: Iso20022ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error_code,
            message: message.into(),
            element_path: String::new(),
            position: None,
            offending_code_point: None,
        }
    }

    /// Converts a [`Iso20022ValidationDiagnostic`] into an [`Iso20022Error`].
    #[must_use]
    pub fn from_diagnostic(diagnostic: &Iso20022ValidationDiagnostic) -> Self {
        Self {
            error_code: diagnostic.error_code,
            message: diagnostic.message.clone(),
            element_path: diagnostic.element_path.clone(),
            position: diagnostic.position,
            offending_code_point: diagnostic.offending_code_point,
        }
    }

    /// Attaches an element path.
    #[must_use]
    pub fn with_path(mut self, element_path: impl Into<String>) -> Self {
        self.element_path = element_path.into();
        self
    }
}
