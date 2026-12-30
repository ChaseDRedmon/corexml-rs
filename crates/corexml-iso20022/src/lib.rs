//! Zero-`unsafe`, offline ISO 20022 Business Message envelope validator, dual-reference XMLDSig
//! signer and XSW-safe verifier, HMAC Local Authentication (LAU) helper, and catalog-backed XSD
//! 1.0 schema compiler ported from `CoreXml.Iso20022`.

#![forbid(unsafe_code)]

pub mod catalog;
pub mod charset;
pub mod codelist;
pub mod datetime;
pub mod decimal;
pub mod envelope;
pub mod error;
pub mod lau;
pub mod signing;
mod utf8_guard;

pub use catalog::Iso20022CatalogSchemaCompiler;
pub use charset::{
    Iso20022CharacterSet, Iso20022CharsetValidationResult, validate_charset_str,
    validate_charset_utf8,
};
pub use codelist::{
    EXTERNAL_CATEGORY_PURPOSE_1_CODE, EXTERNAL_CHARGE_TYPE_1_CODE,
    EXTERNAL_CLEARING_SYSTEM_ID_1_CODE, EXTERNAL_PURPOSE_1_CODE, EXTERNAL_RETURN_REASON_1_CODE,
    Iso20022CodeListBuilder, Iso20022CodeListProvider, Iso20022CurrencyInfo,
};
pub use datetime::{Iso20022DateTimeUtc, parse_iso20022_datetime_utc};
pub use decimal::{Iso20022DecimalOptions, Iso20022DecimalValidationResult, validate_decimal};
pub use envelope::{
    Iso20022DocumentMetadata, Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions,
    Iso20022EnvelopeValidationResult, Iso20022EnvelopeWriter, Iso20022MessageHeader,
    Iso20022TransactionSummary,
};
pub use error::{
    APP_HDR_ELEMENT, DEFAULT_CRITICAL_ELEMENTS, DEFAULT_ENVELOPE_ROOT, DOCUMENT_ELEMENT,
    HEAD001_V02_NS, HEAD001_V03_NS, HEAD001_V04_NS, ISO20022_NS_PREFIX, Iso20022Error,
    Iso20022ErrorCode, Iso20022MessageFamily, Iso20022ValidationDiagnostic, XMLDSIG_NS,
    try_get_app_hdr_version, try_parse_document_namespace,
};
pub use lau::{Iso20022HmacAlgorithm, Iso20022LauAuthenticator};
pub use signing::{
    Iso20022SignatureProfile, Iso20022Signer, Iso20022SigningOptions, Iso20022VerificationOptions,
    Iso20022VerifiedEnvelope, Iso20022Verifier,
};
pub use utf8_guard::{ensure_valid_preamble, validate_preamble};
