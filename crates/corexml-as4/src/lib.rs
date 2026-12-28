//! Bounded, zero-`unsafe` OASIS ebMS 3.0 / EU eDelivery AS4 (1.15 & 2.0) messaging,
//! bomb-safe GZip compression, `multipart/related` framing, detached XML Encryption 1.1 AEAD
//! payloads, and NRR receipt builder/validator ported from `CoreXml.As4`.

#![forbid(unsafe_code)]

pub mod constants;
pub mod error;
pub mod gzip;
pub mod header;
pub mod mime;
pub mod models;
pub mod processor;
pub mod receipt;

pub use constants::{
    APPLICATION_GZIP, COMPRESSION_TYPE_PROP, DEFAULT_MPC, DEFAULT_ROLE, EBBP_SIGNALS20_NS,
    EBMS3_NS, MIME_TYPE_PROP, SOAP12_NS, SWA11_ATTACHMENT_CONTENT_ONLY, TEST_ACTION, TEST_SERVICE,
    WSSE_NS, WSU_NS, XMLDSIG_NS, XMLENC_NS, XMLENC11_NS,
};
pub use error::{As4Error, As4FailureKind};
pub use gzip::{gzip_compress, gzip_decompress};
pub use header::{parse_ebms3_soap_envelope, write_ebms3_soap_envelope};
pub use mime::{As4MimePackage, As4MimePart, format_mime_package, parse_mime_package};
pub use models::{
    As4Limits, As4PMode, As4ProfileVersion, As4ReplayCache, EbMs3AgreementRef,
    EbMs3CollaborationInfo, EbMs3Error, EbMs3MessageInfo, EbMs3Messaging,
    EbMs3NonRepudiationReference, EbMs3PartInfo, EbMs3Party, EbMs3PartyId, EbMs3PartyInfo,
    EbMs3Property, EbMs3PullRequest, EbMs3Receipt, EbMs3Service, EbMs3SignalMessage,
    EbMs3UserMessage, InMemoryAs4ReplayCache,
};
pub use processor::{
    As4OutboundAttachment, As4SecurityProfile, ValidatedAs4Attachment, ValidatedAs4UserMessage,
    protect_user_message, validate_user_message,
};
pub use receipt::{build_nrr_receipt_from_verified, validate_nrr_receipt};
