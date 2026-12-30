//! Streaming inbound/outbound MTOM/XOP framing and encrypted attachment spooling.
//!
//! This crate sits inside `corexml-http`: it extracts binary
//! XOP attachments straight to an [`AttachmentStore`] (computing SHA-256 and SHA-1
//! incrementally via `aws-lc-rs`) before the bounded root SOAP 1.2 envelope enters
//! XML DOM parsing.
//!
//! > **Disclaimer:** Independent open-source implementation of public IHE, HL7, and TEFCA QTF v2.1 technical specifications. Not affiliated with, endorsed by, or designated by HHS, ASTP/ONC, or The Sequoia Project (RCE); use does not confer QHIN designation.

mod content_type;
mod encoder;
mod error;
mod layer;
mod message;
mod parser;
mod quotas;
mod store;

pub use content_type::{
    ContentType, InboundMediaType, build_mtom_content_type, format_content_id_header,
    format_xop_cid_href, generate_boundary, normalize_content_id, parse_content_type,
    parse_inbound_media_type, parse_xop_cid_href, validate_boundary,
};
pub use encoder::{DEFAULT_STREAM_CHUNK_SIZE, MtomBody, OutboundPart, OutboundPartSource};
pub use error::{MtomError, QuotaKind};
pub use layer::{MtomFramingLayer, MtomFramingService};
pub use message::{AttachmentHandle, FramedSoapMessage};
pub use parser::parse_mtom_body;
pub use quotas::MtomQuotas;
pub use store::{
    AttachmentSink, AttachmentSource, AttachmentStore, BoxFuture, CreatedSink,
    EncryptedTempFileStore, InMemoryAttachmentStore, StagingSweepReport,
    sweep_expired_staging_blobs,
};
