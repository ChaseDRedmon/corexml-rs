//! Streaming inbound/outbound MTOM/XOP framing, `<xop:Include>` helpers, and encrypted
//! attachment spooling.
//!
//! Extracts binary XOP attachments straight to an [`AttachmentStore`] (computing SHA-256 and
//! SHA-1 incrementally via `aws-lc-rs`) before the bounded root SOAP 1.2 envelope enters XML
//! parsing.

mod content_type;
mod encoder;
mod error;
mod layer;
mod message;
mod parser;
mod quotas;
mod store;
mod xop;

pub use content_type::{
    ContentType, InboundMediaType, build_mtom_content_type, format_content_id_header,
    format_xop_cid_href, generate_boundary, normalize_content_id, parse_content_type,
    parse_inbound_media_type, parse_xop_cid_href, validate_boundary,
};
pub use encoder::{DEFAULT_STREAM_CHUNK_SIZE, MtomBody, OutboundPart, OutboundPartSource};
pub use error::{MtomError, QuotaKind};
pub use layer::{MtomErrorFormat, MtomFramingLayer, MtomFramingService};
pub use message::{AttachmentHandle, FramedSoapMessage};
pub use parser::parse_mtom_body;
pub use quotas::MtomQuotas;
pub use store::{
    AttachmentSink, AttachmentSource, AttachmentStore, BoxFuture, CreatedSink,
    EncryptedTempFileStore, InMemoryAttachmentStore, StagingSweepReport,
    sweep_expired_staging_blobs,
};
pub use xop::{XOP_NS_URI, extract_xop_base64_elements, inline_xop_includes};
