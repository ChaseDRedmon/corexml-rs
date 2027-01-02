//! Parsed inbound SOAP message and spooled attachment handle types.

use bytes::Bytes;

use super::content_type::{normalize_content_id, parse_xop_cid_href};
use super::error::MtomError;

/// Metadata handle for a binary attachment streamed into an [`AttachmentStore`](super::AttachmentStore).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentHandle {
    /// Normalized `Content-ID` (without enclosing `<...>` or `cid:` prefix, percent-decoded).
    pub content_id: String,
    /// Part `Content-Type` header value.
    pub content_type: String,
    /// Exact decoded byte length of the attachment payload.
    pub byte_len: u64,
    /// Incremental SHA-256 digest computed while streaming the part.
    pub sha256: [u8; 32],
    /// Incremental SHA-1 digest computed while streaming the part.
    pub sha1: [u8; 20],
    /// Opaque key used to open or delete the payload from the [`AttachmentStore`](super::AttachmentStore).
    pub storage_key: String,
}

/// Inbound SOAP 1.2 message after MTOM/XOP framing has been stripped and attachments spooled.
///
/// # Memory Residency Note
///
/// `root_xml` uses reference-counted [`Bytes`] so Layer 3–5 Tower services can share the
/// bounded root envelope without redundant copies. Unlike [`corexml_core::ScrubbedBuf`],
/// [`Bytes`] does not zero its backing heap slab on drop; regulated PHI/HIPAA deployments
/// should pair `corexml-http` with a zero-on-free `#[global_allocator]` at the binary host layer.
#[derive(Debug, Clone)]
pub struct FramedSoapMessage {
    /// Bounded root SOAP XML envelope bytes (still containing any `<xop:Include/>` elements).
    pub root_xml: Bytes,
    /// Binary attachments streamed out of the `multipart/related` package.
    pub attachments: Vec<AttachmentHandle>,
    /// Inbound HTTP `Content-Type` header value.
    pub content_type: String,
}

impl FramedSoapMessage {
    /// Looks up an attachment by an already-normalized `Content-ID`.
    #[must_use]
    pub fn find_attachment(&self, normalized_cid: &str) -> Option<&AttachmentHandle> {
        self.attachments
            .iter()
            .find(|a| a.content_id == normalized_cid)
    }

    /// Normalizes `content_id` via [`normalize_content_id`] and returns the matching attachment, if any.
    pub fn resolve_cid(&self, content_id: &str) -> Result<Option<&AttachmentHandle>, MtomError> {
        let normalized = normalize_content_id(content_id)?;
        Ok(self.find_attachment(&normalized))
    }

    /// Resolves an `<xop:Include href="cid:..."/>` attribute value against [`Self::attachments`].
    pub fn resolve_xop_href(&self, href: &str) -> Result<&AttachmentHandle, MtomError> {
        let cid = parse_xop_cid_href(href)?;
        self.find_attachment(&cid)
            .ok_or(MtomError::AttachmentNotFound(cid))
    }
}
