//! Streaming outbound MTOM/XOP `http_body::Body` encoder.

use std::collections::{HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderValue;
use http_body::{Body, Frame};
use tokio::io::ReadBuf;
use zeroize::{Zeroize as _, Zeroizing};

use super::content_type::{
    SOAP_XML_ESSENCE, XOP_XML_ESSENCE, build_mtom_content_type, format_content_id_header,
    normalize_content_id, parse_content_type, validate_boundary,
};
use super::error::MtomError;
use super::message::FramedSoapMessage;
use super::store::{AttachmentSource, AttachmentStore, BoxFuture};

/// Default fixed chunk size (64 KiB) used when streaming attachment payloads outbound.
pub const DEFAULT_STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Payload source for an outbound MTOM attachment part.
pub enum OutboundPartSource {
    /// Already-opened streaming reader.
    Direct(Box<dyn AttachmentSource>),
    /// Store-backed attachment opened lazily so at most one file descriptor is open at a time.
    Stored {
        /// Store holding the finalized attachment.
        store: Arc<dyn AttachmentStore>,
        /// Opaque key returned by [`AttachmentStore::create_sink`].
        storage_key: String,
    },
}

impl std::fmt::Debug for OutboundPartSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(_) => f.write_str("Direct(<AttachmentSource>)"),
            Self::Stored { storage_key, .. } => f
                .debug_struct("Stored")
                .field("storage_key", storage_key)
                .finish(),
        }
    }
}

/// One binary attachment part to be streamed inside an [`MtomBody`].
#[derive(Debug)]
pub struct OutboundPart {
    /// Normalized `Content-ID` (or raw value normalized on construction).
    pub content_id: String,
    /// MIME `Content-Type` header value for the part.
    pub content_type: String,
    /// Streaming payload source.
    pub source: OutboundPartSource,
}

enum EncodeState {
    Part1Header,
    RootXml,
    NextAttachment,
    OpeningAttachment(BoxFuture<'static, Result<Box<dyn AttachmentSource>, MtomError>>),
    ReadingAttachment(Box<dyn AttachmentSource>),
    Done,
}

/// Streaming outbound `multipart/related` (`application/xop+xml`) HTTP body.
///
/// Emits Part 1 (the SOAP 1.2 root envelope) followed by each binary attachment read
/// incrementally in fixed 64 KiB chunks (configurable via [`Self::with_chunk_size`]).
pub struct MtomBody {
    boundary: String,
    root_cid_header: String,
    root_xml: Option<Bytes>,
    parts: VecDeque<OutboundPart>,
    chunk_buf: Zeroizing<Vec<u8>>,
    state: EncodeState,
}

impl std::fmt::Debug for MtomBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtomBody")
            .field("boundary", &self.boundary)
            .field("root_cid_header", &self.root_cid_header)
            .field("remaining_parts", &self.parts.len())
            .field("chunk_size", &self.chunk_buf.len())
            .field("done", &matches!(self.state, EncodeState::Done))
            .finish()
    }
}

impl MtomBody {
    /// Constructs a new streaming MTOM/XOP body using [`DEFAULT_STREAM_CHUNK_SIZE`] (64 KiB).
    ///
    /// Validates the boundary, root `Content-ID`, and every attachment's `Content-ID` and
    /// `Content-Type` to prevent CRLF header injection or duplicate CIDs.
    pub fn new(
        boundary: impl Into<String>,
        root_cid: &str,
        root_xml: Bytes,
        parts: Vec<OutboundPart>,
    ) -> Result<Self, MtomError> {
        let boundary = boundary.into();
        validate_boundary(&boundary)?;

        let normalized_root_cid = normalize_content_id(root_cid)?;
        let root_cid_header = format_content_id_header(&normalized_root_cid)?;

        let mut seen = HashSet::new();
        seen.insert(normalized_root_cid);

        let mut validated_parts = VecDeque::with_capacity(parts.len());
        for part in parts {
            let cid = normalize_content_id(&part.content_id)?;
            if !seen.insert(cid.clone()) {
                return Err(MtomError::DuplicateContentId(cid));
            }
            if part
                .content_type
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err(MtomError::InvalidHeader(
                    "attachment Content-Type contains control characters".to_owned(),
                ));
            }
            parse_content_type(&part.content_type)?;
            validated_parts.push_back(OutboundPart {
                content_id: cid,
                content_type: part.content_type,
                source: part.source,
            });
        }

        Ok(Self {
            boundary,
            root_cid_header,
            root_xml: Some(root_xml),
            parts: validated_parts,
            chunk_buf: Zeroizing::new(vec![0u8; DEFAULT_STREAM_CHUNK_SIZE]),
            state: EncodeState::Part1Header,
        })
    }

    /// Builds an outbound [`MtomBody`] from a [`FramedSoapMessage`] and its backing store.
    pub fn from_framed_message(
        boundary: impl Into<String>,
        root_cid: &str,
        message: &FramedSoapMessage,
        store: Arc<dyn AttachmentStore>,
    ) -> Result<Self, MtomError> {
        let parts = message
            .attachments
            .iter()
            .map(|handle| OutboundPart {
                content_id: handle.content_id.clone(),
                content_type: handle.content_type.clone(),
                source: OutboundPartSource::Stored {
                    store: Arc::clone(&store),
                    storage_key: handle.storage_key.clone(),
                },
            })
            .collect();
        Self::new(boundary, root_cid, message.root_xml.clone(), parts)
    }

    /// Overrides the fixed read chunk size (minimum 1 byte).
    #[must_use]
    pub fn with_chunk_size(mut self, chunk_size: usize) -> Self {
        let size = chunk_size.max(1);
        self.chunk_buf = Zeroizing::new(vec![0u8; size]);
        self
    }

    /// Returns the MIME boundary used by this body.
    #[must_use]
    pub fn boundary(&self) -> &str {
        &self.boundary
    }

    /// Builds the matching HTTP `Content-Type` header value for this body.
    pub fn content_type_header(&self, soap_action: Option<&str>) -> Result<HeaderValue, MtomError> {
        build_mtom_content_type(&self.boundary, &self.root_cid_header, soap_action)
    }
}

impl Body for MtomBody {
    type Data = Bytes;
    type Error = MtomError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();

        loop {
            match &mut this.state {
                EncodeState::Part1Header => {
                    let header = format!(
                        "--{}\r\n\
                         Content-Type: {XOP_XML_ESSENCE}; charset=utf-8; type=\"{SOAP_XML_ESSENCE}\"\r\n\
                         Content-Transfer-Encoding: binary\r\n\
                         Content-ID: {}\r\n\
                         \r\n",
                        this.boundary, this.root_cid_header,
                    );
                    this.state = EncodeState::RootXml;
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(header)))));
                }
                EncodeState::RootXml => {
                    let xml = this.root_xml.take().unwrap_or_default();
                    this.state = EncodeState::NextAttachment;
                    if !xml.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(xml))));
                    }
                }
                EncodeState::NextAttachment => {
                    let Some(part) = this.parts.pop_front() else {
                        let closing = format!("\r\n--{}--\r\n", this.boundary);
                        this.state = EncodeState::Done;
                        return Poll::Ready(Some(Ok(Frame::data(Bytes::from(closing)))));
                    };

                    let header = format!(
                        "\r\n--{}\r\n\
                         Content-Type: {}\r\n\
                         Content-Transfer-Encoding: binary\r\n\
                         Content-ID: <{}>\r\n\
                         \r\n",
                        this.boundary, part.content_type, part.content_id,
                    );

                    this.state = match part.source {
                        OutboundPartSource::Direct(src) => EncodeState::ReadingAttachment(src),
                        OutboundPartSource::Stored { store, storage_key } => {
                            EncodeState::OpeningAttachment(Box::pin(async move {
                                store.open_source(&storage_key).await
                            }))
                        }
                    };

                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(header)))));
                }
                EncodeState::OpeningAttachment(fut) => match fut.as_mut().poll(cx) {
                    Poll::Ready(Ok(src)) => {
                        this.state = EncodeState::ReadingAttachment(src);
                    }
                    Poll::Ready(Err(err)) => {
                        this.state = EncodeState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                EncodeState::ReadingAttachment(src) => {
                    let mut read_buf = ReadBuf::new(&mut this.chunk_buf);
                    match Pin::new(src.as_mut()).poll_read(cx, &mut read_buf) {
                        Poll::Ready(Ok(())) => {
                            let filled = read_buf.filled();
                            let filled_len = filled.len();
                            if filled_len == 0 {
                                this.state = EncodeState::NextAttachment;
                                continue;
                            }
                            let frame = Bytes::copy_from_slice(filled);
                            if let Some(written) = this.chunk_buf.get_mut(..filled_len) {
                                written.zeroize();
                            }
                            return Poll::Ready(Some(Ok(Frame::data(frame))));
                        }
                        Poll::Ready(Err(err)) => {
                            this.chunk_buf.zeroize();
                            this.state = EncodeState::Done;
                            return Poll::Ready(Some(Err(MtomError::Io(err))));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                EncodeState::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, EncodeState::Done)
    }
}
