//! Bounded `http_body` collectors, zero-on-drop `ScrubbedBody` streaming adapter, and typed
//! `http::Request` / `http::Response` XML builders.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf as _, Bytes};
use corexml_core::ScrubbedBuf;
use corexml_serialization::{
    XmlDeserialize, XmlSerialize, XmlSerializerOptions, from_xml_bytes, to_xml_bytes,
};
#[cfg(feature = "serde")]
use corexml_serialization::{serde_from_xml_bytes, serde_to_xml_bytes};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt as _;
#[cfg(feature = "serde")]
use serde::Serialize;
#[cfg(feature = "serde")]
use serde::de::DeserializeOwned;

use crate::error::{HttpXmlError, HttpXmlFailureKind};
use crate::media_type::{
    OutputXmlCharset, decode_http_xml_bytes, encode_http_xml_bytes, is_xml_parsed, parse_media_type,
};

const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Configuration governing HTTP XML parsing, serialization, and byte bounds.
#[derive(Debug, Clone)]
pub struct HttpXmlOptions {
    /// Maximum raw request/response body size in bytes (default 16 MiB).
    pub max_body_bytes: usize,
    /// Permit `us-ascii`, `iso-8859-1`/`latin1`, and `windows-1252`/`cp1252` on inbound reads.
    pub allow_legacy_single_byte_charsets: bool,
    /// Underlying `corexml-serialization` options (`allow_dtd` is always `false`).
    pub serializer_options: XmlSerializerOptions,
    /// Outgoing HTTP character encoding (default UTF-8 without BOM).
    pub output_charset: OutputXmlCharset,
    /// Outgoing media type essence (default `"application/xml"`).
    pub media_type: String,
}

impl Default for HttpXmlOptions {
    fn default() -> Self {
        Self {
            max_body_bytes: 16 * 1024 * 1024,
            allow_legacy_single_byte_charsets: false,
            serializer_options: XmlSerializerOptions::default(),
            output_charset: OutputXmlCharset::Utf8,
            media_type: "application/xml".to_owned(),
        }
    }
}

impl HttpXmlOptions {
    /// Returns the formatted `Content-Type` header value including `charset=...`.
    #[must_use]
    pub fn content_type_header(&self) -> String {
        format!(
            "{}; charset={}",
            self.media_type,
            self.output_charset.as_http_charset()
        )
    }
}

/// Chunked `http_body::Body` emitting a [`ScrubbedBuf`] in 16 KiB frames and zeroing memory on drop.
#[derive(Debug)]
pub struct ScrubbedBody {
    buf: ScrubbedBuf,
    offset: usize,
}

impl ScrubbedBody {
    /// Wraps a [`ScrubbedBuf`] as a streaming `http_body::Body`.
    #[must_use]
    pub const fn new(buf: ScrubbedBuf) -> Self {
        Self { buf, offset: 0 }
    }
}

impl Body for ScrubbedBody {
    type Data = Bytes;
    type Error = HttpXmlError;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.offset >= this.buf.len() {
            return Poll::Ready(None);
        }
        let end = this
            .offset
            .saturating_add(STREAM_CHUNK_BYTES)
            .min(this.buf.len());
        let slice = this.buf.as_slice().get(this.offset..end).unwrap_or(&[]);
        this.offset = end;
        Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(slice)))))
    }

    fn is_end_stream(&self) -> bool {
        self.offset >= self.buf.len()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.buf.len().saturating_sub(self.offset) as u64)
    }
}

/// Streams an [`http_body::Body`] incrementally into a [`ScrubbedBuf`], failing closed as soon
/// as `size_hint().lower()` or cumulative received bytes exceed `max_bytes`.
pub async fn collect_bounded_body<B>(
    mut body: B,
    max_bytes: usize,
) -> Result<ScrubbedBuf, HttpXmlError>
where
    B: Body + Unpin,
{
    let declared_lower = body.size_hint().lower();
    if declared_lower > max_bytes as u64 {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_BODY",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(max_bytes.min(16 * 1024));
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| {
            HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_BODY_READ")
        })?;
        if let Ok(mut chunk) = frame.into_data() {
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                if out.len().saturating_add(slice.len()) > max_bytes {
                    return Err(HttpXmlError::new(
                        HttpXmlFailureKind::LimitExceeded,
                        "CXML_HTTP_LIMIT_BODY",
                    ));
                }
                out.extend_from_slice(slice);
                let n = slice.len();
                chunk.advance(n);
            }
        }
    }
    if (out.len() as u64) < declared_lower {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::TransportFailed,
            "CXML_HTTP_TRUNCATED_BODY",
        ));
    }
    Ok(out)
}

/// Reads and strictly decodes an HTTP XML body into UTF-8 inside a [`ScrubbedBuf`].
pub async fn read_raw_xml_from_body<B>(
    content_type: &str,
    body: B,
    options: &HttpXmlOptions,
) -> Result<ScrubbedBuf, HttpXmlError>
where
    B: Body + Unpin,
{
    let parsed = parse_media_type(content_type)?;
    if !is_xml_parsed(&parsed) {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::UnsupportedMediaType,
            "CXML_HTTP_NOT_XML",
        ));
    }
    let raw = collect_bounded_body(body, options.max_body_bytes).await?;
    decode_http_xml_bytes(
        raw.as_slice(),
        parsed.charset.as_deref(),
        options.max_body_bytes,
        options.allow_legacy_single_byte_charsets,
    )
}

/// Reads, validates, and deserializes a `corexml-serialization` [`XmlDeserialize`] type from `body`.
pub async fn read_xml_from_body<T, B>(
    content_type: &str,
    body: B,
    options: &HttpXmlOptions,
) -> Result<T, HttpXmlError>
where
    T: XmlDeserialize,
    B: Body + Unpin,
{
    let utf8 = read_raw_xml_from_body(content_type, body, options).await?;
    from_xml_bytes::<T>(utf8.as_slice(), &options.serializer_options).map_err(HttpXmlError::from)
}

/// Reads, validates, and deserializes a `serde` [`DeserializeOwned`] type from `body`.
#[cfg(feature = "serde")]
pub async fn read_serde_xml_from_body<T, B>(
    content_type: &str,
    body: B,
    options: &HttpXmlOptions,
) -> Result<T, HttpXmlError>
where
    T: DeserializeOwned,
    B: Body + Unpin,
{
    let utf8 = read_raw_xml_from_body(content_type, body, options).await?;
    serde_from_xml_bytes::<T>(utf8.as_slice(), &options.serializer_options)
        .map_err(HttpXmlError::from)
}

/// Builds an `http::Request<ScrubbedBody>` serializing `value` via [`XmlSerialize`].
pub fn build_xml_http_request<T: XmlSerialize>(
    method: http::Method,
    uri: &str,
    value: &T,
    options: &HttpXmlOptions,
) -> Result<Request<ScrubbedBody>, HttpXmlError> {
    let utf8 = to_xml_bytes(value, &options.serializer_options)?;
    let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
    build_request_with_body(method, uri, encoded, &options.content_type_header())
}

/// Builds an `http::Response<ScrubbedBody>` serializing `value` via [`XmlSerialize`].
pub fn build_xml_http_response<T: XmlSerialize>(
    status: StatusCode,
    value: &T,
    options: &HttpXmlOptions,
) -> Result<Response<ScrubbedBody>, HttpXmlError> {
    let utf8 = to_xml_bytes(value, &options.serializer_options)?;
    let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
    build_response_with_body(status, encoded, &options.content_type_header())
}

/// Builds an `http::Request<ScrubbedBody>` serializing `value` via `serde::Serialize`.
#[cfg(feature = "serde")]
pub fn build_serde_xml_http_request<T: Serialize>(
    method: http::Method,
    uri: &str,
    value: &T,
    options: &HttpXmlOptions,
) -> Result<Request<ScrubbedBody>, HttpXmlError> {
    let utf8 = serde_to_xml_bytes(value, &options.serializer_options)?;
    let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
    build_request_with_body(method, uri, encoded, &options.content_type_header())
}

/// Builds an `http::Response<ScrubbedBody>` serializing `value` via `serde::Serialize`.
#[cfg(feature = "serde")]
pub fn build_serde_xml_http_response<T: Serialize>(
    status: StatusCode,
    value: &T,
    options: &HttpXmlOptions,
) -> Result<Response<ScrubbedBody>, HttpXmlError> {
    let utf8 = serde_to_xml_bytes(value, &options.serializer_options)?;
    let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
    build_response_with_body(status, encoded, &options.content_type_header())
}

fn build_request_with_body(
    method: http::Method,
    uri: &str,
    body: ScrubbedBuf,
    content_type: &str,
) -> Result<Request<ScrubbedBody>, HttpXmlError> {
    let ct = HeaderValue::from_str(content_type)
        .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::InvalidMediaType, "CXML_HTTP_BAD_CT"))?;
    Request::builder()
        .method(method)
        .uri(uri)
        .header(CONTENT_TYPE, ct)
        .body(ScrubbedBody::new(body))
        .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::InvalidMediaType, "CXML_HTTP_REQ_BUILD"))
}

fn build_response_with_body(
    status: StatusCode,
    body: ScrubbedBuf,
    content_type: &str,
) -> Result<Response<ScrubbedBody>, HttpXmlError> {
    let ct = HeaderValue::from_str(content_type)
        .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::InvalidMediaType, "CXML_HTTP_BAD_CT"))?;
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ct)
        .body(ScrubbedBody::new(body))
        .map_err(|_| {
            HttpXmlError::new(HttpXmlFailureKind::InvalidMediaType, "CXML_HTTP_RESP_BUILD")
        })
}
