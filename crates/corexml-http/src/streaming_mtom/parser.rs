//! Streaming inbound `application/soap+xml` and `multipart/related` (MTOM/XOP) parser.

use std::collections::HashSet;
use std::ops::Deref;
use std::pin::Pin;

use aws_lc_rs::digest;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::{Buf, Bytes, BytesMut};
use corexml_core::ScrubbedBuf;
use http_body::Body;
use memchr::{memchr, memmem};
use tokio::io::AsyncWriteExt;
use zeroize::Zeroize;

use super::content_type::{
    DEFAULT_ATTACHMENT_CONTENT_TYPE, InboundMediaType, SOAP_XML_ESSENCE, XOP_XML_ESSENCE,
    is_mime_token, normalize_content_id, parse_content_type, parse_inbound_media_type,
};
use super::error::{MtomError, QuotaKind};
use super::message::{AttachmentHandle, FramedSoapMessage};
use super::quotas::MtomQuotas;
use super::store::{AttachmentSink, AttachmentStore};

/// Maximum slice fed into the internal scanner per iteration to keep buffer memory bounded.
const FEED_SLICE_LEN: usize = 64 * 1024;
/// Maximum RFC 2046 transport padding LWSP accepted after a boundary token.
const MAX_TRANSPORT_PADDING: usize = 1024;

/// Incrementally parses an inbound HTTP body as plain SOAP 1.2 or MTOM/XOP `multipart/related`.
///
/// Binary attachment parts are streamed straight into `store` while computing SHA-256 and SHA-1
/// incrementally via `aws-lc-rs`. On any error or quota breach, all partial attachments created
/// for this message are deleted from `store` before returning `Err`.
pub async fn parse_mtom_body<B, S>(
    content_type_header: &str,
    body: B,
    store: &S,
    quotas: &MtomQuotas,
) -> Result<FramedSoapMessage, MtomError>
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: std::fmt::Display,
    S: AttachmentStore + ?Sized,
{
    let media = parse_inbound_media_type(content_type_header)?;
    match media {
        InboundMediaType::SoapXml { .. } => {
            parse_plain_soap(content_type_header, body, quotas).await
        }
        InboundMediaType::MultipartRelated {
            boundary, start, ..
        } => {
            let mut parser = MultipartParser::new(
                content_type_header.to_owned(),
                boundary,
                start,
                store,
                *quotas,
            );
            let result = parser.run(body).await;
            if result.is_err() {
                parser.cleanup_on_error().await;
            }
            result
        }
    }
}

async fn parse_plain_soap<B>(
    content_type: &str,
    mut body: B,
    quotas: &MtomQuotas,
) -> Result<FramedSoapMessage, MtomError>
where
    B: Body + Unpin,
    B::Data: Buf,
    B::Error: std::fmt::Display,
{
    let mut root_xml = ScrubbedBuf::with_capacity(quotas.max_root_xml_bytes.min(16 * 1024));
    let mut total_bytes: u64 = 0;

    while let Some(frame_res) = poll_next_frame(&mut body).await {
        let frame = frame_res
            .map_err(|_| MtomError::Body("failed to read inbound HTTP body stream".to_owned()))?;
        let Ok(mut chunk) = frame.into_data() else {
            continue;
        };
        let remaining = chunk.remaining();
        total_bytes = check_total_quota(total_bytes, remaining, quotas.max_total_bytes)?;

        let new_root_len =
            root_xml
                .len()
                .checked_add(remaining)
                .ok_or_else(|| MtomError::QuotaExceeded {
                    kind: QuotaKind::RootXmlBytes,
                    limit: u64::try_from(quotas.max_root_xml_bytes).unwrap_or(u64::MAX),
                    actual: u64::MAX,
                })?;
        if new_root_len > quotas.max_root_xml_bytes {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::RootXmlBytes,
                limit: u64::try_from(quotas.max_root_xml_bytes).unwrap_or(u64::MAX),
                actual: u64::try_from(new_root_len).unwrap_or(u64::MAX),
            });
        }

        while chunk.has_remaining() {
            let slice = chunk.chunk();
            let take = slice.len();
            root_xml.extend_from_slice(slice);
            chunk.advance(take);
        }
    }

    let root_bytes = Bytes::copy_from_slice(root_xml.as_slice());
    drop(root_xml);

    Ok(FramedSoapMessage {
        root_xml: root_bytes,
        attachments: Vec::new(),
        content_type: content_type.to_owned(),
    })
}

async fn poll_next_frame<B>(body: &mut B) -> Option<Result<http_body::Frame<B::Data>, B::Error>>
where
    B: Body + Unpin,
{
    std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await
}

fn check_total_quota(current: u64, added: usize, limit: u64) -> Result<u64, MtomError> {
    let added_u64 = u64::try_from(added).unwrap_or(u64::MAX);
    let actual = current.saturating_add(added_u64);
    if current
        .checked_add(added_u64)
        .is_none_or(|total| total > limit)
    {
        return Err(MtomError::QuotaExceeded {
            kind: QuotaKind::TotalBytes,
            limit,
            actual,
        });
    }
    Ok(actual)
}

enum ParseState {
    Preamble { at_start: bool },
    Headers { headers: PartHeaders },
    RootBody,
    AttachmentBody,
    Epilogue,
}

#[derive(Default)]
struct PartHeaders {
    raw_headers: Vec<(String, String)>,
    last_raw_len: usize,
}

impl PartHeaders {
    fn push_line(&mut self, line: &str, quotas: &MtomQuotas) -> Result<(), MtomError> {
        if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(MtomError::InvalidHeader(
                "control character in MIME part header".to_owned(),
            ));
        }

        // RFC 5322 / RFC 2045 obs-fold continuation line.
        if line.starts_with(' ') || line.starts_with('\t') {
            let Some((_, prev_val)) = self.raw_headers.last_mut() else {
                return Err(MtomError::InvalidHeader(
                    "unexpected leading whitespace on first part header".to_owned(),
                ));
            };
            let cont = line.trim_matches([' ', '\t']);
            let new_line_len = self
                .last_raw_len
                .saturating_add(1)
                .saturating_add(cont.len());
            if new_line_len > quotas.max_header_line_bytes {
                return Err(MtomError::QuotaExceeded {
                    kind: QuotaKind::HeaderLineBytes,
                    limit: u64::try_from(quotas.max_header_line_bytes).unwrap_or(u64::MAX),
                    actual: u64::try_from(new_line_len).unwrap_or(u64::MAX),
                });
            }
            if !cont.is_empty() {
                prev_val.push(' ');
                prev_val.push_str(cont);
            }
            self.last_raw_len = new_line_len;
            return Ok(());
        }

        if self.raw_headers.len() >= quotas.max_headers_per_part {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::HeadersPerPart,
                limit: u64::try_from(quotas.max_headers_per_part).unwrap_or(u64::MAX),
                actual: u64::try_from(self.raw_headers.len().saturating_add(1)).unwrap_or(u64::MAX),
            });
        }

        let Some((name_raw, value_raw)) = line.split_once(':') else {
            return Err(MtomError::InvalidHeader(
                "part header missing ':'".to_owned(),
            ));
        };
        if !is_mime_token(name_raw) {
            return Err(MtomError::InvalidHeader(
                "invalid MIME part header name".to_owned(),
            ));
        }

        let name = name_raw.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "content-type" | "content-id" | "content-transfer-encoding"
        ) && self
            .raw_headers
            .iter()
            .any(|(existing, _)| existing == &name)
        {
            return Err(MtomError::InvalidHeader(
                "duplicate MIME part header".to_owned(),
            ));
        }

        let value = value_raw.trim_matches([' ', '\t']);
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(MtomError::InvalidHeader(
                "control character in MIME part header value".to_owned(),
            ));
        }

        self.raw_headers.push((name, value.to_owned()));
        self.last_raw_len = line.len();
        Ok(())
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct ActiveAttachment {
    storage_key: String,
    content_id: String,
    content_type: String,
    sink: Box<dyn AttachmentSink>,
    byte_len: u64,
    sha256: digest::Context,
    sha1: digest::Context,
}

impl ActiveAttachment {
    async fn write_bytes(&mut self, data: &[u8], max_bytes: u64) -> Result<(), MtomError> {
        if data.is_empty() {
            return Ok(());
        }
        let add = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let new_len = self.byte_len.saturating_add(add);
        if self
            .byte_len
            .checked_add(add)
            .is_none_or(|len| len > max_bytes)
        {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::AttachmentBytes,
                limit: max_bytes,
                actual: new_len,
            });
        }

        self.sha256.update(data);
        self.sha1.update(data);
        self.sink.write_all(data).await?;
        self.byte_len = new_len;
        Ok(())
    }

    async fn finish(mut self) -> Result<AttachmentHandle, MtomError> {
        self.sink.shutdown().await?;
        let sha256_digest = self.sha256.finish();
        let sha1_digest = self.sha1.finish();

        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(sha256_digest.as_ref());
        let mut sha1 = [0u8; 20];
        sha1.copy_from_slice(sha1_digest.as_ref());

        Ok(AttachmentHandle {
            content_id: self.content_id,
            content_type: self.content_type,
            byte_len: self.byte_len,
            sha256,
            sha1,
            storage_key: self.storage_key,
        })
    }
}

enum DelimMatch {
    NeedMore,
    FalseMatch,
    NextPart(usize),
    Closing(usize),
}

struct ScrubbedChunk(BytesMut);

impl Deref for ScrubbedChunk {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl AsRef<[u8]> for ScrubbedChunk {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl Drop for ScrubbedChunk {
    fn drop(&mut self) {
        self.0.as_mut().zeroize();
    }
}

/// Incremental zero-`unsafe` RFC 2045 Base64 decoder using `ScrubbedBuf` for streaming
/// `Content-Transfer-Encoding: base64` MIME parts.
struct StreamingBase64Decoder {
    pending: ScrubbedBuf,
    seen_padding: bool,
}

impl StreamingBase64Decoder {
    fn new() -> Self {
        Self {
            pending: ScrubbedBuf::with_capacity(4),
            seen_padding: false,
        }
    }

    fn decode_chunk(&mut self, input: &[u8]) -> Result<ScrubbedBuf, MtomError> {
        if self.seen_padding {
            if input
                .iter()
                .any(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            {
                return Err(MtomError::MalformedMime(
                    "unexpected base64 data after padding".to_owned(),
                ));
            }
            return Ok(ScrubbedBuf::new());
        }

        let mut clean = ScrubbedBuf::with_capacity(self.pending.len().saturating_add(input.len()));
        clean.extend_from_slice(self.pending.as_slice());
        self.pending.scrub_clear();

        for &b in input {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                continue;
            }
            clean.push(b);
        }

        let rem = clean.len() % 4;
        let decodable_len = clean.len().saturating_sub(rem);
        if rem > 0
            && let Some(tail) = clean.as_slice().get(decodable_len..)
        {
            self.pending.extend_from_slice(tail);
        }

        if decodable_len == 0 {
            return Ok(ScrubbedBuf::new());
        }

        let slice = clean.as_slice().get(..decodable_len).unwrap_or(&[]);
        let mut decoded_vec = Vec::with_capacity((decodable_len / 4).saturating_mul(3));
        if BASE64_STD.decode_vec(slice, &mut decoded_vec).is_err() {
            decoded_vec.zeroize();
            return Err(MtomError::MalformedMime(
                "invalid base64 data in MIME part body".to_owned(),
            ));
        }
        if slice.last() == Some(&b'=') {
            self.seen_padding = true;
            if !self.pending.is_empty() {
                self.pending.scrub_clear();
                decoded_vec.zeroize();
                return Err(MtomError::MalformedMime(
                    "unexpected base64 data after padding".to_owned(),
                ));
            }
        }
        Ok(ScrubbedBuf::from_vec(decoded_vec))
    }

    fn finish(&mut self) -> Result<(), MtomError> {
        if !self.pending.is_empty() {
            self.pending.scrub_clear();
            return Err(MtomError::MalformedMime(
                "truncated base64 quantum at end of MIME part".to_owned(),
            ));
        }
        Ok(())
    }
}

struct MultipartParser<'s, S: AttachmentStore + ?Sized> {
    content_type: String,
    first_dash: Vec<u8>,
    delim: Vec<u8>,
    delim_finder: memmem::Finder<'static>,
    start_cid: Option<String>,
    store: &'s S,
    quotas: MtomQuotas,
    buf: BytesMut,
    state: ParseState,
    total_bytes: u64,
    parts_seen: usize,
    seen_cids: HashSet<String>,
    root_xml: Option<ScrubbedBuf>,
    attachments: Vec<AttachmentHandle>,
    active_attachment: Option<ActiveAttachment>,
    active_base64: Option<StreamingBase64Decoder>,
    created_keys: Vec<String>,
}

impl<S: AttachmentStore + ?Sized> Drop for MultipartParser<'_, S> {
    fn drop(&mut self) {
        self.buf.as_mut().zeroize();
    }
}

impl<'s, S: AttachmentStore + ?Sized> MultipartParser<'s, S> {
    fn new(
        content_type: String,
        boundary: String,
        start_cid: Option<String>,
        store: &'s S,
        quotas: MtomQuotas,
    ) -> Self {
        let mut first_dash = Vec::with_capacity(2 + boundary.len());
        first_dash.extend_from_slice(b"--");
        first_dash.extend_from_slice(boundary.as_bytes());

        let mut delim = Vec::with_capacity(4 + boundary.len());
        delim.extend_from_slice(b"\r\n--");
        delim.extend_from_slice(boundary.as_bytes());

        let delim_finder = memmem::Finder::new(&delim).into_owned();

        Self {
            content_type,
            first_dash,
            delim,
            delim_finder,
            start_cid,
            store,
            quotas,
            buf: BytesMut::with_capacity(FEED_SLICE_LEN),
            state: ParseState::Preamble { at_start: true },
            total_bytes: 0,
            parts_seen: 0,
            seen_cids: HashSet::new(),
            root_xml: None,
            attachments: Vec::new(),
            active_attachment: None,
            active_base64: None,
            created_keys: Vec::new(),
        }
    }

    fn scrub_advance(&mut self, n: usize) {
        let count = n.min(self.buf.len());
        if let Some(prefix) = self.buf.get_mut(..count) {
            prefix.zeroize();
        }
        self.buf.advance(count);
    }

    fn scrub_split_to(&mut self, n: usize) -> ScrubbedChunk {
        let count = n.min(self.buf.len());
        ScrubbedChunk(self.buf.split_to(count))
    }

    fn scrub_extend_buf(&mut self, head: &[u8]) {
        if head.is_empty() {
            return;
        }
        let needed = self.buf.len().saturating_add(head.len());
        if needed > self.buf.capacity() {
            let new_cap = self
                .buf
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .max(FEED_SLICE_LEN);
            let mut next = BytesMut::with_capacity(new_cap);
            next.extend_from_slice(&self.buf);
            next.extend_from_slice(head);
            let mut old = std::mem::replace(&mut self.buf, next);
            old.as_mut().zeroize();
        } else {
            self.buf.extend_from_slice(head);
        }
    }

    async fn run<B>(&mut self, mut body: B) -> Result<FramedSoapMessage, MtomError>
    where
        B: Body + Unpin,
        B::Data: Buf,
        B::Error: std::fmt::Display,
    {
        while let Some(frame_res) = poll_next_frame(&mut body).await {
            let frame = frame_res.map_err(|_| {
                MtomError::Body("failed to read inbound HTTP body stream".to_owned())
            })?;
            let Ok(mut chunk) = frame.into_data() else {
                continue;
            };
            let chunk_len = chunk.remaining();
            self.total_bytes =
                check_total_quota(self.total_bytes, chunk_len, self.quotas.max_total_bytes)?;

            if matches!(self.state, ParseState::Epilogue) {
                continue;
            }

            while chunk.has_remaining() {
                let slice = chunk.chunk();
                let take = slice.len().min(FEED_SLICE_LEN);
                if let Some(head) = slice.get(..take) {
                    self.scrub_extend_buf(head);
                }
                chunk.advance(take);
                self.drive(false).await?;
                if matches!(self.state, ParseState::Epilogue) {
                    self.buf.as_mut().zeroize();
                    self.buf.clear();
                    break;
                }
            }
        }

        self.drive(true).await?;

        if !matches!(self.state, ParseState::Epilogue) {
            return Err(MtomError::UnexpectedEof(
                "missing closing MIME boundary".to_owned(),
            ));
        }

        let Some(root_xml) = self.root_xml.take() else {
            return Err(MtomError::MissingRootPart);
        };
        let root_bytes = Bytes::copy_from_slice(root_xml.as_slice());
        drop(root_xml);

        Ok(FramedSoapMessage {
            root_xml: root_bytes,
            attachments: std::mem::take(&mut self.attachments),
            content_type: std::mem::take(&mut self.content_type),
        })
    }

    async fn cleanup_on_error(&mut self) {
        self.active_attachment.take();
        for key in self.created_keys.drain(..) {
            let _ = self.store.delete(&key).await;
        }
    }

    async fn drive(&mut self, eof: bool) -> Result<(), MtomError> {
        loop {
            match &mut self.state {
                ParseState::Preamble { at_start } => {
                    let is_start = *at_start;
                    if !self.step_preamble(is_start, eof)? {
                        break;
                    }
                }
                ParseState::Headers { .. } => {
                    if !self.step_headers(eof).await? {
                        break;
                    }
                }
                ParseState::RootBody => {
                    if !self.step_body(true, eof).await? {
                        break;
                    }
                }
                ParseState::AttachmentBody => {
                    if !self.step_body(false, eof).await? {
                        break;
                    }
                }
                ParseState::Epilogue => {
                    self.buf.as_mut().zeroize();
                    self.buf.clear();
                    break;
                }
            }
        }
        Ok(())
    }

    fn step_preamble(&mut self, at_start: bool, eof: bool) -> Result<bool, MtomError> {
        if at_start {
            if self.buf.is_empty() {
                if eof {
                    return Err(MtomError::UnexpectedEof(
                        "empty multipart body missing opening boundary".to_owned(),
                    ));
                }
                return Ok(false);
            }
            if self.buf.len() < self.first_dash.len() {
                if self.first_dash.starts_with(&self.buf) {
                    if eof {
                        return Err(MtomError::UnexpectedEof(
                            "truncated opening MIME boundary".to_owned(),
                        ));
                    }
                    return Ok(false);
                }
                self.state = ParseState::Preamble { at_start: false };
                return Ok(true);
            }
            if self.buf.starts_with(&self.first_dash) {
                match check_delimiter_suffix(
                    &self.buf,
                    self.first_dash.len(),
                    eof,
                    MAX_TRANSPORT_PADDING,
                ) {
                    DelimMatch::NeedMore => {
                        if eof {
                            return Err(MtomError::UnexpectedEof(
                                "truncated opening MIME boundary".to_owned(),
                            ));
                        }
                        return Ok(false);
                    }
                    DelimMatch::NextPart(end) => {
                        self.scrub_advance(end);
                        self.begin_next_part()?;
                        return Ok(true);
                    }
                    DelimMatch::Closing(_) => {
                        return Err(MtomError::MissingRootPart);
                    }
                    DelimMatch::FalseMatch => {
                        self.scrub_advance(1);
                        self.state = ParseState::Preamble { at_start: false };
                        return Ok(true);
                    }
                }
            }
            self.state = ParseState::Preamble { at_start: false };
            return Ok(true);
        }

        let Some(pos) = self.delim_finder.find(&self.buf) else {
            if eof {
                return Err(MtomError::UnexpectedEof(
                    "missing opening MIME boundary".to_owned(),
                ));
            }
            let keep = self.delim.len().saturating_sub(1);
            let discard = self.buf.len().saturating_sub(keep);
            if discard > 0 {
                self.scrub_advance(discard);
            }
            return Ok(false);
        };

        // Discard preamble bytes prior to the candidate delimiter immediately.
        if pos > 0 {
            self.scrub_advance(pos);
        }

        match check_delimiter_suffix(&self.buf, self.delim.len(), eof, MAX_TRANSPORT_PADDING) {
            DelimMatch::NeedMore => {
                if eof {
                    return Err(MtomError::UnexpectedEof(
                        "truncated opening MIME boundary".to_owned(),
                    ));
                }
                Ok(false)
            }
            DelimMatch::NextPart(end) => {
                self.scrub_advance(end);
                self.begin_next_part()?;
                Ok(true)
            }
            DelimMatch::Closing(_) => Err(MtomError::MissingRootPart),
            DelimMatch::FalseMatch => {
                // Safe because `\r`/`\n` cannot appear in boundary, so no overlap is possible.
                self.scrub_advance(self.delim.len());
                Ok(true)
            }
        }
    }

    fn begin_next_part(&mut self) -> Result<(), MtomError> {
        let next = self.parts_seen.saturating_add(1);
        if next > self.quotas.max_parts {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::Parts,
                limit: u64::try_from(self.quotas.max_parts).unwrap_or(u64::MAX),
                actual: u64::try_from(next).unwrap_or(u64::MAX),
            });
        }
        self.parts_seen = next;
        self.state = ParseState::Headers {
            headers: PartHeaders::default(),
        };
        Ok(())
    }

    async fn step_headers(&mut self, eof: bool) -> Result<bool, MtomError> {
        let Some(nl_pos) = memchr(b'\n', &self.buf) else {
            let max_line = self.quotas.max_header_line_bytes;
            let too_long = self.buf.len() > max_line.saturating_add(1)
                || (self.buf.len() == max_line.saturating_add(1)
                    && self.buf.get(max_line) != Some(&b'\r'));
            if too_long {
                return Err(MtomError::QuotaExceeded {
                    kind: QuotaKind::HeaderLineBytes,
                    limit: u64::try_from(max_line).unwrap_or(u64::MAX),
                    actual: u64::try_from(self.buf.len()).unwrap_or(u64::MAX),
                });
            }
            if eof {
                return Err(MtomError::UnexpectedEof(
                    "unterminated MIME part headers".to_owned(),
                ));
            }
            return Ok(false);
        };

        if nl_pos == 0 || self.buf.get(nl_pos - 1) != Some(&b'\r') {
            return Err(MtomError::MalformedMime(
                "MIME part header line missing CRLF terminator".to_owned(),
            ));
        }

        let line_len = nl_pos - 1;
        if line_len > self.quotas.max_header_line_bytes {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::HeaderLineBytes,
                limit: u64::try_from(self.quotas.max_header_line_bytes).unwrap_or(u64::MAX),
                actual: u64::try_from(line_len).unwrap_or(u64::MAX),
            });
        }

        let line_bytes = self.scrub_split_to(nl_pos + 1);
        let line_slice = line_bytes.get(..line_len).unwrap_or_default();

        if line_slice.is_empty() {
            let finished = match std::mem::replace(&mut self.state, ParseState::Epilogue) {
                ParseState::Headers { headers } => headers,
                _ => return Err(MtomError::MalformedMime("invalid header state".to_owned())),
            };
            self.activate_part(finished).await?;
            return Ok(true);
        }

        let line_str = std::str::from_utf8(line_slice)
            .map_err(|_| MtomError::InvalidHeader("non-UTF-8 MIME part header".to_owned()))?;

        if let ParseState::Headers { headers } = &mut self.state {
            headers.push_line(line_str, &self.quotas)?;
        }
        Ok(true)
    }

    async fn activate_part(&mut self, headers: PartHeaders) -> Result<(), MtomError> {
        let mut is_base64 = false;
        if let Some(cte_raw) = headers.get("content-transfer-encoding") {
            let cte = cte_raw.trim_matches([' ', '\t']);
            if cte.eq_ignore_ascii_case("base64") {
                is_base64 = true;
            } else if !cte.eq_ignore_ascii_case("binary")
                && !cte.eq_ignore_ascii_case("8bit")
                && !cte.eq_ignore_ascii_case("7bit")
            {
                return Err(MtomError::ContentTransferEncodingUnsupported(
                    cte.to_owned(),
                ));
            }
        }
        self.active_base64 = is_base64.then(StreamingBase64Decoder::new);

        let normalized_cid = match headers.get("content-id") {
            Some(raw) => Some(normalize_content_id(raw)?),
            None => None,
        };

        if let Some(ref cid) = normalized_cid
            && !self.seen_cids.insert(cid.clone())
        {
            return Err(MtomError::DuplicateContentId(cid.clone()));
        }

        let is_root = match &self.start_cid {
            Some(start) => normalized_cid.as_deref() == Some(start.as_str()),
            None => self.parts_seen == 1,
        };

        if is_root {
            if self.root_xml.is_some() {
                return Err(MtomError::InvalidStartPart(
                    "multiple parts matched root SOAP part".to_owned(),
                ));
            }
            let Some(ct_raw) = headers.get("content-type") else {
                return Err(MtomError::UnsupportedMediaType(
                    "root MIME part missing Content-Type".to_owned(),
                ));
            };
            let ct = parse_content_type(ct_raw)?;
            if !ct.is_essence(XOP_XML_ESSENCE) {
                return Err(MtomError::UnsupportedMediaType(
                    "root MIME part Content-Type is not application/xop+xml".to_owned(),
                ));
            }
            if let Some(inner_type_raw) = ct.param("type") {
                let inner_type = parse_content_type(inner_type_raw)?;
                if !inner_type.is_essence(SOAP_XML_ESSENCE) {
                    return Err(MtomError::UnsupportedMediaType(
                        "root MIME part type is not application/soap+xml".to_owned(),
                    ));
                }
            }
            self.root_xml = Some(ScrubbedBuf::with_capacity(
                self.quotas.max_root_xml_bytes.min(16 * 1024),
            ));
            self.state = ParseState::RootBody;
            return Ok(());
        }

        let Some(content_id) = normalized_cid else {
            return Err(MtomError::InvalidContentId(
                "attachment part missing Content-ID header".to_owned(),
            ));
        };

        let content_type = match headers.get("content-type") {
            Some(ct_raw) => {
                parse_content_type(ct_raw)?;
                ct_raw.to_owned()
            }
            None => DEFAULT_ATTACHMENT_CONTENT_TYPE.to_owned(),
        };

        let (storage_key, sink) = self.store.create_sink(&content_id, &content_type).await?;
        self.created_keys.push(storage_key.clone());

        self.active_attachment = Some(ActiveAttachment {
            storage_key,
            content_id,
            content_type,
            sink,
            byte_len: 0,
            sha256: digest::Context::new(&digest::SHA256),
            sha1: digest::Context::new(&digest::SHA1_FOR_LEGACY_USE_ONLY),
        });
        self.state = ParseState::AttachmentBody;
        Ok(())
    }

    async fn step_body(&mut self, is_root: bool, eof: bool) -> Result<bool, MtomError> {
        let Some(pos) = self.delim_finder.find(&self.buf) else {
            if eof {
                return Err(MtomError::UnexpectedEof(
                    "missing closing MIME boundary in part body".to_owned(),
                ));
            }
            let keep = self.delim.len().saturating_sub(1);
            let flush_len = self.buf.len().saturating_sub(keep);
            if flush_len > 0 {
                let data = self.scrub_split_to(flush_len);
                self.emit_body_bytes(is_root, &data).await?;
            }
            return Ok(false);
        };

        if pos > 0 {
            let data = self.scrub_split_to(pos);
            self.emit_body_bytes(is_root, &data).await?;
        }

        match check_delimiter_suffix(&self.buf, self.delim.len(), eof, MAX_TRANSPORT_PADDING) {
            DelimMatch::NeedMore => {
                if eof {
                    return Err(MtomError::UnexpectedEof(
                        "truncated MIME boundary".to_owned(),
                    ));
                }
                Ok(false)
            }
            DelimMatch::NextPart(end) => {
                self.scrub_advance(end);
                self.finalize_current_part(is_root).await?;
                self.begin_next_part()?;
                Ok(true)
            }
            DelimMatch::Closing(end) => {
                self.scrub_advance(end);
                self.finalize_current_part(is_root).await?;
                self.state = ParseState::Epilogue;
                Ok(true)
            }
            DelimMatch::FalseMatch => {
                // Safe because `\r`/`\n` cannot appear in boundary, so no overlap is possible.
                let data = self.scrub_split_to(self.delim.len());
                self.emit_body_bytes(is_root, &data).await?;
                Ok(true)
            }
        }
    }

    async fn emit_body_bytes(&mut self, is_root: bool, data: &[u8]) -> Result<(), MtomError> {
        if data.is_empty() {
            return Ok(());
        }
        let decoded_holder: Option<ScrubbedBuf> = if let Some(b64) = self.active_base64.as_mut() {
            let decoded = b64.decode_chunk(data)?;
            if decoded.is_empty() {
                return Ok(());
            }
            Some(decoded)
        } else {
            None
        };
        let payload = decoded_holder.as_ref().map_or(data, ScrubbedBuf::as_slice);

        if is_root {
            let Some(root) = self.root_xml.as_mut() else {
                return Err(MtomError::MissingRootPart);
            };
            let new_len =
                root.len()
                    .checked_add(payload.len())
                    .ok_or_else(|| MtomError::QuotaExceeded {
                        kind: QuotaKind::RootXmlBytes,
                        limit: u64::try_from(self.quotas.max_root_xml_bytes).unwrap_or(u64::MAX),
                        actual: u64::MAX,
                    })?;
            if new_len > self.quotas.max_root_xml_bytes {
                return Err(MtomError::QuotaExceeded {
                    kind: QuotaKind::RootXmlBytes,
                    limit: u64::try_from(self.quotas.max_root_xml_bytes).unwrap_or(u64::MAX),
                    actual: u64::try_from(new_len).unwrap_or(u64::MAX),
                });
            }
            root.extend_from_slice(payload);
            return Ok(());
        }

        let Some(active) = self.active_attachment.as_mut() else {
            return Err(MtomError::MalformedMime(
                "missing active attachment sink".to_owned(),
            ));
        };
        active
            .write_bytes(payload, self.quotas.max_attachment_bytes)
            .await
    }

    async fn finalize_current_part(&mut self, is_root: bool) -> Result<(), MtomError> {
        if let Some(mut b64) = self.active_base64.take() {
            b64.finish()?;
        }
        if is_root {
            return Ok(());
        }
        let Some(active) = self.active_attachment.take() else {
            return Err(MtomError::MalformedMime(
                "missing active attachment sink".to_owned(),
            ));
        };
        let handle = active.finish().await?;
        self.attachments.push(handle);
        Ok(())
    }
}

fn check_delimiter_suffix(
    buf: &[u8],
    after_delim: usize,
    eof: bool,
    max_lwsp: usize,
) -> DelimMatch {
    let Some(&first) = buf.get(after_delim) else {
        return DelimMatch::NeedMore;
    };

    if first == b'-' {
        let Some(&second) = buf.get(after_delim + 1) else {
            return if eof {
                DelimMatch::FalseMatch
            } else {
                DelimMatch::NeedMore
            };
        };
        if second != b'-' {
            return DelimMatch::FalseMatch;
        }

        let lwsp_start = after_delim + 2;
        let mut idx = lwsp_start;
        while matches!(buf.get(idx), Some(b' ' | b'\t')) {
            if idx - lwsp_start >= max_lwsp {
                return DelimMatch::FalseMatch;
            }
            idx += 1;
        }
        let Some(&term) = buf.get(idx) else {
            return if eof {
                DelimMatch::Closing(idx)
            } else {
                DelimMatch::NeedMore
            };
        };
        if term == b'\r' {
            return match buf.get(idx + 1) {
                None => {
                    if eof {
                        DelimMatch::FalseMatch
                    } else {
                        DelimMatch::NeedMore
                    }
                }
                Some(b'\n') => DelimMatch::Closing(idx + 2),
                Some(_) => DelimMatch::FalseMatch,
            };
        }
        return DelimMatch::FalseMatch;
    }

    let mut idx = after_delim;
    while matches!(buf.get(idx), Some(b' ' | b'\t')) {
        if idx - after_delim >= max_lwsp {
            return DelimMatch::FalseMatch;
        }
        idx += 1;
    }
    let Some(&term) = buf.get(idx) else {
        return if eof {
            DelimMatch::FalseMatch
        } else {
            DelimMatch::NeedMore
        };
    };
    if term == b'\r' {
        return match buf.get(idx + 1) {
            None => {
                if eof {
                    DelimMatch::FalseMatch
                } else {
                    DelimMatch::NeedMore
                }
            }
            Some(b'\n') => DelimMatch::NextPart(idx + 2),
            Some(_) => DelimMatch::FalseMatch,
        };
    }

    DelimMatch::FalseMatch
}

#[cfg(test)]
mod streaming_base64_tests {
    use super::*;

    #[test]
    fn streaming_base64_accepts_split_padding_and_trailing_whitespace() {
        let mut dec = StreamingBase64Decoder::new();
        let a = dec.decode_chunk(b"AA=");
        assert!(a.is_ok_and(|b| b.is_empty()));
        let b = dec.decode_chunk(b"=");
        assert!(b.is_ok_and(|v| v.as_slice() == [0u8].as_slice()));
        let ws = dec.decode_chunk(b" \t\r\n");
        assert!(ws.is_ok_and(|v| v.is_empty()));
        assert!(dec.finish().is_ok());
    }

    #[test]
    fn streaming_base64_rejects_post_padding_data_across_and_within_chunks() {
        let mut dec1 = StreamingBase64Decoder::new();
        assert!(dec1.decode_chunk(b"AA==").is_ok());
        assert!(matches!(
            dec1.decode_chunk(b"AAAA"),
            Err(MtomError::MalformedMime(_))
        ));

        let mut dec2 = StreamingBase64Decoder::new();
        assert!(dec2.decode_chunk(b"AA==").is_ok());
        assert!(matches!(
            dec2.decode_chunk(b"A"),
            Err(MtomError::MalformedMime(_))
        ));

        let mut dec3 = StreamingBase64Decoder::new();
        assert!(matches!(
            dec3.decode_chunk(b"AA==A"),
            Err(MtomError::MalformedMime(_))
        ));
    }
}
