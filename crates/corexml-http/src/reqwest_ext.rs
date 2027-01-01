//! `reqwest::Client` XML and MTOM/XOP adapters using incremental `response.chunk().await`
//! bounded directly into zero-on-drop [`ScrubbedBuf`] (never unbounded `response.bytes()`).

use std::future::Future;
#[cfg(feature = "streaming-mtom")]
use std::pin::Pin;
#[cfg(feature = "streaming-mtom")]
use std::task::{Context, Poll};

#[cfg(feature = "streaming-mtom")]
use bytes::Bytes;
use corexml_core::ScrubbedBuf;
use corexml_serialization::{XmlDeserialize, XmlSerialize, from_xml_bytes, to_xml_bytes};
use http::StatusCode;
use http::header::{ACCEPT, CONTENT_TYPE};
#[cfg(feature = "streaming-mtom")]
use http_body::{Body, Frame};
use reqwest::{Client, Response};

use crate::body::{HttpXmlOptions, ScrubbedBody};
use crate::error::{HttpXmlError, HttpXmlFailureKind};
use crate::media_type::{
    decode_http_xml_bytes, encode_http_xml_bytes, is_xml_parsed, parse_media_type,
};
use crate::mtom::{MtomLimits, MtomPackage, parse_mtom_package, write_mtom_package};
#[cfg(feature = "streaming-mtom")]
use crate::streaming_mtom::{
    AttachmentStore, BoxFuture, FramedSoapMessage, MtomBody, MtomQuotas, OutboundPart,
    build_mtom_content_type, generate_boundary, parse_mtom_body,
};

/// Bounded raw HTTP XML/SOAP response preserving HTTP status codes (including 4xx/5xx SOAP
/// Fault responses) and raw UTF-8/byte body in a zero-on-drop [`ScrubbedBuf`].
#[derive(Debug, Clone)]
pub struct HttpXmlResponse {
    /// HTTP status code returned by the server.
    pub status: StatusCode,
    /// Raw `Content-Type` header value, if present and valid UTF-8.
    pub content_type: Option<String>,
    /// Bounded response payload in zero-on-drop memory.
    pub body: ScrubbedBuf,
}

/// Bounded streaming SOAP/MTOM HTTP response preserving HTTP status codes (including 4xx/5xx
/// SOAP Fault responses) alongside spooled attachment handles.
#[cfg(feature = "streaming-mtom")]
#[derive(Debug, Clone)]
pub struct FramedSoapResponse {
    /// HTTP status code returned by the server.
    pub status: StatusCode,
    /// Framed root SOAP XML envelope and spooled MTOM/XOP attachment handles.
    pub message: FramedSoapMessage,
}

/// Installs the `aws-lc-rs` `rustls` crypto provider idempotently (safe to call repeatedly).
pub fn ensure_aws_lc_rustls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Extension trait adding bounded XML and MTOM/XOP helpers to [`reqwest::Client`].
pub trait ReqwestXmlClientExt {
    /// Sends an HTTP `GET` requesting XML and decodes the response into `T`.
    fn get_xml<T: XmlDeserialize + Send>(
        &self,
        url: &str,
        options: &HttpXmlOptions,
    ) -> impl Future<Output = Result<T, HttpXmlError>> + Send;

    /// Sends an HTTP `POST` with an XML body streamed via zero-on-drop [`ScrubbedBody`]
    /// (exact `Content-Length`, non-replayable across HTTP 307/308 redirects) and returns the raw
    /// [`reqwest::Response`].
    fn post_xml<T: XmlSerialize + Sync>(
        &self,
        url: &str,
        value: &T,
        options: &HttpXmlOptions,
    ) -> impl Future<Output = Result<Response, HttpXmlError>> + Send;

    /// Sends an HTTP `PUT` with an XML body streamed via zero-on-drop [`ScrubbedBody`]
    /// (exact `Content-Length`, non-replayable across HTTP 307/308 redirects) and returns the raw
    /// [`reqwest::Response`].
    fn put_xml<T: XmlSerialize + Sync>(
        &self,
        url: &str,
        value: &T,
        options: &HttpXmlOptions,
    ) -> impl Future<Output = Result<Response, HttpXmlError>> + Send;

    /// Sends an HTTP `POST` with an MTOM/XOP `multipart/related` package streamed via
    /// zero-on-drop [`ScrubbedBody`] (exact `Content-Length`, non-replayable across HTTP 307/308
    /// redirects).
    fn post_mtom(
        &self,
        url: &str,
        package: &MtomPackage,
        limits: &MtomLimits,
    ) -> impl Future<Output = Result<Response, HttpXmlError>> + Send;

    /// Reads and decodes a bounded XML response body into `T`.
    fn read_response_xml<T: XmlDeserialize>(
        resp: Response,
        options: &HttpXmlOptions,
    ) -> impl Future<Output = Result<T, HttpXmlError>> + Send;

    /// Reads and parses a bounded MTOM/XOP `multipart/related` response body.
    fn read_response_mtom(
        resp: Response,
        limits: &MtomLimits,
    ) -> impl Future<Output = Result<MtomPackage, HttpXmlError>> + Send;

    /// Sends an HTTP `POST` with a SOAP 1.2 XML envelope streamed via zero-on-drop
    /// [`ScrubbedBody`] (`application/soap+xml; charset=utf-8` plus optional `action="..."`).
    fn post_soap_xml(
        &self,
        url: &str,
        soap_xml: ScrubbedBuf,
        action: Option<&str>,
    ) -> impl Future<Output = Result<Response, HttpXmlError>> + Send;

    /// Reads a bounded HTTP response body regardless of HTTP status code (preserving 400/500
    /// SOAP Fault XML payloads instead of returning `UnexpectedStatus`).
    fn read_response_raw(
        resp: Response,
        max_bytes: usize,
    ) -> impl Future<Output = Result<HttpXmlResponse, HttpXmlError>> + Send;

    /// Sends an HTTP `POST` streaming a SOAP 1.2 + MTOM/XOP `multipart/related` package via
    /// [`MtomBody`] without buffering binary attachments in RAM.
    #[cfg(feature = "streaming-mtom")]
    fn post_streaming_mtom(
        &self,
        url: &str,
        root_xml: Bytes,
        parts: Vec<OutboundPart>,
        soap_action: Option<&str>,
    ) -> impl Future<Output = Result<Response, HttpXmlError>> + Send;

    /// Reads a SOAP 1.2 or MTOM/XOP response incrementally into `store` under `quotas`,
    /// preserving non-2xx HTTP status codes (such as 400/500 SOAP Faults).
    #[cfg(feature = "streaming-mtom")]
    fn read_response_streaming_mtom<S: AttachmentStore + Sync + ?Sized>(
        resp: Response,
        store: &S,
        quotas: &MtomQuotas,
    ) -> impl Future<Output = Result<FramedSoapResponse, HttpXmlError>> + Send;
}

impl ReqwestXmlClientExt for Client {
    async fn get_xml<T: XmlDeserialize + Send>(
        &self,
        url: &str,
        options: &HttpXmlOptions,
    ) -> Result<T, HttpXmlError> {
        let resp = self
            .get(url)
            .header(ACCEPT, &options.media_type)
            .send()
            .await
            .map_err(|_| {
                HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND")
            })?;
        Self::read_response_xml::<T>(resp, options).await
    }

    async fn post_xml<T: XmlSerialize + Sync>(
        &self,
        url: &str,
        value: &T,
        options: &HttpXmlOptions,
    ) -> Result<Response, HttpXmlError> {
        let utf8 = to_xml_bytes(value, &options.serializer_options)?;
        let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
        self.post(url)
            .header(CONTENT_TYPE, options.content_type_header())
            .body(reqwest::Body::wrap(ScrubbedBody::new(encoded)))
            .send()
            .await
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND"))
    }

    async fn put_xml<T: XmlSerialize + Sync>(
        &self,
        url: &str,
        value: &T,
        options: &HttpXmlOptions,
    ) -> Result<Response, HttpXmlError> {
        let utf8 = to_xml_bytes(value, &options.serializer_options)?;
        let encoded = encode_http_xml_bytes(utf8.as_slice(), options.output_charset)?;
        self.put(url)
            .header(CONTENT_TYPE, options.content_type_header())
            .body(reqwest::Body::wrap(ScrubbedBody::new(encoded)))
            .send()
            .await
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND"))
    }

    async fn post_mtom(
        &self,
        url: &str,
        package: &MtomPackage,
        limits: &MtomLimits,
    ) -> Result<Response, HttpXmlError> {
        let (ct, body) = write_mtom_package(package, limits)?;
        self.post(url)
            .header(CONTENT_TYPE, ct)
            .body(reqwest::Body::wrap(ScrubbedBody::new(body)))
            .send()
            .await
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND"))
    }

    async fn read_response_xml<T: XmlDeserialize>(
        resp: Response,
        options: &HttpXmlOptions,
    ) -> Result<T, HttpXmlError> {
        if !resp.status().is_success() {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::UnexpectedStatus,
                "CXML_HTTP_NON_SUCCESS",
            ));
        }
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                HttpXmlError::new(
                    HttpXmlFailureKind::UnsupportedMediaType,
                    "CXML_HTTP_MISSING_CT",
                )
            })?
            .to_owned();
        let parsed = parse_media_type(&ct)?;
        if !is_xml_parsed(&parsed) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::UnsupportedMediaType,
                "CXML_HTTP_NOT_XML",
            ));
        }
        let raw = read_bounded_reqwest_body(resp, options.max_body_bytes).await?;
        let utf8 = decode_http_xml_bytes(
            raw.as_slice(),
            parsed.charset.as_deref(),
            options.max_body_bytes,
            options.allow_legacy_single_byte_charsets,
        )?;
        from_xml_bytes::<T>(utf8.as_slice(), &options.serializer_options)
            .map_err(HttpXmlError::from)
    }

    async fn read_response_mtom(
        resp: Response,
        limits: &MtomLimits,
    ) -> Result<MtomPackage, HttpXmlError> {
        limits.validate()?;
        if !resp.status().is_success() {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::UnexpectedStatus,
                "CXML_HTTP_NON_SUCCESS",
            ));
        }
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                HttpXmlError::new(
                    HttpXmlFailureKind::UnsupportedMediaType,
                    "CXML_HTTP_MISSING_CT",
                )
            })?
            .to_owned();
        let raw = read_bounded_reqwest_body(resp, limits.max_total_bytes).await?;
        parse_mtom_package(&ct, raw.as_slice(), limits)
    }

    async fn post_soap_xml(
        &self,
        url: &str,
        soap_xml: ScrubbedBuf,
        action: Option<&str>,
    ) -> Result<Response, HttpXmlError> {
        let ct = match action {
            Some(act) if !act.is_empty() => {
                if act.bytes().any(|b| b == b'"' || b == b'\r' || b == b'\n') {
                    return Err(HttpXmlError::new(
                        HttpXmlFailureKind::InvalidMediaType,
                        "CXML_HTTP_INVALID_ACTION",
                    ));
                }
                format!(r#"application/soap+xml; charset=utf-8; action="{act}""#)
            }
            _ => "application/soap+xml; charset=utf-8".to_owned(),
        };
        self.post(url)
            .header(CONTENT_TYPE, ct)
            .body(reqwest::Body::wrap(ScrubbedBody::new(soap_xml)))
            .send()
            .await
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND"))
    }

    async fn read_response_raw(
        resp: Response,
        max_bytes: usize,
    ) -> Result<HttpXmlResponse, HttpXmlError> {
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body = read_bounded_reqwest_body(resp, max_bytes).await?;
        Ok(HttpXmlResponse {
            status,
            content_type,
            body,
        })
    }

    #[cfg(feature = "streaming-mtom")]
    async fn post_streaming_mtom(
        &self,
        url: &str,
        root_xml: Bytes,
        parts: Vec<OutboundPart>,
        soap_action: Option<&str>,
    ) -> Result<Response, HttpXmlError> {
        let boundary = generate_boundary();
        let root_cid = "root@corexml.invalid";
        let ct = build_mtom_content_type(&boundary, root_cid, soap_action)
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::InvalidMediaType, "CXML_MTOM_CT"))?;
        let mtom_body = MtomBody::new(boundary, root_cid, root_xml, parts).map_err(|_| {
            HttpXmlError::new(HttpXmlFailureKind::InvalidMultipart, "CXML_MTOM_BUILD")
        })?;
        self.post(url)
            .header(CONTENT_TYPE, ct)
            .body(reqwest::Body::wrap(SyncMtomBody::new(mtom_body)))
            .send()
            .await
            .map_err(|_| HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_SEND"))
    }

    #[cfg(feature = "streaming-mtom")]
    async fn read_response_streaming_mtom<S: AttachmentStore + Sync + ?Sized>(
        resp: Response,
        store: &S,
        quotas: &MtomQuotas,
    ) -> Result<FramedSoapResponse, HttpXmlError> {
        let status = resp.status();
        let ct = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| {
                HttpXmlError::new(
                    HttpXmlFailureKind::UnsupportedMediaType,
                    "CXML_HTTP_MISSING_CT",
                )
            })?
            .to_owned();
        let body_adapter = ReqwestChunkBody::new(resp);
        let message = parse_mtom_body(&ct, body_adapter, store, quotas)
            .await
            .map_err(|err| match err {
                crate::streaming_mtom::MtomError::QuotaExceeded { .. } => {
                    HttpXmlError::new(HttpXmlFailureKind::LimitExceeded, "CXML_MTOM_LIMIT")
                }
                crate::streaming_mtom::MtomError::UnsupportedMediaType(_) => HttpXmlError::new(
                    HttpXmlFailureKind::UnsupportedMediaType,
                    "CXML_MTOM_MEDIA_TYPE",
                ),
                crate::streaming_mtom::MtomError::Body(_) => {
                    HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_MTOM_BODY_READ")
                }
                _ => HttpXmlError::new(HttpXmlFailureKind::InvalidMultipart, "CXML_MTOM_PARSE"),
            })?;
        Ok(FramedSoapResponse { status, message })
    }
}

#[cfg(feature = "streaming-mtom")]
enum ReqwestChunkState {
    Idle(Option<Response>),
    Polling(BoxFuture<'static, (Response, Result<Option<Bytes>, reqwest::Error>)>),
    Done,
}

#[cfg(feature = "streaming-mtom")]
struct ReqwestChunkBody {
    state: ReqwestChunkState,
}

#[cfg(feature = "streaming-mtom")]
impl ReqwestChunkBody {
    fn new(resp: Response) -> Self {
        Self {
            state: ReqwestChunkState::Idle(Some(resp)),
        }
    }
}

#[cfg(feature = "streaming-mtom")]
impl Body for ReqwestChunkBody {
    type Data = Bytes;
    type Error = reqwest::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            match &mut self.state {
                ReqwestChunkState::Idle(opt) => {
                    let Some(mut resp) = opt.take() else {
                        self.state = ReqwestChunkState::Done;
                        return Poll::Ready(None);
                    };
                    let fut: BoxFuture<'static, (Response, Result<Option<Bytes>, reqwest::Error>)> =
                        Box::pin(async move {
                            let res = resp.chunk().await;
                            (resp, res)
                        });
                    self.state = ReqwestChunkState::Polling(fut);
                }
                ReqwestChunkState::Polling(fut) => match fut.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready((resp, Ok(Some(bytes)))) => {
                        self.state = ReqwestChunkState::Idle(Some(resp));
                        return Poll::Ready(Some(Ok(Frame::data(bytes))));
                    }
                    Poll::Ready((_, Ok(None))) => {
                        self.state = ReqwestChunkState::Done;
                        return Poll::Ready(None);
                    }
                    Poll::Ready((_, Err(err))) => {
                        self.state = ReqwestChunkState::Done;
                        return Poll::Ready(Some(Err(err)));
                    }
                },
                ReqwestChunkState::Done => return Poll::Ready(None),
            }
        }
    }
}

#[cfg(feature = "streaming-mtom")]
struct SyncMtomBody(std::sync::Mutex<MtomBody>);

#[cfg(feature = "streaming-mtom")]
impl SyncMtomBody {
    fn new(inner: MtomBody) -> Self {
        Self(std::sync::Mutex::new(inner))
    }
}

#[cfg(feature = "streaming-mtom")]
impl Body for SyncMtomBody {
    type Data = Bytes;
    type Error = crate::streaming_mtom::MtomError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Ok(mut guard) = self.get_mut().0.lock() else {
            return Poll::Ready(Some(Err(crate::streaming_mtom::MtomError::Storage(
                "MTOM encoder lock poisoned".to_owned(),
            ))));
        };
        Pin::new(&mut *guard).poll_frame(cx)
    }
}

async fn read_bounded_reqwest_body(
    mut resp: Response,
    max_bytes: usize,
) -> Result<ScrubbedBuf, HttpXmlError> {
    let declared_cl = resp.content_length();
    if let Some(cl) = declared_cl
        && cl > max_bytes as u64
    {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::LimitExceeded,
            "CXML_HTTP_LIMIT_BODY",
        ));
    }
    let mut out = ScrubbedBuf::with_capacity(max_bytes.min(16 * 1024));
    while let Some(chunk) = resp.chunk().await.map_err(|_| {
        HttpXmlError::new(HttpXmlFailureKind::TransportFailed, "CXML_HTTP_BODY_READ")
    })? {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::LimitExceeded,
                "CXML_HTTP_LIMIT_BODY",
            ));
        }
        out.extend_from_slice(&chunk);
    }
    if let Some(cl) = declared_cl
        && (out.len() as u64) != cl
    {
        return Err(HttpXmlError::new(
            HttpXmlFailureKind::TransportFailed,
            "CXML_HTTP_TRUNCATED_BODY",
        ));
    }
    Ok(out)
}
