//! Tower `Layer` and `Service` decoding inbound SOAP/MTOM requests into `FramedSoapMessage`.

use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body::Body;
use tower_layer::Layer;
use tower_service::Service;
use tracing::warn;

use super::error::MtomError;
use super::parser::parse_mtom_body;
use super::quotas::MtomQuotas;
use super::store::{AttachmentStore, BoxFuture};

/// Response media format used by [`MtomFramingLayer`] when rejecting malformed or
/// quota-exceeding requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MtomErrorFormat {
    /// Emit `text/plain; charset=utf-8` diagnostic message (default for backwards compatibility).
    #[default]
    PlainText,
    /// Emit a well-formed SOAP 1.2 Fault XML envelope (`application/soap+xml; charset=utf-8`).
    Soap12Fault,
}

/// Tower [`Layer`] that frames inbound SOAP 1.2 / MTOM/XOP requests before invoking the inner service.
///
/// On success, inserts [`FramedSoapMessage`](super::FramedSoapMessage) into the request's
/// [`http::Extensions`] and passes an empty default body downstream so the bounded root XML
/// envelope is never re-read from the socket. On framing errors, returns `413 Payload Too Large`,
/// `415 Unsupported Media Type`, or `400 Bad Request` immediately without calling the inner service.
#[derive(Clone)]
pub struct MtomFramingLayer {
    store: Arc<dyn AttachmentStore>,
    quotas: MtomQuotas,
    error_format: MtomErrorFormat,
}

impl std::fmt::Debug for MtomFramingLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtomFramingLayer")
            .field("quotas", &self.quotas)
            .field("error_format", &self.error_format)
            .finish()
    }
}

impl MtomFramingLayer {
    /// Creates a new framing layer using `store` and `quotas`.
    #[must_use]
    pub fn new(store: Arc<dyn AttachmentStore>, quotas: MtomQuotas) -> Self {
        Self {
            store,
            quotas,
            error_format: MtomErrorFormat::PlainText,
        }
    }

    /// Creates a new framing layer using `store` and [`MtomQuotas::default()`].
    #[must_use]
    pub fn with_defaults(store: Arc<dyn AttachmentStore>) -> Self {
        Self {
            store,
            quotas: MtomQuotas::default(),
            error_format: MtomErrorFormat::PlainText,
        }
    }

    /// Configures the error response format emitted on framing or quota failures.
    #[must_use]
    pub const fn with_error_format(mut self, error_format: MtomErrorFormat) -> Self {
        self.error_format = error_format;
        self
    }

    /// Emits well-formed SOAP 1.2 Fault XML (`application/soap+xml; charset=utf-8`) instead of
    /// `text/plain` when rejecting malformed or quota-exceeding requests.
    #[must_use]
    pub const fn with_soap12_fault_errors(self) -> Self {
        self.with_error_format(MtomErrorFormat::Soap12Fault)
    }

    /// Returns the configured [`MtomQuotas`].
    #[must_use]
    pub fn quotas(&self) -> &MtomQuotas {
        &self.quotas
    }
}

impl<S> Layer<S> for MtomFramingLayer {
    type Service = MtomFramingService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        MtomFramingService {
            inner,
            store: Arc::clone(&self.store),
            quotas: self.quotas,
            error_format: self.error_format,
        }
    }
}

/// Tower [`Service`] produced by [`MtomFramingLayer`].
#[derive(Clone)]
pub struct MtomFramingService<S> {
    inner: S,
    store: Arc<dyn AttachmentStore>,
    quotas: MtomQuotas,
    error_format: MtomErrorFormat,
}

impl<S: std::fmt::Debug> std::fmt::Debug for MtomFramingService<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtomFramingService")
            .field("inner", &self.inner)
            .field("quotas", &self.quotas)
            .field("error_format", &self.error_format)
            .finish()
    }
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for MtomFramingService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Body + Default + Unpin + Send + 'static,
    ReqBody::Data: Buf + Send,
    ReqBody::Error: std::fmt::Display + Send,
    ResBody: From<Bytes> + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let store = Arc::clone(&self.store);
        let quotas = self.quotas;
        let error_format = self.error_format;

        Box::pin(async move {
            let (mut parts, body) = req.into_parts();

            let content_type = match parts.headers.get(CONTENT_TYPE) {
                None => {
                    return Ok(error_response(
                        &MtomError::UnsupportedMediaType("missing Content-Type header".to_owned()),
                        error_format,
                    ));
                }
                Some(val) => match val.to_str() {
                    Ok(s) => s.to_owned(),
                    Err(_) => {
                        return Ok(error_response(
                            &MtomError::MalformedContentType(
                                "non-UTF-8 Content-Type header".to_owned(),
                            ),
                            error_format,
                        ));
                    }
                },
            };

            match parse_mtom_body(&content_type, body, store.as_ref(), &quotas).await {
                Ok(framed) => {
                    parts.extensions.insert(framed);
                    let forwarded = Request::from_parts(parts, ReqBody::default());
                    inner.call(forwarded).await
                }
                Err(err) => {
                    warn!(status = %err.status_code(), error = %err, "MTOM framing rejected request");
                    Ok(error_response(&err, error_format))
                }
            }
        })
    }
}

fn error_response<ResBody: From<Bytes>>(
    err: &MtomError,
    format: MtomErrorFormat,
) -> Response<ResBody> {
    let status: StatusCode = err.status_code();
    let (content_type, payload) = match format {
        MtomErrorFormat::PlainText => (
            "text/plain; charset=utf-8",
            Bytes::from(err.client_message()),
        ),
        MtomErrorFormat::Soap12Fault => (
            "application/soap+xml; charset=utf-8",
            render_soap12_fault(status, &err.client_message()),
        ),
    };
    match Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(ResBody::from(payload.clone()))
    {
        Ok(resp) => resp,
        Err(_) => {
            let mut resp = Response::new(ResBody::from(payload));
            *resp.status_mut() = status;
            resp
        }
    }
}

fn render_soap12_fault(status: StatusCode, reason: &str) -> Bytes {
    let code = if status.is_server_error() {
        "s:Receiver"
    } else {
        "s:Sender"
    };
    let mut w = Utf8XmlWriter::with_capacity(256, Utf8XmlWriterOptions::default());
    let ok = w
        .write_xml_declaration(Some("UTF-8"), None)
        .and_then(|()| {
            w.write_start_element_ns(
                Some("s"),
                "Envelope",
                Some("http://www.w3.org/2003/05/soap-envelope"),
            )
        })
        .and_then(|()| w.write_start_element("s:Body"))
        .and_then(|()| w.write_start_element("s:Fault"))
        .and_then(|()| w.write_start_element("s:Code"))
        .and_then(|()| w.write_start_element("s:Value"))
        .and_then(|()| w.write_text(code))
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_start_element("s:Reason"))
        .and_then(|()| w.write_start_element("s:Text"))
        .and_then(|()| w.write_attribute("xml:lang", "en"))
        .and_then(|()| w.write_text(reason))
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.write_end_element())
        .and_then(|()| w.finish());
    match ok {
        Ok(buf) => Bytes::copy_from_slice(buf.as_slice()),
        Err(_) => Bytes::from_static(
            br#"<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code><s:Reason><s:Text xml:lang="en">MTOM framing error</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"#,
        ),
    }
}
