//! Tower `Layer` and `Service` decoding inbound SOAP/MTOM requests into `FramedSoapMessage`.

use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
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
}

impl std::fmt::Debug for MtomFramingLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtomFramingLayer")
            .field("quotas", &self.quotas)
            .finish()
    }
}

impl MtomFramingLayer {
    /// Creates a new framing layer using `store` and `quotas`.
    #[must_use]
    pub fn new(store: Arc<dyn AttachmentStore>, quotas: MtomQuotas) -> Self {
        Self { store, quotas }
    }

    /// Creates a new framing layer using `store` and [`MtomQuotas::default()`].
    #[must_use]
    pub fn with_defaults(store: Arc<dyn AttachmentStore>) -> Self {
        Self {
            store,
            quotas: MtomQuotas::default(),
        }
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
        }
    }
}

/// Tower [`Service`] produced by [`MtomFramingLayer`].
#[derive(Clone)]
pub struct MtomFramingService<S> {
    inner: S,
    store: Arc<dyn AttachmentStore>,
    quotas: MtomQuotas,
}

impl<S: std::fmt::Debug> std::fmt::Debug for MtomFramingService<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtomFramingService")
            .field("inner", &self.inner)
            .field("quotas", &self.quotas)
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

        Box::pin(async move {
            let (mut parts, body) = req.into_parts();

            let content_type = match parts.headers.get(CONTENT_TYPE) {
                None => {
                    return Ok(error_response(&MtomError::UnsupportedMediaType(
                        "missing Content-Type header".to_owned(),
                    )));
                }
                Some(val) => match val.to_str() {
                    Ok(s) => s.to_owned(),
                    Err(_) => {
                        return Ok(error_response(&MtomError::MalformedContentType(
                            "non-UTF-8 Content-Type header".to_owned(),
                        )));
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
                    Ok(error_response(&err))
                }
            }
        })
    }
}

fn error_response<ResBody: From<Bytes>>(err: &MtomError) -> Response<ResBody> {
    let status: StatusCode = err.status_code();
    let payload = Bytes::from(err.client_message());
    match Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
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
