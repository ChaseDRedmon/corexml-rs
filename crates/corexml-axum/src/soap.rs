//! Zero-`unsafe` Axum extractors and responders for SOAP 1.2 + streaming MTOM/XOP pipelines
//! (`feature = "soap"`).
//!
//! Pair these extractors with [`corexml_http::streaming_mtom::MtomFramingLayer`],
//! [`corexml_soap::pipeline::SoapEnvelopeAndWsaLayer`], and
//! [`corexml_soap::pipeline::SecurityEnforcementLayer`] so Axum handlers receive
//! type-state verified [`FramedSoap`], [`ParsedSoap`], or [`AuthenticatedSoap`] requests and
//! return SOAP 1.2 XML, streaming MTOM/XOP, or [`SoapFault`] responses.

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use corexml_http::streaming_mtom::{
    FramedSoapMessage, MtomBody, MtomError, OutboundPart, build_mtom_content_type,
};
pub use corexml_soap::pipeline::SoapFault;
use corexml_soap::pipeline::{
    AuthenticatedSoapRequest, ParsedSoapRequest, SOAP_1_2_CONTENT_TYPE, SoapResponse,
};
use http::header::CONTENT_TYPE;
use http::request::Parts;
use http::{HeaderValue, StatusCode};

use crate::telemetry::AxumXmlTelemetry;

/// Axum extractor retrieving the bounded [`FramedSoapMessage`] inserted by
/// [`corexml_http::streaming_mtom::MtomFramingLayer`].
///
/// Rejects with a SOAP 1.2 `Receiver` [`SoapFault`] (HTTP 500) if `MtomFramingLayer` is missing
/// from the middleware stack.
#[derive(Debug, Clone)]
pub struct FramedSoap(pub FramedSoapMessage);

impl<S> FromRequestParts<S> for FramedSoap
where
    S: Send + Sync,
{
    type Rejection = SoapFault;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let res = parts
            .extensions
            .remove::<FramedSoapMessage>()
            .map(Self)
            .ok_or_else(|| {
                SoapFault::receiver(None, "missing FramedSoapMessage request extension")
            });
        AxumXmlTelemetry::record_soap_extract(
            "FramedSoap",
            res.is_ok(),
            if res.is_ok() {
                StatusCode::OK.as_u16()
            } else {
                StatusCode::INTERNAL_SERVER_ERROR.as_u16()
            },
        );
        res
    }
}

/// Axum extractor retrieving the validated [`ParsedSoapRequest`] inserted by
/// [`corexml_soap::pipeline::SoapEnvelopeAndWsaLayer`].
///
/// Rejects with a SOAP 1.2 `Receiver` [`SoapFault`] (HTTP 500) if Layer 3 is missing from the
/// middleware stack.
#[derive(Debug, Clone)]
pub struct ParsedSoap(pub ParsedSoapRequest);

impl<S> FromRequestParts<S> for ParsedSoap
where
    S: Send + Sync,
{
    type Rejection = SoapFault;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let res = parts
            .extensions
            .remove::<ParsedSoapRequest>()
            .map(Self)
            .ok_or_else(|| {
                SoapFault::receiver(None, "missing ParsedSoapRequest request extension")
            });
        AxumXmlTelemetry::record_soap_extract(
            "ParsedSoap",
            res.is_ok(),
            if res.is_ok() {
                StatusCode::OK.as_u16()
            } else {
                StatusCode::INTERNAL_SERVER_ERROR.as_u16()
            },
        );
        res
    }
}

/// Axum extractor retrieving the proof-bearing [`AuthenticatedSoapRequest<P, A>`] minted
/// exclusively by [`corexml_soap::pipeline::SecurityEnforcementLayer`].
///
/// Rejects with a SOAP 1.2 `Receiver` [`SoapFault`] (HTTP 500) if Layer 4 did not mint an
/// authenticated request for `(P, A)`.
#[derive(Debug, Clone)]
pub struct AuthenticatedSoap<P, A>(pub AuthenticatedSoapRequest<P, A>);

impl<S, P, A> FromRequestParts<S> for AuthenticatedSoap<P, A>
where
    S: Send + Sync,
    P: Send + Sync + 'static,
    A: Send + Sync + 'static,
{
    type Rejection = SoapFault;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let res = parts
            .extensions
            .remove::<AuthenticatedSoapRequest<P, A>>()
            .map(Self)
            .ok_or_else(|| {
                SoapFault::receiver(None, "missing AuthenticatedSoapRequest request extension")
            });
        AxumXmlTelemetry::record_soap_extract(
            "AuthenticatedSoap",
            res.is_ok(),
            if res.is_ok() {
                StatusCode::OK.as_u16()
            } else {
                StatusCode::INTERNAL_SERVER_ERROR.as_u16()
            },
        );
        res
    }
}

/// Axum responder emitting a SOAP 1.2 XML envelope with
/// `Content-Type: application/soap+xml; charset=utf-8` (or HTTP `202 Accepted` with an empty
/// body for asynchronous exchanges).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapXmlResponse {
    /// HTTP status code (defaults to `200 OK`, or `202 Accepted` via [`Self::accepted`]).
    pub status: StatusCode,
    /// Serialized SOAP 1.2 XML bytes (empty for `202 Accepted`).
    pub body: Bytes,
}

impl SoapXmlResponse {
    /// Creates an HTTP `200 OK` SOAP 1.2 XML response.
    #[must_use]
    pub fn new(body: impl Into<Bytes>) -> Self {
        Self {
            status: StatusCode::OK,
            body: body.into(),
        }
    }

    /// Creates a SOAP 1.2 XML response with an explicit HTTP status code.
    #[must_use]
    pub fn with_status(status: StatusCode, body: impl Into<Bytes>) -> Self {
        Self {
            status,
            body: body.into(),
        }
    }

    /// Creates an empty HTTP `202 Accepted` response for asynchronous WS-Addressing exchanges.
    #[must_use]
    pub const fn accepted() -> Self {
        Self {
            status: StatusCode::ACCEPTED,
            body: Bytes::new(),
        }
    }
}

impl IntoResponse for SoapXmlResponse {
    fn into_response(self) -> Response {
        if self.status == StatusCode::ACCEPTED && self.body.is_empty() {
            return Response::builder()
                .status(StatusCode::ACCEPTED)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::ACCEPTED.into_response());
        }
        Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, SOAP_1_2_CONTENT_TYPE)
            .body(Body::from(self.body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

/// Axum responder streaming a SOAP 1.2 MTOM/XOP `multipart/related` response directly via
/// [`MtomBody`] without buffering binary attachments in RAM.
#[derive(Debug)]
pub struct SoapMtomResponse {
    /// HTTP status code (defaults to `200 OK`).
    pub status: StatusCode,
    /// RFC 2387 / W3C MTOM `Content-Type` header value.
    pub content_type: HeaderValue,
    /// Streaming multipart/related body.
    pub body: MtomBody,
}

impl SoapMtomResponse {
    /// Constructs a streaming MTOM/XOP SOAP 1.2 response with HTTP `200 OK`.
    pub fn new(
        boundary: impl Into<String>,
        root_content_id: impl Into<String>,
        root_xml: Bytes,
        parts: Vec<OutboundPart>,
        soap_action: Option<&str>,
    ) -> Result<Self, MtomError> {
        let boundary = boundary.into();
        let root_cid = root_content_id.into();
        let content_type = build_mtom_content_type(&boundary, &root_cid, soap_action)?;
        let body = MtomBody::new(boundary, &root_cid, root_xml, parts)?;
        Ok(Self {
            status: StatusCode::OK,
            content_type,
            body,
        })
    }

    /// Overrides the HTTP status code on this MTOM response.
    #[must_use]
    pub const fn with_status(mut self, status: StatusCode) -> Self {
        self.status = status;
        self
    }
}

impl IntoResponse for SoapMtomResponse {
    fn into_response(self) -> Response {
        Response::builder()
            .status(self.status)
            .header(CONTENT_TYPE, self.content_type)
            .body(Body::new(self.body))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }
}

/// Axum responder adapter wrapping [`corexml_soap::pipeline::SoapResponse`] (synchronous XML,
/// `202 Accepted`, or streaming MTOM/XOP).
#[derive(Debug)]
pub struct SoapPipelineResponse(pub SoapResponse);

impl IntoResponse for SoapPipelineResponse {
    fn into_response(self) -> Response {
        let (parts, body) = self.0.into_http_response().into_parts();
        Response::from_parts(parts, Body::new(body))
    }
}
