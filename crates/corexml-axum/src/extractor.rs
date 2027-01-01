//! Bounded, RFC 7303-aware Axum extractors and responders (`CoreXml<T>` and `SerdeXml<T>`).

use axum::body::Body;
use axum::extract::{FromRequest, Request};
use axum::response::{IntoResponse, Response};
use corexml_core::ScrubbedBuf;
use corexml_http::{
    HttpXmlError, HttpXmlFailureKind, HttpXmlOptions, ScrubbedBody, collect_bounded_body,
    decode_http_xml_bytes, encode_http_xml_bytes, is_xml_media_type, parse_media_type,
};
use corexml_serialization::{XmlDeserialize, XmlSerialize, from_xml_bytes, to_xml_bytes};
#[cfg(feature = "serde")]
use corexml_serialization::{serde_from_xml_bytes, serde_to_xml_bytes};
use http::StatusCode;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
#[cfg(feature = "serde")]
use serde::Serialize;
#[cfg(feature = "serde")]
use serde::de::DeserializeOwned;

use crate::problem::ProblemXml;

/// Request-extension override for [`CoreXml`] and `SerdeXml` extraction quotas and options.
#[derive(Debug, Clone, Default)]
pub struct CoreXmlConfig {
    /// HTTP XML decoding/encoding limits and serializer options.
    pub options: HttpXmlOptions,
    /// When `false` (default), `ProblemXml` rejections emit constant privacy-safe detail strings
    /// mapped from [`HttpXmlFailureKind`]. When `true`, structured diagnostic codes are included
    /// (still never echoing raw request payloads).
    pub include_detailed_error_messages: bool,
}

/// Axum extractor & responder backed by `corexml-serialization`'s zero-reflection [`XmlDeserialize`] /
/// [`XmlSerialize`] traits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreXml<T>(pub T);

/// Axum extractor & responder backed by standard `serde` via `corexml-serialization` (`feature = "serde"`).
#[cfg(feature = "serde")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerdeXml<T>(pub T);

impl<S, T> FromRequest<S> for CoreXml<T>
where
    S: Send + Sync,
    T: XmlDeserialize,
{
    type Rejection = ProblemXml;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let (ct, opts, include_detailed, expected_len) =
            validate_xml_request_headers(&req).map_err(|b| *b)?;
        let utf8 =
            read_validated_xml_bytes(&ct, req.into_body(), expected_len, &opts, include_detailed)
                .await
                .map_err(|b| *b)?;
        let val = from_xml_bytes::<T>(utf8.as_slice(), &opts.serializer_options)
            .map_err(|err| map_http_err_to_problem(HttpXmlError::from(err), include_detailed))?;
        Ok(Self(val))
    }
}

impl<T: XmlSerialize> IntoResponse for CoreXml<T> {
    fn into_response(self) -> Response {
        let opts = HttpXmlOptions::default();
        match to_xml_bytes(&self.0, &opts.serializer_options)
            .map_err(HttpXmlError::from)
            .and_then(|u| encode_http_xml_bytes(u.as_slice(), opts.output_charset))
        {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, opts.content_type_header())
                .body(Body::new(ScrubbedBody::new(bytes)))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            Err(err) => map_http_err_to_problem(err, false).into_response(),
        }
    }
}

#[cfg(feature = "serde")]
impl<S, T> FromRequest<S> for SerdeXml<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ProblemXml;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        let (ct, opts, include_detailed, expected_len) =
            validate_xml_request_headers(&req).map_err(|b| *b)?;
        let utf8 =
            read_validated_xml_bytes(&ct, req.into_body(), expected_len, &opts, include_detailed)
                .await
                .map_err(|b| *b)?;
        let val = serde_from_xml_bytes::<T>(utf8.as_slice(), &opts.serializer_options)
            .map_err(|err| map_http_err_to_problem(HttpXmlError::from(err), include_detailed))?;
        Ok(Self(val))
    }
}

#[cfg(feature = "serde")]
impl<T: Serialize> IntoResponse for SerdeXml<T> {
    fn into_response(self) -> Response {
        let opts = HttpXmlOptions::default();
        match serde_to_xml_bytes(&self.0, &opts.serializer_options)
            .map_err(HttpXmlError::from)
            .and_then(|u| encode_http_xml_bytes(u.as_slice(), opts.output_charset))
        {
            Ok(bytes) => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, opts.content_type_header())
                .body(Body::new(ScrubbedBody::new(bytes)))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            Err(err) => map_http_err_to_problem(err, false).into_response(),
        }
    }
}

async fn read_validated_xml_bytes(
    ct: &str,
    body: Body,
    expected_len: Option<usize>,
    opts: &HttpXmlOptions,
    include_detailed: bool,
) -> Result<ScrubbedBuf, Box<ProblemXml>> {
    let parsed = parse_media_type(ct)
        .map_err(|err| Box::new(map_http_err_to_problem(err, include_detailed)))?;
    let raw = collect_bounded_body(body, opts.max_body_bytes)
        .await
        .map_err(|err| Box::new(map_http_err_to_problem(err, include_detailed)))?;
    if expected_len.is_some_and(|exp| raw.len() != exp) {
        return Err(Box::new(ProblemXml::new(
            StatusCode::BAD_REQUEST,
            "Invalid XML Payload",
            "Request body length did not match declared Content-Length.",
        )));
    }
    decode_http_xml_bytes(
        raw.as_slice(),
        parsed.charset.as_deref(),
        opts.max_body_bytes,
        opts.allow_legacy_single_byte_charsets,
    )
    .map_err(|err| Box::new(map_http_err_to_problem(err, include_detailed)))
}

fn validate_xml_request_headers(
    req: &Request,
) -> Result<(String, HttpXmlOptions, bool, Option<usize>), Box<ProblemXml>> {
    let (opts, include_detailed) = req
        .extensions()
        .get::<CoreXmlConfig>()
        .map(|c| (c.options.clone(), c.include_detailed_error_messages))
        .unwrap_or_else(|| (HttpXmlOptions::default(), false));
    let Some(ct) = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(Box::new(ProblemXml::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Unsupported Media Type",
            "Missing or non-ASCII Content-Type header.",
        )));
    };
    if !is_xml_media_type(ct) {
        return Err(Box::new(ProblemXml::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Unsupported Media Type",
            "Content-Type must be an XML media type.",
        )));
    }
    let expected_len = if let Some(raw_cl) = req.headers().get(CONTENT_LENGTH) {
        let Some(cl) = raw_cl
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
        else {
            return Err(Box::new(ProblemXml::new(
                StatusCode::BAD_REQUEST,
                "Invalid Content-Length",
                "Malformed Content-Length header.",
            )));
        };
        if cl > opts.max_body_bytes as u64 {
            return Err(Box::new(ProblemXml::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large",
                "Content-Length exceeds configured XML body limit.",
            )));
        }
        usize::try_from(cl).ok()
    } else {
        None
    };
    Ok((ct.to_owned(), opts, include_detailed, expected_len))
}

fn map_http_err_to_problem(err: HttpXmlError, include_detailed: bool) -> ProblemXml {
    let status = match err.kind {
        HttpXmlFailureKind::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        HttpXmlFailureKind::LimitExceeded => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::BAD_REQUEST,
    };
    let detail = if include_detailed {
        err.to_string()
    } else {
        match err.kind {
            HttpXmlFailureKind::InvalidMediaType | HttpXmlFailureKind::UnsupportedMediaType => {
                "Unsupported or malformed XML media type.".to_owned()
            }
            HttpXmlFailureKind::LimitExceeded => {
                "XML payload exceeds configured size or quota limit.".to_owned()
            }
            HttpXmlFailureKind::DtdProhibited => "XML DTD declarations are prohibited.".to_owned(),
            HttpXmlFailureKind::InvalidEncoding => {
                "XML payload failed character encoding validation.".to_owned()
            }
            HttpXmlFailureKind::InvalidMultipart
            | HttpXmlFailureKind::MissingStartPart
            | HttpXmlFailureKind::CycleDetected => {
                "Multipart XML payload failed structural validation.".to_owned()
            }
            HttpXmlFailureKind::SerializationFailed
            | HttpXmlFailureKind::TransportFailed
            | HttpXmlFailureKind::UnexpectedStatus => {
                "XML payload is malformed or failed validation.".to_owned()
            }
        }
    };
    ProblemXml::new(status, "Invalid XML Payload", detail)
}
