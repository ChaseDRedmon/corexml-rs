//! `reqwest::Client` XML and MTOM/XOP adapters using incremental `response.chunk().await`
//! bounded directly into zero-on-drop [`ScrubbedBuf`] (never unbounded `response.bytes()`).

use std::future::Future;

use corexml_core::ScrubbedBuf;
use corexml_serialization::{XmlDeserialize, XmlSerialize, from_xml_bytes, to_xml_bytes};
use http::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Client, Response};

use crate::body::{HttpXmlOptions, ScrubbedBody};
use crate::error::{HttpXmlError, HttpXmlFailureKind};
use crate::media_type::{
    decode_http_xml_bytes, encode_http_xml_bytes, is_xml_parsed, parse_media_type,
};
use crate::mtom::{MtomLimits, MtomPackage, parse_mtom_package, write_mtom_package};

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
