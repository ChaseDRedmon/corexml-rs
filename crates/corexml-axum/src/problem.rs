//! RFC 9457 Appendix B `application/problem+xml` (`urn:ietf:rfc:7807`) error response builder.

use axum::body::Body;
use axum::response::{IntoResponse, Response};
use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions, Xml10Edition, is_ncname};
use corexml_http::{HttpXmlError, HttpXmlFailureKind};
use http::StatusCode;
use http::header::CONTENT_TYPE;

/// RFC 9457 XML problem details media type.
pub const PROBLEM_XML_MEDIA_TYPE: &str = "application/problem+xml; charset=utf-8";
/// RFC 9457 Appendix B / RFC 7807 XML namespace URI.
pub const PROBLEM_XML_NS: &str = "urn:ietf:rfc:7807";

const RESERVED_MEMBERS: &[&str] = &["type", "title", "status", "detail", "instance", "errors"];

/// Single validation error entry emitted as `<errors><i><field>...</field><detail>...</detail></i></errors>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemValidationError {
    /// Field or parameter name (emitted as escaped character data).
    pub field: String,
    /// Human-readable validation message (never echo raw PHI).
    pub detail: String,
}

/// RFC 9457 Appendix B `application/problem+xml` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemXml {
    /// Optional URI reference identifying the problem type.
    pub problem_type: Option<String>,
    /// Short, human-readable summary.
    pub title: Option<String>,
    /// HTTP status code.
    pub status: StatusCode,
    /// Optional privacy-safe detail message.
    pub detail: Option<String>,
    /// Optional URI reference identifying the occurrence.
    pub instance: Option<String>,
    /// Structured validation errors.
    pub errors: Vec<ProblemValidationError>,
    /// Validated NCName extension members (must not collide with reserved standard members).
    pub extensions: Vec<(String, String)>,
}

impl ProblemXml {
    /// Creates a minimal privacy-safe problem document.
    #[must_use]
    pub fn new(status: StatusCode, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            problem_type: None,
            title: Some(title.into()),
            status,
            detail: Some(detail.into()),
            instance: None,
            errors: Vec::new(),
            extensions: Vec::new(),
        }
    }

    /// Adds a custom NCName extension member after checking it does not shadow standard members.
    pub fn with_extension(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, HttpXmlError> {
        let name = name.into();
        if !is_ncname(&name, Xml10Edition::Fifth) || RESERVED_MEMBERS.contains(&name.as_str()) {
            return Err(HttpXmlError::new(
                HttpXmlFailureKind::SerializationFailed,
                "CXML_AXUM_INVALID_PROBLEM_EXT",
            ));
        }
        self.extensions.push((name, value.into()));
        Ok(self)
    }

    /// Serializes this problem document into bounded UTF-8 XML inside a [`ScrubbedBuf`].
    pub fn to_xml_bytes(&self) -> Result<ScrubbedBuf, HttpXmlError> {
        let map_err = |_| {
            HttpXmlError::new(
                HttpXmlFailureKind::SerializationFailed,
                "CXML_AXUM_PROBLEM_WRITE",
            )
        };
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
            max_depth: 16,
            zero_buffers_on_drop: true,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        });
        w.write_start_element("problem").map_err(map_err)?;
        w.write_attribute("xmlns", PROBLEM_XML_NS)
            .map_err(map_err)?;
        if let Some(ref ty) = self.problem_type {
            w.write_start_element("type").map_err(map_err)?;
            w.write_text(ty).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        if let Some(ref title) = self.title {
            w.write_start_element("title").map_err(map_err)?;
            w.write_text(title).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        w.write_start_element("status").map_err(map_err)?;
        w.write_text(&self.status.as_u16().to_string())
            .map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        if let Some(ref detail) = self.detail {
            w.write_start_element("detail").map_err(map_err)?;
            w.write_text(detail).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        if let Some(ref inst) = self.instance {
            w.write_start_element("instance").map_err(map_err)?;
            w.write_text(inst).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        if !self.errors.is_empty() {
            w.write_start_element("errors").map_err(map_err)?;
            for err in &self.errors {
                w.write_start_element("i").map_err(map_err)?;
                w.write_start_element("field").map_err(map_err)?;
                w.write_text(&err.field).map_err(map_err)?;
                w.write_end_element().map_err(map_err)?;
                w.write_start_element("detail").map_err(map_err)?;
                w.write_text(&err.detail).map_err(map_err)?;
                w.write_end_element().map_err(map_err)?;
                w.write_end_element().map_err(map_err)?;
            }
            w.write_end_element().map_err(map_err)?;
        }
        for (name, val) in &self.extensions {
            if !is_ncname(name, Xml10Edition::Fifth) || RESERVED_MEMBERS.contains(&name.as_str()) {
                return Err(HttpXmlError::new(
                    HttpXmlFailureKind::SerializationFailed,
                    "CXML_AXUM_INVALID_PROBLEM_EXT",
                ));
            }
            w.write_start_element(name).map_err(map_err)?;
            w.write_text(val).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        w.write_end_element().map_err(map_err)?;
        w.finish().map_err(map_err)
    }
}

impl IntoResponse for ProblemXml {
    fn into_response(self) -> Response {
        match self.to_xml_bytes() {
            Ok(xml) => Response::builder()
                .status(self.status)
                .header(CONTENT_TYPE, PROBLEM_XML_MEDIA_TYPE)
                .body(Body::new(corexml_http::ScrubbedBody::new(xml)))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        }
    }
}
