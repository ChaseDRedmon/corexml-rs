//! Stateless FHIR R4 Directory XML↔JSON conversion endpoint matching `CoreXml.Json.AspNetCore`.

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use corexml_http::{collect_bounded_body, parse_media_type};
use corexml_json::{XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json};
use http::StatusCode;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, VARY};

/// Options controlling [`FhirDirectoryBridge`].
#[derive(Debug, Clone)]
pub struct FhirBridgeOptions {
    /// Underlying FHIR XML↔JSON transcoding options and limits.
    pub transcode: XmlJsonTranscodeOptions,
    /// Maximum incoming payload byte length (default 16 MiB).
    pub max_body_bytes: usize,
}

impl Default for FhirBridgeOptions {
    fn default() -> Self {
        Self {
            transcode: XmlJsonTranscodeOptions {
                max_document_bytes: 16 * 1024 * 1024,
                max_buffered_bytes: 64 * 1024,
                ..XmlJsonTranscodeOptions::default()
            },
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

/// Stateless converter bridging `application/fhir+xml` and `application/fhir+json`.
#[derive(Debug, Clone)]
pub struct FhirDirectoryBridge {
    options: FhirBridgeOptions,
}

impl FhirDirectoryBridge {
    /// Creates a new [`FhirDirectoryBridge`].
    #[must_use]
    pub const fn new(options: FhirBridgeOptions) -> Self {
        Self { options }
    }

    /// Transcodes a FHIR R4 Directory request to the opposite representation (`XML -> JSON` or
    /// `JSON -> XML`), enforcing RFC 9110 §12.5.1 `Accept` negotiation and bounded body reads.
    pub async fn transcode(&self, req: Request) -> Response {
        if let Some(enc) = req.headers().get(CONTENT_ENCODING)
            && enc
                .to_str()
                .ok()
                .is_none_or(|e| !e.trim().eq_ignore_ascii_case("identity"))
        {
            return status_with_vary(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
        let Some(ct_str) = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        else {
            return status_with_vary(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        };
        let Ok(parsed) = parse_media_type(ct_str) else {
            return status_with_vary(StatusCode::UNSUPPORTED_MEDIA_TYPE);
        };
        for (k, v) in &parsed.params {
            match k.as_str() {
                "charset" if v.eq_ignore_ascii_case("utf-8") => {}
                "fhirversion" if v.trim() == "4.0" => {}
                _ => return status_with_vary(StatusCode::UNSUPPORTED_MEDIA_TYPE),
            }
        }
        let (to_json, target_ct) = match parsed.essence().as_str() {
            "application/fhir+xml" => (true, "application/fhir+json"),
            "application/fhir+json" => (false, "application/fhir+xml"),
            _ => return status_with_vary(StatusCode::UNSUPPORTED_MEDIA_TYPE),
        };
        if let Some(cl) = req
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            && cl > self.options.max_body_bytes as u64
        {
            return status_with_vary(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if let Some(accept_hdr) = req.headers().get(ACCEPT) {
            let Ok(accept_str) = accept_hdr.to_str() else {
                return status_with_vary(StatusCode::BAD_REQUEST);
            };
            if let Err(code) = negotiate_fhir_accept(accept_str, target_ct) {
                return status_with_vary(code);
            }
        }
        let raw = match collect_bounded_body(req.into_body(), self.options.max_body_bytes).await {
            Ok(b) => b,
            Err(err) => {
                let code = if err.kind == corexml_http::HttpXmlFailureKind::LimitExceeded {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                };
                return status_with_vary(code);
            }
        };
        let converted = if to_json {
            fhir_xml_to_json(raw.as_slice(), &self.options.transcode)
        } else {
            fhir_json_to_xml(raw.as_slice(), &self.options.transcode)
        };
        match converted {
            Ok(out) => Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    format!("{target_ct}; charset=utf-8; fhirVersion=4.0"),
                )
                .header(VARY, "Accept")
                .body(Body::from(out.as_slice().to_vec()))
                .unwrap_or_else(|_| status_with_vary(StatusCode::INTERNAL_SERVER_ERROR)),
            Err(_) => status_with_vary(StatusCode::BAD_REQUEST),
        }
    }
}

/// Validates an HTTP `Accept` header against `target_media_type` per RFC 9110 §12.5.1.
/// Returns `400` on invalid syntax or `q` value, `406` when excluded (`q=0`).
pub fn negotiate_fhir_accept(
    accept_header: &str,
    target_media_type: &str,
) -> Result<(), StatusCode> {
    let trimmed = accept_header.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let Some((tgt_type, tgt_sub)) = target_media_type.split_once('/') else {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut best_spec: Option<usize> = None;
    let mut best_q: f32 = 0.0;

    for raw_range in trimmed.split(',') {
        let range = raw_range.trim();
        if range.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let mut parts = range.split(';');
        let Some(media_part) = parts.next() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let Some((r_type, r_sub)) = media_part.trim().split_once('/') else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let r_type = r_type.trim().to_ascii_lowercase();
        let r_sub = r_sub.trim().to_ascii_lowercase();
        if r_type.is_empty() || r_sub.is_empty() || (r_type == "*" && r_sub != "*") {
            return Err(StatusCode::BAD_REQUEST);
        }

        let mut q: f32 = 1.0;
        let mut param_count: usize = 0;
        let mut param_matches = true;
        let mut saw_q = false;
        for param in parts {
            let p = param.trim();
            if p.is_empty() {
                continue;
            }
            let Some((k, v)) = p.split_once('=') else {
                return Err(StatusCode::BAD_REQUEST);
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "q" {
                q = parse_qvalue(val)?;
                saw_q = true;
            } else if !saw_q {
                param_count = param_count.saturating_add(1);
                let ok = match key.as_str() {
                    "charset" => val.eq_ignore_ascii_case("utf-8"),
                    "fhirversion" => val.trim() == "4.0",
                    _ => false,
                };
                if !ok {
                    param_matches = false;
                }
            }
        }
        if !param_matches {
            continue;
        }
        let base_spec = if r_type == tgt_type && r_sub == tgt_sub {
            3usize
        } else if r_type == tgt_type && r_sub == "*" {
            2usize
        } else if r_type == "*" && r_sub == "*" {
            1usize
        } else {
            continue;
        };
        let spec = base_spec.saturating_mul(16).saturating_add(param_count);
        match best_spec {
            None => {
                best_spec = Some(spec);
                best_q = q;
            }
            Some(cur) if spec > cur => {
                best_spec = Some(spec);
                best_q = q;
            }
            Some(cur) if spec == cur && q < best_q => {
                best_q = q;
            }
            _ => {}
        }
    }

    match best_spec {
        Some(_) if best_q > 0.0 => Ok(()),
        _ => Err(StatusCode::NOT_ACCEPTABLE),
    }
}

fn parse_qvalue(s: &str) -> Result<f32, StatusCode> {
    if s.is_empty() || s.len() > 5 {
        return Err(StatusCode::BAD_REQUEST);
    }
    if s == "1" || s == "1.0" || s == "1.00" || s == "1.000" {
        return Ok(1.0);
    }
    if s == "0" {
        return Ok(0.0);
    }
    let Some(frac) = s.strip_prefix("0.") else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    s.parse::<f32>().map_err(|_| StatusCode::BAD_REQUEST)
}

fn status_with_vary(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header(VARY, "Accept")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
