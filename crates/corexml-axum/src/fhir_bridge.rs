//! Stateless FHIR R4 Directory XML↔JSON conversion endpoint matching `CoreXml.Json.AspNetCore`,
//! with privacy-safe structured audit telemetry ([`FhirDirectoryAuditEvent`]) and zero dependency
//! on `corexml-crypto`.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use corexml_http::{ScrubbedBody, collect_bounded_body, parse_media_type};
use corexml_json::{XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json};
use http::StatusCode;
use http::header::{ACCEPT, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, VARY};

/// Structured `tracing` target used by [`FhirDirectoryBridge`] telemetry.
pub const COREXML_FHIR_BRIDGE_TELEMETRY_TARGET: &str = "corexml.fhir_bridge";

/// Privacy-safe structured audit event emitted by [`FhirDirectoryBridge`].
///
/// Contains strictly non-PHI HTTP routing and outcome metadata (direction, HTTP status code,
/// constant failure code, query-stripped endpoint path, trace ID, elapsed microseconds, and
/// UTC timestamp). Request/response bodies, query strings, identifiers, and clinical payloads
/// are never included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FhirDirectoryAuditEvent {
    /// Whether the directory transcoding request succeeded.
    pub succeeded: bool,
    /// Constant conversion direction label (`"xml-to-json"`, `"json-to-xml"`, or `"rejected"`).
    pub direction: &'static str,
    /// HTTP status code produced for the request.
    pub status_code: u16,
    /// Constant diagnostic failure code when `succeeded == false`, or `None` on success.
    pub failure_code: Option<&'static str>,
    /// HTTP request path with any query string stripped.
    pub endpoint_path: String,
    /// Optional distributed trace identifier associated with the request.
    pub trace_id: Option<String>,
    /// Elapsed request handling duration in microseconds.
    pub elapsed_micros: u64,
    /// UTC Unix timestamp (seconds) when the audit record was emitted.
    pub timestamp_unix: i64,
}

/// Sink receiving privacy-safe [`FhirDirectoryAuditEvent`] records from [`FhirDirectoryBridge`].
pub trait FhirDirectoryAuditSink: fmt::Debug + Send + Sync {
    /// Records a single audit event.
    fn record(&self, event: &FhirDirectoryAuditEvent);
}

/// Bounded thread-safe in-memory [`FhirDirectoryAuditSink`] for testing and audit inspection.
#[derive(Debug)]
pub struct CollectingFhirDirectoryAuditSink {
    max_events: usize,
    events: Mutex<Vec<FhirDirectoryAuditEvent>>,
}

impl Default for CollectingFhirDirectoryAuditSink {
    fn default() -> Self {
        Self::new(1024)
    }
}

impl CollectingFhirDirectoryAuditSink {
    /// Creates a bounded collecting sink retaining up to `max_events` records.
    #[must_use]
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(1),
            events: Mutex::new(Vec::new()),
        }
    }

    /// Returns a cloned snapshot of all collected audit events in emission order.
    #[must_use]
    pub fn snapshot(&self) -> Vec<FhirDirectoryAuditEvent> {
        self.events
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Returns the number of collected audit events.
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    /// Returns `true` when no audit events have been collected yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl FhirDirectoryAuditSink for CollectingFhirDirectoryAuditSink {
    fn record(&self, event: &FhirDirectoryAuditEvent) {
        if let Ok(mut guard) = self.events.lock() {
            if guard.len() >= self.max_events {
                guard.remove(0);
            }
            guard.push(event.clone());
        }
    }
}

/// Options controlling [`FhirDirectoryBridge`].
#[derive(Debug, Clone)]
pub struct FhirBridgeOptions {
    /// Underlying FHIR XML↔JSON transcoding options and limits.
    pub transcode: XmlJsonTranscodeOptions,
    /// Maximum incoming payload byte length (default 16 MiB).
    pub max_body_bytes: usize,
    /// Optional privacy-safe audit sink receiving request outcome telemetry.
    pub audit_sink: Option<Arc<dyn FhirDirectoryAuditSink>>,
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
            audit_sink: None,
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
        let sink = self.options.audit_sink.as_deref();
        let tracing_on = tracing::enabled!(target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET, tracing::Level::INFO)
            || tracing::enabled!(
                target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET,
                tracing::Level::WARN
            );
        let started = (sink.is_some() || tracing_on).then(Instant::now);
        // req.uri().path() strictly excludes query parameters.
        let endpoint_path = if sink.is_some() {
            req.uri().path().to_owned()
        } else {
            String::new()
        };

        if let Some(enc) = req.headers().get(CONTENT_ENCODING)
            && enc
                .to_str()
                .ok()
                .is_none_or(|e| !e.trim().eq_ignore_ascii_case("identity"))
        {
            return emit_and_status(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "rejected",
                "CXML_FHIR_UNSUPPORTED_ENCODING",
                &endpoint_path,
                started,
                sink,
            );
        }
        let Some(ct_str) = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
        else {
            return emit_and_status(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "rejected",
                "CXML_FHIR_MISSING_CONTENT_TYPE",
                &endpoint_path,
                started,
                sink,
            );
        };
        let Ok(parsed) = parse_media_type(ct_str) else {
            return emit_and_status(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "rejected",
                "CXML_FHIR_INVALID_CONTENT_TYPE",
                &endpoint_path,
                started,
                sink,
            );
        };
        for (k, v) in &parsed.params {
            match k.as_str() {
                "charset" if v.eq_ignore_ascii_case("utf-8") => {}
                "fhirversion" if v.trim() == "4.0" => {}
                _ => {
                    return emit_and_status(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "rejected",
                        "CXML_FHIR_UNSUPPORTED_MEDIA_TYPE",
                        &endpoint_path,
                        started,
                        sink,
                    );
                }
            }
        }
        let (to_json, direction, target_ct) = match parsed.essence().as_str() {
            "application/fhir+xml" => (true, "xml-to-json", "application/fhir+json"),
            "application/fhir+json" => (false, "json-to-xml", "application/fhir+xml"),
            _ => {
                return emit_and_status(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "rejected",
                    "CXML_FHIR_UNSUPPORTED_MEDIA_TYPE",
                    &endpoint_path,
                    started,
                    sink,
                );
            }
        };
        let expected_len = if let Some(cl_hdr) = req.headers().get(CONTENT_LENGTH) {
            let Some(cl) = cl_hdr
                .to_str()
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
            else {
                return emit_and_status(
                    StatusCode::BAD_REQUEST,
                    direction,
                    "CXML_FHIR_INVALID_CONTENT_LENGTH",
                    &endpoint_path,
                    started,
                    sink,
                );
            };
            if cl > self.options.max_body_bytes as u64 {
                return emit_and_status(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    direction,
                    "CXML_FHIR_PAYLOAD_TOO_LARGE",
                    &endpoint_path,
                    started,
                    sink,
                );
            }
            usize::try_from(cl).ok()
        } else {
            None
        };
        if let Some(accept_hdr) = req.headers().get(ACCEPT) {
            let Ok(accept_str) = accept_hdr.to_str() else {
                return emit_and_status(
                    StatusCode::BAD_REQUEST,
                    direction,
                    "CXML_FHIR_INVALID_ACCEPT",
                    &endpoint_path,
                    started,
                    sink,
                );
            };
            if let Err(code) = negotiate_fhir_accept(accept_str, target_ct) {
                let failure_code = if code == StatusCode::NOT_ACCEPTABLE {
                    "CXML_FHIR_NOT_ACCEPTABLE"
                } else {
                    "CXML_FHIR_INVALID_ACCEPT"
                };
                return emit_and_status(
                    code,
                    direction,
                    failure_code,
                    &endpoint_path,
                    started,
                    sink,
                );
            }
        }
        let raw = match collect_bounded_body(req.into_body(), self.options.max_body_bytes).await {
            Ok(b) => b,
            Err(err) => {
                let (code, failure_code) =
                    if err.kind == corexml_http::HttpXmlFailureKind::LimitExceeded {
                        (StatusCode::PAYLOAD_TOO_LARGE, "CXML_FHIR_PAYLOAD_TOO_LARGE")
                    } else {
                        (StatusCode::BAD_REQUEST, "CXML_FHIR_BODY_READ_FAILED")
                    };
                return emit_and_status(
                    code,
                    direction,
                    failure_code,
                    &endpoint_path,
                    started,
                    sink,
                );
            }
        };
        if expected_len.is_some_and(|exp| raw.len() != exp) {
            return emit_and_status(
                StatusCode::BAD_REQUEST,
                direction,
                "CXML_FHIR_CONTENT_LENGTH_MISMATCH",
                &endpoint_path,
                started,
                sink,
            );
        }
        let converted = if to_json {
            fhir_xml_to_json(raw.as_slice(), &self.options.transcode)
        } else {
            fhir_json_to_xml(raw.as_slice(), &self.options.transcode)
        };
        match converted {
            Ok(out) => {
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        format!("{target_ct}; charset=utf-8; fhirVersion=4.0"),
                    )
                    .header(VARY, "Accept")
                    .body(Body::new(ScrubbedBody::new(out)))
                    .unwrap_or_else(|_| status_with_vary(StatusCode::INTERNAL_SERVER_ERROR));
                let status = resp.status();
                if status.is_success() {
                    emit_fhir_audit(
                        true,
                        direction,
                        status.as_u16(),
                        None,
                        &endpoint_path,
                        started,
                        sink,
                    );
                } else {
                    emit_fhir_audit(
                        false,
                        direction,
                        status.as_u16(),
                        Some("CXML_FHIR_RESPONSE_BUILD_FAILED"),
                        &endpoint_path,
                        started,
                        sink,
                    );
                }
                resp
            }
            Err(_) => emit_and_status(
                StatusCode::BAD_REQUEST,
                direction,
                "CXML_FHIR_TRANSCODE_FAILED",
                &endpoint_path,
                started,
                sink,
            ),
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
        let Some((raw_type, raw_sub)) = media_part.trim().split_once('/') else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let r_type = raw_type.trim();
        let r_sub = raw_sub.trim();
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
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("q") {
                q = parse_qvalue(val)?;
                saw_q = true;
            } else if !saw_q {
                param_count = param_count.saturating_add(1);
                let ok = if key.eq_ignore_ascii_case("charset") {
                    val.eq_ignore_ascii_case("utf-8")
                } else if key.eq_ignore_ascii_case("fhirversion") {
                    val.trim() == "4.0"
                } else {
                    false
                };
                if !ok {
                    param_matches = false;
                }
            }
        }
        if !param_matches {
            continue;
        }
        let base_spec =
            if r_type.eq_ignore_ascii_case(tgt_type) && r_sub.eq_ignore_ascii_case(tgt_sub) {
                3usize
            } else if r_type.eq_ignore_ascii_case(tgt_type) && r_sub == "*" {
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

fn emit_and_status(
    status: StatusCode,
    direction: &'static str,
    failure_code: &'static str,
    endpoint_path: &str,
    started: Option<Instant>,
    sink: Option<&dyn FhirDirectoryAuditSink>,
) -> Response {
    emit_fhir_audit(
        false,
        direction,
        status.as_u16(),
        Some(failure_code),
        endpoint_path,
        started,
        sink,
    );
    status_with_vary(status)
}

fn emit_fhir_audit(
    succeeded: bool,
    direction: &'static str,
    status_code: u16,
    failure_code: Option<&'static str>,
    endpoint_path: &str,
    started: Option<Instant>,
    sink: Option<&dyn FhirDirectoryAuditSink>,
) {
    let tracing_on = if succeeded {
        tracing::enabled!(target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET, tracing::Level::INFO)
    } else {
        tracing::enabled!(target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET, tracing::Level::WARN)
    };
    if sink.is_none() && !tracing_on {
        return;
    }
    let elapsed_micros = started
        .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    if tracing_on {
        if succeeded {
            tracing::info!(
                target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET,
                direction = direction,
                outcome = "succeeded",
                status_code = status_code,
                elapsed_micros = elapsed_micros,
                "corexml_fhir_bridge_request"
            );
        } else {
            tracing::warn!(
                target: COREXML_FHIR_BRIDGE_TELEMETRY_TARGET,
                direction = direction,
                outcome = "failed",
                status_code = status_code,
                failure_code = failure_code.unwrap_or(""),
                elapsed_micros = elapsed_micros,
                "corexml_fhir_bridge_request"
            );
        }
    }
    if let Some(s) = sink {
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        let event = FhirDirectoryAuditEvent {
            succeeded,
            direction,
            status_code,
            failure_code,
            endpoint_path: endpoint_path.to_owned(),
            trace_id: None,
            elapsed_micros,
            timestamp_unix,
        };
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            s.record(&event);
        }));
    }
}

fn status_with_vary(status: StatusCode) -> Response {
    Response::builder()
        .status(status)
        .header(VARY, "Accept")
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
