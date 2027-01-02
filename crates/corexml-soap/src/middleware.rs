//! Pre-dispatch Tower middleware (`WsSecurityLayer` / `WsSecurityService`) verifying SOAP
//! envelopes before inner handlers run and returning privacy-safe SOAP Faults on rejection.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use corexml_crypto::{XmlDecryptionKeyResolver, XmlTrustPolicy};
use corexml_http::{collect_bounded_body, parse_media_type};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body::Body;
use http_body_util::Full;
use tower_layer::Layer;
use tower_service::Service;

use crate::audit::{
    SoapSecurityAuditEvent, SoapSecurityAuditSink, emit_audit, sha256_hex_upper,
    strip_query_from_path,
};
use crate::envelope::SoapVersion;
use crate::error::{SoapSecurityFailureKind, build_soap_fault_xml};
use crate::protector::strip_security_header_from_envelope;
use crate::ws_security::{
    InMemorySoapReplayCache, SoapReplayCache, SoapValidationOptions, WsSecuritySoapProfile,
    validate_soap_envelope,
};

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// Tower [`Layer`] enforcing WS-Security verification prior to invoking downstream services.
#[deprecated(
    since = "0.2.0",
    note = "Use `corexml_soap::pipeline::{SoapEnvelopeAndWsaLayer, SecurityEnforcementLayer, WsaActionRouter}` with `corexml_http::streaming_mtom::MtomFramingLayer` instead."
)]
#[derive(Clone)]
pub struct WsSecurityLayer {
    profile: WsSecuritySoapProfile,
    trust_policy: Arc<dyn XmlTrustPolicy>,
    decryption_resolver: Option<Arc<dyn XmlDecryptionKeyResolver>>,
    replay_cache: Option<Arc<dyn SoapReplayCache>>,
    audit_sink: Option<Arc<dyn SoapSecurityAuditSink>>,
    strip_verified_security_header: bool,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

#[allow(deprecated)]
impl fmt::Debug for WsSecurityLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSecurityLayer")
            .field("allow_soap11", &self.profile.allow_soap11)
            .field("bsp11", &self.profile.bsp11_compliance)
            .finish()
    }
}

#[allow(deprecated)]
impl WsSecurityLayer {
    /// Creates a new [`WsSecurityLayer`] with the given profile, signer trust policy, and a
    /// bounded process-local [`InMemorySoapReplayCache`] active by default.
    ///
    /// Multi-node deployments should override this with a shared distributed cache via
    /// [`Self::with_replay_cache`].
    pub fn new(profile: WsSecuritySoapProfile, trust_policy: Arc<dyn XmlTrustPolicy>) -> Self {
        Self {
            profile,
            trust_policy,
            decryption_resolver: None,
            replay_cache: Some(Arc::new(InMemorySoapReplayCache::default())),
            audit_sink: None,
            strip_verified_security_header: false,
            clock: Arc::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0)
            }),
        }
    }

    /// Configures an optional decryption key resolver for `Decrypt-then-Verify`.
    #[must_use]
    pub fn with_decryption_resolver(mut self, resolver: Arc<dyn XmlDecryptionKeyResolver>) -> Self {
        self.decryption_resolver = Some(resolver);
        self
    }

    /// Configures an explicit SHA-256 replay cache (e.g., a shared distributed cache in
    /// multi-node deployments), replacing the default process-local cache.
    #[must_use]
    pub fn with_replay_cache(mut self, cache: Arc<dyn SoapReplayCache>) -> Self {
        self.replay_cache = Some(cache);
        self
    }

    /// Explicitly disables replay protection (intended strictly for stateless tests).
    #[must_use]
    pub fn without_replay_cache(mut self) -> Self {
        // corexml-lint: allow(CXML5013) -- explicit stateless/test-only opt-out method
        self.replay_cache = None;
        self
    }

    /// Overrides the wall-clock source (useful for deterministic testing).
    #[must_use]
    pub fn with_clock<F>(mut self, clock: F) -> Self
    where
        F: Fn() -> i64 + Send + Sync + 'static,
    {
        self.clock = Arc::new(clock);
        self
    }

    /// Configures an optional privacy-safe [`SoapSecurityAuditSink`].
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn SoapSecurityAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }

    /// Controls whether the verified `<wsse:Security>` header is stripped before forwarding
    /// the verified SOAP envelope to the inner service.
    #[must_use]
    pub const fn with_strip_verified_security_header(mut self, strip: bool) -> Self {
        self.strip_verified_security_header = strip;
        self
    }
}

#[allow(deprecated)]
impl<S> Layer<S> for WsSecurityLayer {
    type Service = WsSecurityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        WsSecurityService {
            inner,
            profile: self.profile.clone(),
            trust_policy: Arc::clone(&self.trust_policy),
            decryption_resolver: self.decryption_resolver.clone(),
            replay_cache: self.replay_cache.clone(),
            audit_sink: self.audit_sink.clone(),
            strip_verified_security_header: self.strip_verified_security_header,
            clock: Arc::clone(&self.clock),
        }
    }
}

/// Tower [`Service`] wrapping an inner HTTP service with pre-dispatch WS-Security checks.
#[deprecated(
    since = "0.2.0",
    note = "Use `corexml_soap::pipeline::{SoapEnvelopeAndWsaLayer, SecurityEnforcementLayer, WsaActionRouter}` with `corexml_http::streaming_mtom::MtomFramingLayer` instead."
)]
#[derive(Clone)]
pub struct WsSecurityService<S> {
    inner: S,
    profile: WsSecuritySoapProfile,
    trust_policy: Arc<dyn XmlTrustPolicy>,
    decryption_resolver: Option<Arc<dyn XmlDecryptionKeyResolver>>,
    replay_cache: Option<Arc<dyn SoapReplayCache>>,
    audit_sink: Option<Arc<dyn SoapSecurityAuditSink>>,
    strip_verified_security_header: bool,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
}

#[allow(deprecated)]
impl<S: fmt::Debug> fmt::Debug for WsSecurityService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WsSecurityService")
            .field("inner", &self.inner)
            .finish()
    }
}

#[allow(deprecated)]
impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for WsSecurityService<S>
where
    S: Service<Request<Full<Bytes>>, Response = Response<RespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Body + Unpin + Send + 'static,
    RespBody: Default + Send + 'static,
    RespBody: From<Full<Bytes>>,
{
    type Response = Response<RespBody>;
    type Error = S::Error;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let mut inner = self.inner.clone();
        let profile = self.profile.clone();
        let trust_policy = Arc::clone(&self.trust_policy);
        let decryption_resolver = self.decryption_resolver.clone();
        let replay_cache = self.replay_cache.clone();
        let audit_sink = self.audit_sink.clone();
        let strip_security = self.strip_verified_security_header;
        let clock = Arc::clone(&self.clock);

        Box::pin(async move {
            let started = Instant::now();
            let now_unix = clock();
            let (mut parts, body) = req.into_parts();
            let endpoint_path = Some(strip_query_from_path(parts.uri.path()));

            let Some(ct_str) = parts
                .headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
            else {
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "ws-security",
                        operation: "middleware",
                        succeeded: false,
                        stage: "preflight",
                        failure_kind: Some(SoapSecurityFailureKind::UnsupportedMediaType),
                        failure_code: Some("CXML_SOAP_MISSING_CONTENT_TYPE"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: now_unix,
                    },
                );
                return Ok(soap_fault_response(
                    SoapVersion::Soap12,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Sender",
                    "Missing Content-Type header.",
                ));
            };
            let Ok(parsed_ct) = parse_media_type(ct_str) else {
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "ws-security",
                        operation: "middleware",
                        succeeded: false,
                        stage: "preflight",
                        failure_kind: Some(SoapSecurityFailureKind::UnsupportedMediaType),
                        failure_code: Some("CXML_SOAP_INVALID_CONTENT_TYPE"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: now_unix,
                    },
                );
                return Ok(soap_fault_response(
                    SoapVersion::Soap12,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "Sender",
                    "Invalid Content-Type header.",
                ));
            };
            let essence = parsed_ct.essence();
            let is_soap12 = essence == "application/soap+xml";
            let is_soap11 = essence == "text/xml";
            if !is_soap12 && !(is_soap11 && profile.allow_soap11) {
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "ws-security",
                        operation: "middleware",
                        succeeded: false,
                        stage: "preflight",
                        failure_kind: Some(SoapSecurityFailureKind::UnsupportedMediaType),
                        failure_code: Some("CXML_SOAP_UNSUPPORTED_MEDIA_TYPE"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: now_unix,
                    },
                );
                return Ok(soap_fault_response(
                    SoapVersion::Soap12,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "VersionMismatch",
                    "Unsupported SOAP media type.",
                ));
            }
            let raw = match collect_bounded_body(body, profile.limits.max_envelope_bytes).await {
                Ok(b) => b,
                Err(_) => {
                    emit_audit(
                        audit_sink.as_deref(),
                        SoapSecurityAuditEvent {
                            component: "ws-security",
                            operation: "middleware",
                            succeeded: false,
                            stage: "preflight",
                            failure_kind: Some(SoapSecurityFailureKind::LimitExceeded),
                            failure_code: Some("CXML_SOAP_LIMIT_BYTES"),
                            endpoint_path,
                            algorithm_uri: None,
                            security_tier: None,
                            signer_thumbprint_sha256: None,
                            replay_key_hash_sha256: None,
                            trace_id: None,
                            elapsed_micros: started.elapsed().as_micros() as u64,
                            timestamp_unix: now_unix,
                        },
                    );
                    return Ok(soap_fault_response(
                        if is_soap11 {
                            SoapVersion::Soap11
                        } else {
                            SoapVersion::Soap12
                        },
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Sender",
                        "SOAP request exceeds size limit.",
                    ));
                }
            };

            let vopts = SoapValidationOptions {
                profile: &profile,
                signer_trust_policy: trust_policy.as_ref(),
                decryption_resolver: decryption_resolver.as_deref(),
                replay_cache: replay_cache.as_deref(),
                xua_trust_policy: None,
                xua_options: None,
                now_unix,
            };
            match validate_soap_envelope(raw.as_slice(), &vopts) {
                Ok(ctx) => {
                    let replay_hash = ctx
                        .message_id
                        .as_deref()
                        .map(|m| sha256_hex_upper(m.as_bytes()));
                    let forwarded_bytes = if strip_security {
                        match strip_security_header_from_envelope(
                            ctx.verified_envelope_xml.as_slice(),
                            &profile.limits,
                        ) {
                            Ok(stripped) => Bytes::copy_from_slice(stripped.as_slice()),
                            Err(_) => Bytes::copy_from_slice(ctx.verified_envelope_xml.as_slice()),
                        }
                    } else {
                        Bytes::copy_from_slice(ctx.verified_envelope_xml.as_slice())
                    };
                    emit_audit(
                        audit_sink.as_deref(),
                        SoapSecurityAuditEvent {
                            component: "ws-security",
                            operation: "middleware",
                            succeeded: true,
                            stage: "accepted",
                            failure_kind: None,
                            failure_code: None,
                            endpoint_path,
                            algorithm_uri: None,
                            security_tier: None,
                            signer_thumbprint_sha256: None,
                            replay_key_hash_sha256: replay_hash,
                            trace_id: None,
                            elapsed_micros: started.elapsed().as_micros() as u64,
                            timestamp_unix: now_unix,
                        },
                    );
                    parts.extensions.insert(Arc::new(ctx));
                    let next_req = Request::from_parts(parts, Full::new(forwarded_bytes));
                    inner.call(next_req).await
                }
                Err(err) => {
                    let stage = match err.kind {
                        SoapSecurityFailureKind::ReplayDetected => "replay",
                        SoapSecurityFailureKind::TimestampInvalid => "timestamp",
                        _ => "validate",
                    };
                    emit_audit(
                        audit_sink.as_deref(),
                        SoapSecurityAuditEvent {
                            component: "ws-security",
                            operation: "middleware",
                            succeeded: false,
                            stage,
                            failure_kind: Some(err.kind),
                            failure_code: Some(err.code),
                            endpoint_path,
                            algorithm_uri: None,
                            security_tier: None,
                            signer_thumbprint_sha256: None,
                            replay_key_hash_sha256: None,
                            trace_id: None,
                            elapsed_micros: started.elapsed().as_micros() as u64,
                            timestamp_unix: now_unix,
                        },
                    );
                    let (ver, status, code) = match err.kind {
                        SoapSecurityFailureKind::Soap11Unsupported => (
                            SoapVersion::Soap12,
                            StatusCode::BAD_REQUEST,
                            "VersionMismatch",
                        ),
                        SoapSecurityFailureKind::MustUnderstandNotUnderstood => (
                            if is_soap11 {
                                SoapVersion::Soap11
                            } else {
                                SoapVersion::Soap12
                            },
                            StatusCode::BAD_REQUEST,
                            "MustUnderstand",
                        ),
                        SoapSecurityFailureKind::ReplayDetected => (
                            if is_soap11 {
                                SoapVersion::Soap11
                            } else {
                                SoapVersion::Soap12
                            },
                            StatusCode::FORBIDDEN,
                            "Sender",
                        ),
                        _ => (
                            if is_soap11 {
                                SoapVersion::Soap11
                            } else {
                                SoapVersion::Soap12
                            },
                            StatusCode::UNAUTHORIZED,
                            "Sender",
                        ),
                    };
                    Ok(soap_fault_response(ver, status, code, err.code))
                }
            }
        })
    }
}

fn soap_fault_response<RespBody>(
    version: SoapVersion,
    status: StatusCode,
    fault_code: &str,
    reason: &str,
) -> Response<RespBody>
where
    RespBody: Default + From<Full<Bytes>>,
{
    let xml = build_soap_fault_xml(version, fault_code, None, reason, None);
    let ct = match version {
        SoapVersion::Soap12 => "application/soap+xml; charset=utf-8",
        SoapVersion::Soap11 => "text/xml; charset=utf-8",
    };
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ct)
        .body(RespBody::from(Full::new(Bytes::copy_from_slice(
            xml.as_slice(),
        ))))
        .unwrap_or_else(|_| Response::new(RespBody::default()))
}
