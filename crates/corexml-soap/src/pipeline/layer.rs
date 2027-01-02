//! Generic Layer 3–5 type-state Tower pipeline and WS-Addressing action router.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use corexml_http::streaming_mtom::{
    AttachmentHandle, FramedSoapMessage, MtomBody, MtomError, OutboundPart,
};
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame};
use tower_layer::Layer;
use tower_service::Service;
use tracing::warn;

use crate::audit::{
    SoapSecurityAuditEvent, SoapSecurityAuditSink, current_unix_secs, emit_audit, sha256_hex_upper,
    strip_query_from_path,
};
use crate::error::SoapSecurityFailureKind;

use super::envelope::{HeaderBlock, SoapEnvelopeConfig, parse_soap_envelope};
use super::fault::{SoapFault, parse_soap_fault};
use super::qname::{QName, SOAP_1_2_CONTENT_TYPE, WSA_NS};
use super::quotas::SoapQuotas;
use super::wsa::WsAddressingHeaders;

/// Structured `tracing` target used by [`SoapPipelineTelemetry`].
pub const COREXML_SOAP_PIPELINE_TELEMETRY_TARGET: &str = "corexml.soap.pipeline";

/// Point-in-time snapshot of process-wide [`SoapPipelineTelemetry`] counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SoapPipelineTelemetrySnapshot {
    /// Successful SOAP 1.2 envelope / WSA Layer 3 dispatches.
    pub requests_ok: u64,
    /// Rejected SOAP 1.2 envelope / WSA Layer 3 faults.
    pub requests_fault: u64,
}

#[repr(align(64))]
struct CachePaddedAtomicU64(AtomicU64);

impl CachePaddedAtomicU64 {
    const fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }

    #[inline]
    fn fetch_add(&self, v: u64, ord: Ordering) -> u64 {
        self.0.fetch_add(v, ord)
    }

    #[inline]
    fn load(&self, ord: Ordering) -> u64 {
        self.0.load(ord)
    }
}

static PIPELINE_REQUESTS_OK: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);
static PIPELINE_REQUESTS_FAULT: CachePaddedAtomicU64 = CachePaddedAtomicU64::new(0);

/// Privacy-safe, listener-gated operational telemetry for [`SoapEnvelopeAndWsaLayer`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SoapPipelineTelemetry;

impl SoapPipelineTelemetry {
    /// Returns `true` if a `tracing` subscriber is listening on
    /// [`COREXML_SOAP_PIPELINE_TELEMETRY_TARGET`].
    #[must_use]
    pub fn is_tracing_enabled() -> bool {
        tracing::enabled!(target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET, tracing::Level::INFO)
            || tracing::enabled!(
                target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET,
                tracing::Level::WARN
            )
    }

    /// Starts a wall-clock timer strictly when a `tracing` subscriber is active.
    #[must_use]
    pub fn start_timer() -> Option<Instant> {
        Self::is_tracing_enabled().then(Instant::now)
    }

    /// Records a successful SOAP 1.2 pipeline dispatch.
    pub fn record_ok(started: Option<Instant>) {
        PIPELINE_REQUESTS_OK.fetch_add(1, Ordering::Relaxed);
        if tracing::enabled!(target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET, tracing::Level::INFO) {
            let elapsed_micros = started
                .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            tracing::info!(
                target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET,
                outcome = "succeeded",
                elapsed_micros = elapsed_micros,
                "corexml_soap_pipeline_dispatch"
            );
        }
    }

    /// Records a SOAP 1.2 pipeline fault rejection with strictly low-cardinality non-PHI fields.
    pub fn record_fault(fault_code: &'static str, started: Option<Instant>) {
        PIPELINE_REQUESTS_FAULT.fetch_add(1, Ordering::Relaxed);
        if tracing::enabled!(target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET, tracing::Level::WARN) {
            let elapsed_micros = started
                .map(|t| u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            tracing::warn!(
                target: COREXML_SOAP_PIPELINE_TELEMETRY_TARGET,
                outcome = "fault",
                fault_code = fault_code,
                elapsed_micros = elapsed_micros,
                "corexml_soap_pipeline_dispatch"
            );
        }
    }

    /// Returns a point-in-time [`SoapPipelineTelemetrySnapshot`].
    #[must_use]
    pub fn snapshot() -> SoapPipelineTelemetrySnapshot {
        SoapPipelineTelemetrySnapshot {
            requests_ok: PIPELINE_REQUESTS_OK.load(Ordering::Relaxed),
            requests_fault: PIPELINE_REQUESTS_FAULT.load(Ordering::Relaxed),
        }
    }
}

/// Boxed `Send` future alias shared across pipeline traits and handlers.
pub use corexml_http::streaming_mtom::BoxFuture;

/// Destructured fields of a [`ParsedSoapRequest`].
#[derive(Debug, Clone)]
pub struct ParsedSoapRequestParts {
    /// Validated WS-Addressing 1.0 headers.
    pub wsa: WsAddressingHeaders,
    /// Direct child blocks of `<s:Header>`.
    pub header_blocks: Vec<HeaderBlock>,
    /// Mandatory header block QNames deferred to Layer 4.
    pub deferred_must_understand: Vec<QName>,
    /// Original bounded root SOAP 1.2 envelope XML bytes.
    pub root_xml: Bytes,
    /// Raw inner XML bytes of `<s:Body>`.
    pub body_xml: Bytes,
    /// Spooled MTOM/XOP binary attachment handles.
    pub attachments: Vec<AttachmentHandle>,
    /// Original HTTP `Content-Type` header value.
    pub content_type: String,
}

/// Output of Layer 3 (`SoapEnvelopeAndWsaLayer`), carrying validated SOAP 1.2 and
/// WS-Addressing 1.0 metadata alongside the untouched root envelope bytes for Layer 4
/// Exc-C14N / XMLDSig verification.
#[derive(Debug, Clone)]
pub struct ParsedSoapRequest {
    wsa: WsAddressingHeaders,
    header_blocks: Vec<HeaderBlock>,
    deferred_must_understand: Vec<QName>,
    root_xml: Bytes,
    body_xml: Bytes,
    attachments: Vec<AttachmentHandle>,
    content_type: String,
}

impl ParsedSoapRequest {
    pub(crate) fn new(parts: ParsedSoapRequestParts) -> Self {
        Self {
            wsa: parts.wsa,
            header_blocks: parts.header_blocks,
            deferred_must_understand: parts.deferred_must_understand,
            root_xml: parts.root_xml,
            body_xml: parts.body_xml,
            attachments: parts.attachments,
            content_type: parts.content_type,
        }
    }

    /// Constructs a [`ParsedSoapRequest`] for unit/integration tests when the
    /// `test-utils` feature is enabled.
    #[cfg(feature = "test-utils")]
    #[must_use]
    pub fn for_testing(
        wsa: WsAddressingHeaders,
        header_blocks: Vec<HeaderBlock>,
        deferred_must_understand: Vec<QName>,
        root_xml: Bytes,
        body_xml: Bytes,
        attachments: Vec<AttachmentHandle>,
        content_type: String,
    ) -> Self {
        Self {
            wsa,
            header_blocks,
            deferred_must_understand,
            root_xml,
            body_xml,
            attachments,
            content_type,
        }
    }

    /// Returns the validated WS-Addressing 1.0 headers.
    #[must_use]
    pub fn wsa(&self) -> &WsAddressingHeaders {
        &self.wsa
    }

    /// Returns all direct child blocks of `<s:Header>`.
    #[must_use]
    pub fn header_blocks(&self) -> &[HeaderBlock] {
        &self.header_blocks
    }

    /// Returns the QNames of mandatory headers whose enforcement was deferred to Layer 4.
    #[must_use]
    pub fn deferred_must_understand(&self) -> &[QName] {
        &self.deferred_must_understand
    }

    /// Returns the original bounded root SOAP 1.2 XML envelope bytes.
    #[must_use]
    pub fn root_xml(&self) -> &Bytes {
        &self.root_xml
    }

    /// Returns the raw inner XML bytes of `<s:Body>`.
    #[must_use]
    pub fn body_xml(&self) -> &Bytes {
        &self.body_xml
    }

    /// Returns the spooled MTOM/XOP attachment handles.
    #[must_use]
    pub fn attachments(&self) -> &[AttachmentHandle] {
        &self.attachments
    }

    /// Returns the inbound HTTP `Content-Type` header value.
    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// Returns `true` if this envelope carries a SOAP 1.2 `<s:Fault>` body.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        parse_soap_fault(&self.root_xml, &SoapQuotas::default()).is_ok()
    }

    /// Parses this envelope as a structured [`SoapFault`] when `<s:Body>` contains a
    /// SOAP 1.2 Fault, returning `Ok(None)` for non-fault envelopes.
    pub fn parse_fault(&self, quotas: &SoapQuotas) -> Result<Option<SoapFault>, SoapFault> {
        let trimmed = super::envelope::strip_xml_decl(self.body_xml.as_ref());
        let Ok(s) = std::str::from_utf8(trimmed) else {
            return Ok(None);
        };
        let s = s.trim_start();
        let Some(after_lt) = s.strip_prefix('<') else {
            return Ok(None);
        };
        let end = after_lt
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let qname = after_lt.get(..end).unwrap_or("");
        let local = qname.split_once(':').map_or(qname, |(_, l)| l);
        if local != "Fault" {
            return Ok(None);
        }
        parse_soap_fault(&self.root_xml, quotas).map(Some)
    }

    /// Consumes this request and returns its owned components.
    #[must_use]
    pub fn into_parts(self) -> ParsedSoapRequestParts {
        ParsedSoapRequestParts {
            wsa: self.wsa,
            header_blocks: self.header_blocks,
            deferred_must_understand: self.deferred_must_understand,
            root_xml: self.root_xml,
            body_xml: self.body_xml,
            attachments: self.attachments,
            content_type: self.content_type,
        }
    }
}

/// Parses a [`FramedSoapMessage`] into a [`ParsedSoapRequest`] according to `config`.
pub(crate) fn parse_framed_request(
    framed: FramedSoapMessage,
    config: &SoapEnvelopeConfig,
) -> Result<ParsedSoapRequest, SoapFault> {
    let parsed = parse_soap_envelope(&framed.root_xml, config)?;
    if config.validate_http_action_header
        && !parsed.wsa.action.is_empty()
        && let Some(http_action) = extract_http_content_type_action(&framed.content_type)?
        && !http_action.is_empty()
        && http_action != parsed.wsa.action
    {
        return Err(SoapFault::invalid_addressing_header(
            Some(QName::new(WSA_NS, "Action")),
            "HTTP Content-Type action parameter does not match wsa:Action header",
        ));
    }
    Ok(ParsedSoapRequest::new(ParsedSoapRequestParts {
        wsa: parsed.wsa,
        header_blocks: parsed.header_blocks,
        deferred_must_understand: parsed.deferred_must_understand,
        root_xml: framed.root_xml,
        body_xml: parsed.body_xml,
        attachments: framed.attachments,
        content_type: framed.content_type,
    }))
}

fn extract_http_content_type_action(content_type: &str) -> Result<Option<String>, SoapFault> {
    let Ok(parsed) = corexml_http::parse_media_type(content_type) else {
        return Ok(None);
    };
    let essence = parsed.essence();
    if essence == "application/soap+xml" {
        return Ok(parsed.param("action").map(str::to_owned));
    }
    if essence == "multipart/related" {
        let top_action = parsed.param("action").map(str::to_owned);
        let start_info_action = parsed
            .param("start-info")
            .and_then(|si| corexml_http::parse_media_type(si).ok())
            .and_then(|inner| inner.param("action").map(str::to_owned));
        return match (top_action, start_info_action) {
            (Some(top), Some(si)) if top != si => Err(SoapFault::invalid_addressing_header(
                Some(QName::new(WSA_NS, "Action")),
                "Conflicting action parameters in multipart/related Content-Type and start-info",
            )),
            (Some(top), _) => Ok(Some(top)),
            (None, Some(si)) => Ok(Some(si)),
            (None, None) => Ok(None),
        };
    }
    Ok(None)
}

/// Layer 3 Tower [`Layer`] enforcing hardened SOAP 1.2 envelope parsing,
/// WS-Addressing 1.0 validation, and `mustUnderstand` routing.
#[derive(Debug, Clone)]
pub struct SoapEnvelopeAndWsaLayer {
    config: SoapEnvelopeConfig,
}

impl SoapEnvelopeAndWsaLayer {
    /// Creates a new Layer 3 with the provided `quotas` and default deferred headers
    /// (`{wsse}Security`).
    #[must_use]
    pub fn new(quotas: SoapQuotas) -> Self {
        Self {
            config: SoapEnvelopeConfig {
                quotas,
                ..SoapEnvelopeConfig::default()
            },
        }
    }

    /// Creates a new Layer 3 using [`SoapEnvelopeConfig::default()`].
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            config: SoapEnvelopeConfig::default(),
        }
    }

    /// Creates a new Layer 3 with a full [`SoapEnvelopeConfig`].
    #[must_use]
    pub fn with_config(config: SoapEnvelopeConfig) -> Self {
        Self { config }
    }

    /// Replaces the list of mandatory header QNames deferred to Layer 4.
    #[must_use]
    pub fn with_deferred_headers(mut self, deferred_must_understand: Vec<QName>) -> Self {
        self.config.deferred_must_understand = deferred_must_understand;
        self
    }

    /// Returns the active [`SoapEnvelopeConfig`].
    #[must_use]
    pub fn config(&self) -> &SoapEnvelopeConfig {
        &self.config
    }
}

impl Default for SoapEnvelopeAndWsaLayer {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl<S> Layer<S> for SoapEnvelopeAndWsaLayer {
    type Service = SoapEnvelopeAndWsaService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        SoapEnvelopeAndWsaService {
            inner,
            config: Arc::new(self.config.clone()),
        }
    }
}

/// Tower [`Service`] produced by [`SoapEnvelopeAndWsaLayer`].
#[derive(Debug, Clone)]
pub struct SoapEnvelopeAndWsaService<S> {
    inner: S,
    config: Arc<SoapEnvelopeConfig>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for SoapEnvelopeAndWsaService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: From<Bytes> + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = Arc::clone(&self.config);

        Box::pin(async move {
            let started = SoapPipelineTelemetry::start_timer();
            let Some(framed) = req.extensions_mut().remove::<FramedSoapMessage>() else {
                let fault =
                    SoapFault::receiver(None, "missing FramedSoapMessage request extension");
                SoapPipelineTelemetry::record_fault(fault.code.as_local_name(), started);
                warn!(code = %fault.code, "Layer 3 rejected request without FramedSoapMessage");
                return Ok(fault.into_http_response());
            };

            match parse_framed_request(framed, &config) {
                Ok(parsed) => {
                    SoapPipelineTelemetry::record_ok(started);
                    req.extensions_mut().insert(parsed);
                    inner.call(req).await
                }
                Err(fault) => {
                    SoapPipelineTelemetry::record_fault(fault.code.as_local_name(), started);
                    warn!(
                        code = %fault.code,
                        subcode = ?fault.subcode,
                        reason = %fault.reason,
                        "SOAP 1.2 envelope / WSA layer rejected request"
                    );
                    Ok(fault.into_http_response())
                }
            }
        })
    }
}

/// Output of a [`SoapAuthenticator`] verifying Layer 4 security headers.
#[derive(Debug, Clone)]
pub struct AuthVerification<A> {
    /// Authenticated application/security context (e.g., `TefcaXuaContext`).
    pub context: A,
    /// Mandatory header block QNames verified and understood by the authenticator.
    pub understood_headers: Vec<QName>,
}

/// Pluggable async authenticator executed by [`SecurityEnforcementLayer`].
pub trait SoapAuthenticator<P, A>: Send + Sync + 'static {
    /// Verifies `parsed` against transport peer `peer` and returns the authenticated context
    /// together with all deferred `mustUnderstand` header QNames it processed.
    fn authenticate<'a>(
        &'a self,
        peer: &'a P,
        parsed: &'a ParsedSoapRequest,
    ) -> BoxFuture<'a, Result<AuthVerification<A>, SoapFault>>;
}

/// Destructured fields of an [`AuthenticatedSoapRequest`].
#[derive(Debug, Clone)]
pub struct AuthenticatedSoapRequestParts<P, A> {
    /// Verified transport peer context from Layer 1.
    pub peer: P,
    /// Validated WS-Addressing 1.0 headers from Layer 3.
    pub wsa: WsAddressingHeaders,
    /// Verified security/auth context from Layer 4.
    pub auth: A,
    /// Direct child blocks of `<s:Header>`.
    pub header_blocks: Vec<HeaderBlock>,
    /// Original bounded root SOAP 1.2 envelope XML bytes.
    pub root_xml: Bytes,
    /// Raw inner XML bytes of `<s:Body>`.
    pub body_xml: Bytes,
    /// Spooled MTOM/XOP binary attachment handles.
    pub attachments: Vec<AttachmentHandle>,
    /// Original HTTP `Content-Type` header value.
    pub content_type: String,
}

/// Proof-bearing request minted **exclusively** by [`SecurityEnforcementLayer`].
///
/// Its constructor is strictly `pub(crate)` (even with `test-utils` enabled) so downstream
/// crates cannot bypass Layer 4 security verification to invoke [`WsaActionRouter`] handlers.
#[derive(Debug, Clone)]
pub struct AuthenticatedSoapRequest<P, A> {
    peer: P,
    wsa: WsAddressingHeaders,
    auth: A,
    header_blocks: Vec<HeaderBlock>,
    root_xml: Bytes,
    body_xml: Bytes,
    attachments: Vec<AttachmentHandle>,
    content_type: String,
}

impl<P, A> AuthenticatedSoapRequest<P, A> {
    pub(crate) fn new(parts: AuthenticatedSoapRequestParts<P, A>) -> Self {
        Self {
            peer: parts.peer,
            wsa: parts.wsa,
            auth: parts.auth,
            header_blocks: parts.header_blocks,
            root_xml: parts.root_xml,
            body_xml: parts.body_xml,
            attachments: parts.attachments,
            content_type: parts.content_type,
        }
    }

    /// Returns the verified transport peer context.
    #[must_use]
    pub fn peer(&self) -> &P {
        &self.peer
    }

    /// Returns the validated WS-Addressing 1.0 headers.
    #[must_use]
    pub fn wsa(&self) -> &WsAddressingHeaders {
        &self.wsa
    }

    /// Returns the verified security/authentication context.
    #[must_use]
    pub fn auth(&self) -> &A {
        &self.auth
    }

    /// Returns all direct child blocks of `<s:Header>`.
    #[must_use]
    pub fn header_blocks(&self) -> &[HeaderBlock] {
        &self.header_blocks
    }

    /// Returns the original bounded root SOAP 1.2 envelope XML bytes.
    #[must_use]
    pub fn root_xml(&self) -> &Bytes {
        &self.root_xml
    }

    /// Returns the raw inner XML bytes of `<s:Body>`.
    #[must_use]
    pub fn body_xml(&self) -> &Bytes {
        &self.body_xml
    }

    /// Returns the spooled MTOM/XOP attachment handles.
    #[must_use]
    pub fn attachments(&self) -> &[AttachmentHandle] {
        &self.attachments
    }

    /// Returns the inbound HTTP `Content-Type` header value.
    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// Returns `true` if this envelope carries a SOAP 1.2 `<s:Fault>` body.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        parse_soap_fault(&self.root_xml, &SoapQuotas::default()).is_ok()
    }

    /// Parses this envelope as a structured [`SoapFault`] when `<s:Body>` contains a
    /// SOAP 1.2 Fault, returning `Ok(None)` for non-fault envelopes.
    pub fn parse_fault(&self, quotas: &SoapQuotas) -> Result<Option<SoapFault>, SoapFault> {
        let trimmed = super::envelope::strip_xml_decl(self.body_xml.as_ref());
        let Ok(s) = std::str::from_utf8(trimmed) else {
            return Ok(None);
        };
        let s = s.trim_start();
        let Some(after_lt) = s.strip_prefix('<') else {
            return Ok(None);
        };
        let end = after_lt
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let qname = after_lt.get(..end).unwrap_or("");
        let local = qname.split_once(':').map_or(qname, |(_, l)| l);
        if local != "Fault" {
            return Ok(None);
        }
        parse_soap_fault(&self.root_xml, quotas).map(Some)
    }

    /// Consumes this request and returns its owned components.
    #[must_use]
    pub fn into_parts(self) -> AuthenticatedSoapRequestParts<P, A> {
        AuthenticatedSoapRequestParts {
            peer: self.peer,
            wsa: self.wsa,
            auth: self.auth,
            header_blocks: self.header_blocks,
            root_xml: self.root_xml,
            body_xml: self.body_xml,
            attachments: self.attachments,
            content_type: self.content_type,
        }
    }
}

/// Layer 4 Tower [`Layer`] enforcing peer presence, authentication via `Auth`,
/// and coverage of every deferred `mustUnderstand` header QName before minting
/// [`AuthenticatedSoapRequest<P, A>`].
pub struct SecurityEnforcementLayer<P, A, Auth> {
    authenticator: Arc<Auth>,
    audit_sink: Option<Arc<dyn SoapSecurityAuditSink>>,
    _marker: PhantomData<fn() -> (P, A)>,
}

impl<P, A, Auth> std::fmt::Debug for SecurityEnforcementLayer<P, A, Auth>
where
    Auth: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityEnforcementLayer")
            .field("authenticator", &self.authenticator)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl<P, A, Auth> Clone for SecurityEnforcementLayer<P, A, Auth> {
    fn clone(&self) -> Self {
        Self {
            authenticator: Arc::clone(&self.authenticator),
            audit_sink: self.audit_sink.clone(),
            _marker: PhantomData,
        }
    }
}

impl<P, A, Auth> SecurityEnforcementLayer<P, A, Auth> {
    /// Creates a new [`SecurityEnforcementLayer`] backed by `authenticator`.
    #[must_use]
    pub fn new(authenticator: Arc<Auth>) -> Self {
        Self {
            authenticator,
            audit_sink: None,
            _marker: PhantomData,
        }
    }

    /// Attaches an optional privacy-safe [`SoapSecurityAuditSink`] to record Layer 4 decisions.
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn SoapSecurityAuditSink>) -> Self {
        self.audit_sink = Some(sink);
        self
    }
}

impl<S, P, A, Auth> Layer<S> for SecurityEnforcementLayer<P, A, Auth> {
    type Service = SecurityEnforcementService<S, P, A, Auth>;

    fn layer(&self, inner: S) -> Self::Service {
        SecurityEnforcementService {
            inner,
            authenticator: Arc::clone(&self.authenticator),
            audit_sink: self.audit_sink.clone(),
            _marker: PhantomData,
        }
    }
}

/// Tower [`Service`] produced by [`SecurityEnforcementLayer`].
pub struct SecurityEnforcementService<S, P, A, Auth> {
    inner: S,
    authenticator: Arc<Auth>,
    audit_sink: Option<Arc<dyn SoapSecurityAuditSink>>,
    _marker: PhantomData<fn() -> (P, A)>,
}

impl<S, P, A, Auth> std::fmt::Debug for SecurityEnforcementService<S, P, A, Auth>
where
    S: std::fmt::Debug,
    Auth: std::fmt::Debug,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityEnforcementService")
            .field("inner", &self.inner)
            .field("authenticator", &self.authenticator)
            .field("has_audit_sink", &self.audit_sink.is_some())
            .finish()
    }
}

impl<S: Clone, P, A, Auth> Clone for SecurityEnforcementService<S, P, A, Auth> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            authenticator: Arc::clone(&self.authenticator),
            audit_sink: self.audit_sink.clone(),
            _marker: PhantomData,
        }
    }
}

impl<S, P, A, Auth, ReqBody, ResBody> Service<Request<ReqBody>>
    for SecurityEnforcementService<S, P, A, Auth>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    P: Clone + Send + Sync + 'static,
    A: Clone + Send + Sync + 'static,
    Auth: SoapAuthenticator<P, A>,
    ReqBody: Send + 'static,
    ResBody: From<Bytes> + Send + 'static,
{
    type Response = Response<ResBody>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let authenticator = Arc::clone(&self.authenticator);
        let audit_sink = self.audit_sink.clone();

        Box::pin(async move {
            let started = Instant::now();
            let endpoint_path = Some(strip_query_from_path(req.uri().path()));
            let Some(peer) = req.extensions_mut().remove::<P>() else {
                let fault = SoapFault::receiver(None, "missing verified peer context extension");
                warn!(code = %fault.code, "Layer 4 rejected request without peer context");
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "soap-pipeline",
                        operation: "layer4-auth",
                        succeeded: false,
                        stage: "preflight",
                        failure_kind: Some(SoapSecurityFailureKind::SecurityViolation),
                        failure_code: Some("CXML_PIPELINE_MISSING_PEER"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: current_unix_secs(),
                    },
                );
                return Ok(fault.into_http_response());
            };

            let Some(parsed) = req.extensions_mut().remove::<ParsedSoapRequest>() else {
                let fault = SoapFault::receiver(None, "missing ParsedSoapRequest extension");
                warn!(code = %fault.code, "Layer 4 rejected request without ParsedSoapRequest");
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "soap-pipeline",
                        operation: "layer4-auth",
                        succeeded: false,
                        stage: "preflight",
                        failure_kind: Some(SoapSecurityFailureKind::InvalidMessage),
                        failure_code: Some("CXML_PIPELINE_MISSING_PARSED_SOAP"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: None,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: current_unix_secs(),
                    },
                );
                return Ok(fault.into_http_response());
            };

            let replay_key_hash = if parsed.wsa().message_id.is_empty() {
                None
            } else {
                Some(sha256_hex_upper(parsed.wsa().message_id.as_bytes()))
            };

            let verification = match authenticator.authenticate(&peer, &parsed).await {
                Ok(v) => v,
                Err(fault) => {
                    warn!(
                        code = %fault.code,
                        subcode = ?fault.subcode,
                        reason = %fault.reason,
                        "Layer 4 authenticator rejected request"
                    );
                    emit_audit(
                        audit_sink.as_deref(),
                        SoapSecurityAuditEvent {
                            component: "soap-pipeline",
                            operation: "layer4-auth",
                            succeeded: false,
                            stage: "authenticate",
                            failure_kind: Some(SoapSecurityFailureKind::SecurityViolation),
                            failure_code: Some("CXML_PIPELINE_AUTH_REJECTED"),
                            endpoint_path,
                            algorithm_uri: None,
                            security_tier: None,
                            signer_thumbprint_sha256: None,
                            replay_key_hash_sha256: replay_key_hash,
                            trace_id: None,
                            elapsed_micros: started.elapsed().as_micros() as u64,
                            timestamp_unix: current_unix_secs(),
                        },
                    );
                    return Ok(fault.into_http_response());
                }
            };

            let not_understood: Vec<QName> = parsed
                .deferred_must_understand()
                .iter()
                .filter(|q| !verification.understood_headers.contains(q))
                .cloned()
                .collect();

            if !not_understood.is_empty() {
                let fault = SoapFault::must_understand(
                    not_understood,
                    "one or more deferred mustUnderstand SOAP header blocks were not understood",
                );
                warn!(
                    not_understood = ?fault.not_understood,
                    "Layer 4 rejected request with unhandled mustUnderstand headers"
                );
                emit_audit(
                    audit_sink.as_deref(),
                    SoapSecurityAuditEvent {
                        component: "soap-pipeline",
                        operation: "layer4-auth",
                        succeeded: false,
                        stage: "must-understand",
                        failure_kind: Some(SoapSecurityFailureKind::MustUnderstandNotUnderstood),
                        failure_code: Some("CXML_PIPELINE_MUST_UNDERSTAND"),
                        endpoint_path,
                        algorithm_uri: None,
                        security_tier: None,
                        signer_thumbprint_sha256: None,
                        replay_key_hash_sha256: replay_key_hash,
                        trace_id: None,
                        elapsed_micros: started.elapsed().as_micros() as u64,
                        timestamp_unix: current_unix_secs(),
                    },
                );
                return Ok(fault.into_http_response());
            }

            emit_audit(
                audit_sink.as_deref(),
                SoapSecurityAuditEvent {
                    component: "soap-pipeline",
                    operation: "layer4-auth",
                    succeeded: true,
                    stage: "accepted",
                    failure_kind: None,
                    failure_code: None,
                    endpoint_path,
                    algorithm_uri: None,
                    security_tier: None,
                    signer_thumbprint_sha256: None,
                    replay_key_hash_sha256: replay_key_hash,
                    trace_id: None,
                    elapsed_micros: started.elapsed().as_micros() as u64,
                    timestamp_unix: current_unix_secs(),
                },
            );

            let parsed_parts = parsed.into_parts();
            let authenticated = AuthenticatedSoapRequest::new(AuthenticatedSoapRequestParts {
                peer,
                wsa: parsed_parts.wsa,
                auth: verification.context,
                header_blocks: parsed_parts.header_blocks,
                root_xml: parsed_parts.root_xml,
                body_xml: parsed_parts.body_xml,
                attachments: parsed_parts.attachments,
                content_type: parsed_parts.content_type,
            });
            req.extensions_mut().insert(authenticated);
            inner.call(req).await
        })
    }
}

/// HTTP response body emitted by [`SoapResponse`] and [`WsaActionRouter`].
#[derive(Debug, Default)]
pub enum SoapResponseBody {
    /// Empty HTTP body (e.g., `202 Accepted`).
    #[default]
    Empty,
    /// Single buffered XML payload.
    Full(Option<Bytes>),
    /// Streaming outbound MTOM/XOP `multipart/related` body.
    Mtom(MtomBody),
}

impl From<Bytes> for SoapResponseBody {
    fn from(bytes: Bytes) -> Self {
        if bytes.is_empty() {
            Self::Empty
        } else {
            Self::Full(Some(bytes))
        }
    }
}

impl Body for SoapResponseBody {
    type Data = Bytes;
    type Error = MtomError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Empty => Poll::Ready(None),
            Self::Full(bytes_opt) => match bytes_opt.take() {
                Some(bytes) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
                None => Poll::Ready(None),
            },
            Self::Mtom(mtom) => Pin::new(mtom).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Full(bytes_opt) => bytes_opt.is_none(),
            Self::Mtom(mtom) => mtom.is_end_stream(),
        }
    }
}

/// Response returned by typed [`WsaActionRouter`] handlers.
#[derive(Debug)]
pub enum SoapResponse {
    /// Synchronous SOAP 1.2 XML envelope response (`200 OK` by default).
    Envelope {
        /// Serialized SOAP 1.2 envelope XML bytes.
        envelope_xml: Bytes,
        /// Optional SOAP 1.2 `action` parameter for the `Content-Type` header.
        soap_action: Option<String>,
        /// HTTP status code.
        status: StatusCode,
    },
    /// Synchronous streaming MTOM/XOP `multipart/related` response (`200 OK` by default).
    Mtom {
        /// Streaming outbound MTOM/XOP body built via `corehie-mtom`.
        body: MtomBody,
        /// Pre-built `multipart/related` `Content-Type` header value.
        content_type: HeaderValue,
        /// HTTP status code.
        status: StatusCode,
    },
    /// Asynchronous acknowledgement (`202 Accepted`) with an empty body.
    Accepted,
}

impl SoapResponse {
    /// Constructs a `200 OK` synchronous SOAP 1.2 XML envelope response.
    #[must_use]
    pub fn envelope(envelope_xml: Bytes) -> Self {
        Self::Envelope {
            envelope_xml,
            soap_action: None,
            status: StatusCode::OK,
        }
    }

    /// Constructs a `200 OK` synchronous SOAP 1.2 XML response with an explicit `action`
    /// media-type parameter.
    #[must_use]
    pub fn envelope_with_action(envelope_xml: Bytes, soap_action: impl Into<String>) -> Self {
        Self::Envelope {
            envelope_xml,
            soap_action: Some(soap_action.into()),
            status: StatusCode::OK,
        }
    }

    /// Constructs a `200 OK` streaming MTOM/XOP response via [`MtomBody`].
    pub fn mtom(
        boundary: impl Into<String>,
        root_cid: &str,
        envelope_xml: Bytes,
        parts: Vec<OutboundPart>,
        soap_action: Option<&str>,
    ) -> Result<Self, MtomError> {
        let body = MtomBody::new(boundary, root_cid, envelope_xml, parts)?;
        let content_type = body.content_type_header(soap_action)?;
        Ok(Self::Mtom {
            body,
            content_type,
            status: StatusCode::OK,
        })
    }

    /// Constructs a `202 Accepted` response for asynchronous `wsa:ReplyTo` exchanges.
    #[must_use]
    pub fn accepted() -> Self {
        Self::Accepted
    }

    /// Converts this response into an [`http::Response<SoapResponseBody>`].
    #[must_use]
    pub fn into_http_response(self) -> Response<SoapResponseBody> {
        match self {
            Self::Envelope {
                envelope_xml,
                soap_action,
                status,
            } => {
                let ct = match soap_action {
                    Some(action)
                        if !action.contains('"')
                            && !action.contains('\r')
                            && !action.contains('\n') =>
                    {
                        format!("{SOAP_1_2_CONTENT_TYPE}; action=\"{action}\"")
                    }
                    _ => SOAP_1_2_CONTENT_TYPE.to_owned(),
                };
                match Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, ct)
                    .body(SoapResponseBody::from(envelope_xml.clone()))
                {
                    Ok(resp) => resp,
                    Err(_) => {
                        let mut resp = Response::new(SoapResponseBody::from(envelope_xml));
                        *resp.status_mut() = status;
                        resp
                    }
                }
            }
            Self::Mtom {
                body,
                content_type,
                status,
            } => {
                let mut resp = Response::new(SoapResponseBody::Mtom(body));
                *resp.status_mut() = status;
                resp.headers_mut().insert(CONTENT_TYPE, content_type);
                resp
            }
            Self::Accepted => {
                let mut resp = Response::new(SoapResponseBody::Empty);
                *resp.status_mut() = StatusCode::ACCEPTED;
                resp
            }
        }
    }
}

type BoxedActionHandler<P, A> = Arc<
    dyn Fn(AuthenticatedSoapRequest<P, A>) -> BoxFuture<'static, Result<SoapResponse, SoapFault>>
        + Send
        + Sync,
>;

/// Normalizes an HTTP request path by trimming any trailing `'/'` (except for root `"/"`).
#[must_use]
pub fn normalize_soap_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_owned()
    } else if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Layer 5 Tower [`Service`] dispatching authenticated SOAP 1.2 requests on `wsa:Action`,
/// optionally enforcing strict per-transaction HTTP path-to-`wsa:Action` bindings.
///
/// Rejects requests missing [`AuthenticatedSoapRequest<P, A>`] with a SOAP 1.2 `Receiver`
/// fault, unregistered paths (when [`Self::with_strict_paths`] is enabled) with HTTP `404`,
/// mismatched path/action pairs with HTTP `400` (`wsa:ActionNotSupported`), and unregistered
/// actions with `wsa:ActionNotSupported`.
pub struct WsaActionRouter<P, A> {
    handlers: HashMap<String, BoxedActionHandler<P, A>>,
    path_bindings: HashMap<String, HashSet<String>>,
    strict_paths: bool,
}

impl<P, A> std::fmt::Debug for WsaActionRouter<P, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut actions: Vec<&str> = self.handlers.keys().map(String::as_str).collect();
        actions.sort_unstable();
        let mut paths: Vec<&str> = self.path_bindings.keys().map(String::as_str).collect();
        paths.sort_unstable();
        f.debug_struct("WsaActionRouter")
            .field("actions", &actions)
            .field("paths", &paths)
            .field("strict_paths", &self.strict_paths)
            .finish()
    }
}

impl<P, A> Clone for WsaActionRouter<P, A> {
    fn clone(&self) -> Self {
        Self {
            handlers: self.handlers.clone(),
            path_bindings: self.path_bindings.clone(),
            strict_paths: self.strict_paths,
        }
    }
}

impl<P, A> Default for WsaActionRouter<P, A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P, A> WsaActionRouter<P, A> {
    /// Creates an empty [`WsaActionRouter`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
            path_bindings: HashMap::new(),
            strict_paths: false,
        }
    }

    /// Registers a typed async handler for the specified `wsa:Action` URI.
    #[must_use]
    pub fn register<F, Fut>(mut self, action: impl Into<String>, handler: F) -> Self
    where
        F: Fn(AuthenticatedSoapRequest<P, A>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<SoapResponse, SoapFault>> + Send + 'static,
    {
        let wrapped: BoxedActionHandler<P, A> = Arc::new(move |req| Box::pin(handler(req)));
        self.handlers.insert(action.into(), wrapped);
        self
    }

    /// Binds an HTTP request path to the exact set of `wsa:Action` URIs allowed on it.
    #[must_use]
    pub fn bind_path_actions<I, S>(mut self, path: impl Into<String>, actions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let norm = normalize_soap_path(&path.into());
        let entry = self.path_bindings.entry(norm).or_default();
        for action in actions {
            entry.insert(action.into());
        }
        self
    }

    /// Enables or disables fail-closed HTTP `404` rejection for paths not registered via
    /// [`Self::bind_path_actions`].
    #[must_use]
    pub fn with_strict_paths(mut self, strict: bool) -> Self {
        self.strict_paths = strict;
        self
    }

    /// Iterates over all HTTP paths explicitly bound via [`Self::bind_path_actions`].
    pub fn bound_paths(&self) -> impl Iterator<Item = &str> {
        self.path_bindings.keys().map(String::as_str)
    }

    /// Returns `true` if a handler is registered for `action`.
    #[must_use]
    pub fn contains_action(&self, action: &str) -> bool {
        self.handlers.contains_key(action)
    }

    /// Returns the number of registered `wsa:Action` handlers.
    #[must_use]
    pub fn action_count(&self) -> usize {
        self.handlers.len()
    }
}

impl<P, A, ReqBody> Service<Request<ReqBody>> for WsaActionRouter<P, A>
where
    P: Clone + Send + Sync + 'static,
    A: Clone + Send + Sync + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<SoapResponseBody>;
    type Error = !;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, mut req: Request<ReqBody>) -> Self::Future {
        let req_path = normalize_soap_path(req.uri().path());
        let strict_paths = self.strict_paths;
        let bound_actions = self.path_bindings.get(&req_path).cloned();
        let auth_req = req
            .extensions_mut()
            .remove::<AuthenticatedSoapRequest<P, A>>();
        let handler = auth_req
            .as_ref()
            .and_then(|r| self.handlers.get(r.wsa().action.as_str()).cloned());

        Box::pin(async move {
            if strict_paths && bound_actions.is_none() {
                let resp = Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(SoapResponseBody::from(Bytes::from_static(
                        b"SOAP endpoint not found",
                    )))
                    .unwrap_or_else(|_| Response::new(SoapResponseBody::Empty));
                return Ok(resp);
            }

            let Some(authenticated) = auth_req else {
                let fault = SoapFault::receiver(None, "missing AuthenticatedSoapRequest extension");
                warn!(code = %fault.code, "WsaActionRouter rejected unauthenticated request");
                return Ok(fault.into_http_response());
            };

            if let Some(ref allowed) = bound_actions
                && !allowed.contains(authenticated.wsa().action.as_str())
            {
                let action = authenticated.wsa().action.clone();
                let fault = SoapFault::action_not_supported(action.clone());
                warn!(action = %action, path = %req_path, "wsa:Action rejected for transaction path");
                return Ok(fault.into_http_response());
            }

            let Some(handler) = handler else {
                let fault = SoapFault::action_not_supported(authenticated.wsa().action.clone());
                warn!(action = %authenticated.wsa().action, "unregistered wsa:Action");
                return Ok(fault.into_http_response());
            };

            match handler(authenticated).await {
                Ok(resp) => Ok(resp.into_http_response()),
                Err(fault) => Ok(fault.into_http_response()),
            }
        })
    }
}
