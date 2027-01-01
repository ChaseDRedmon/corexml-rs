//! Bounded, zero-`unsafe` SOAP 1.2 (and opt-in SOAP 1.1 + WS-I BSP 1.1) envelopes,
//! WS-Addressing 1.0, WS-Security 1.1.1 message protection, WS-Trust 1.3/1.4 token issuance,
//! pre-dispatch Tower middleware, and the streaming MTOM-aware type-state SOAP 1.2 pipeline
//! ([`pipeline`]) ported from `CoreXml.CoreWCF*`.

#![forbid(unsafe_code)]

pub mod attachments;
pub mod audit;
pub mod constants;
pub mod envelope;
pub mod error;
pub mod middleware;
pub mod pipeline;
pub mod protector;
pub mod ws_security;
pub mod ws_trust;
pub mod xua;

pub use attachments::{
    AttachmentProtectOptions, AttachmentValidateOptions, DEFAULT_PROTECTED_MIME_HEADERS,
    ProtectedMultipartSoap, SoapAttachmentInput, SoapAttachmentLimits, SoapAttachmentProcessor,
    SoapAttachmentSecurityModel, SoapAttachmentSecurityProfile, ValidatedAttachment,
    ValidatedMultipartSoap,
};
pub use audit::{
    CollectingAuditSink, SoapSecurityAuditEvent, SoapSecurityAuditSink, TracingAuditSink,
    XmlSecurityAuditSinkAdapter,
};
pub use constants::{
    BASE64_ENCODING_TYPE, IDENTITY_CLAIMS_DIALECT, IHE_HOME_COMMUNITY_ID, SAML2_ASSERTION_NS,
    SAML2_ASSERTION_URN_TOKEN_TYPE, SAML2_ID_VALUE_TYPE, SAML2_TOKEN_TYPE, SOAP11_NS, SOAP12_NS,
    STR_TRANSFORM_URI, SWA_ATTACHMENT_COMPLETE_TRANSFORM_URI, SWA_ATTACHMENT_COMPLETE_TYPE_URI,
    SWA_ATTACHMENT_CONTENT_ONLY_TYPE_URI, SWA_ATTACHMENT_CONTENT_TRANSFORM_URI, WS_POLICY_NS,
    WSA_ANONYMOUS_URI, WSA_NS, WSSE_NS, WSSE11_NS, WSTRUST_BEARER_KEY_TYPE,
    WSTRUST_CANCEL_REQUEST_TYPE, WSTRUST_ISSUE_ACTION, WSTRUST_ISSUE_FINAL_RESPONSE_ACTION,
    WSTRUST_ISSUE_REQUEST_TYPE, WSTRUST_ISSUE_RESPONSE_ACTION, WSTRUST_PUBLIC_KEY_TYPE,
    WSTRUST_RENEW_REQUEST_TYPE, WSTRUST_SYMMETRIC_KEY_TYPE, WSTRUST_VALIDATE_REQUEST_TYPE,
    WSTRUST13_NS, WSTRUST14_NS, WSU_NS, X509_V3_TOKEN_TYPE, XMLDSIG_NS, XMLENC_NS, XOP_NS,
    XSPA_ORGANIZATION, XSPA_ORGANIZATION_ID, XSPA_PURPOSE_OF_USE, XSPA_ROLE, XSPA_SUBJECT_ID,
};
pub use envelope::{
    ParsedSoapEnvelope, SoapEnvelopeLimits, SoapVersion, WsAddressingEndpointReference,
    WsAddressingHeaders, parse_soap_envelope, write_soap_envelope,
};
pub use error::{SoapSecurityError, SoapSecurityFailureKind, build_soap_fault_xml};
#[allow(deprecated)]
pub use middleware::{WsSecurityLayer, WsSecurityService};
pub use pipeline::{
    COREXML_SOAP_PIPELINE_TELEMETRY_TARGET, SoapPipelineTelemetry, SoapPipelineTelemetrySnapshot,
    parse_soap_fault, parse_soap_fault_from_body, strip_xml_decl, strip_xml_decl_str,
};
pub use protector::{
    ValidatedSoapEnvelope, WsSecurityAsyncProtectRequest, WsSecurityProtectRequest,
    WsSecuritySoapProtector, WsSecurityValidateRequest,
};
pub use ws_security::{
    AuthenticatedWsSecurityContext, InMemorySoapReplayCache, SoapProtectOptions, SoapReplayCache,
    SoapValidationOptions, WsSecuritySoapProfile, XuaConfirmationMode, protect_soap_envelope,
    validate_soap_envelope,
};
pub use ws_trust::{
    WsTrustClaimType, WsTrustLifetime, WsTrustRequestSecurityToken,
    WsTrustRequestSecurityTokenResponse, WsTrustRequestSecurityTokenResponseCollection,
    WsTrustVersion, extract_issued_saml2_assertion_utf8, parse_rst, parse_rstr, parse_rstrc,
    write_rst, write_rstr, write_rstrc,
};
pub use xua::{
    CodedAttributeValue, ValidatedXuaAssertion, XuaAllowedConfirmations, XuaConfirmedMethod,
    XuaProofOfPossession, XuaSamlAssertionValidator, XuaSamlValidationOptions,
};
