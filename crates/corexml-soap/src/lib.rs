//! Bounded, zero-`unsafe` SOAP 1.2 (and opt-in SOAP 1.1 + WS-I BSP 1.1) envelopes,
//! WS-Addressing 1.0, WS-Security 1.1.1 message protection, WS-Trust 1.3/1.4 token issuance,
//! and pre-dispatch Tower middleware ported from `CoreXml.CoreWCF*`.

#![forbid(unsafe_code)]

pub mod constants;
pub mod envelope;
pub mod error;
pub mod middleware;
pub mod ws_security;
pub mod ws_trust;

pub use constants::{
    IDENTITY_CLAIMS_DIALECT, SAML2_ASSERTION_NS, SAML2_ASSERTION_URN_TOKEN_TYPE, SAML2_TOKEN_TYPE,
    SOAP11_NS, SOAP12_NS, WS_POLICY_NS, WSA_ANONYMOUS_URI, WSA_NS, WSSE_NS,
    WSTRUST_BEARER_KEY_TYPE, WSTRUST_CANCEL_REQUEST_TYPE, WSTRUST_ISSUE_ACTION,
    WSTRUST_ISSUE_FINAL_RESPONSE_ACTION, WSTRUST_ISSUE_REQUEST_TYPE, WSTRUST_ISSUE_RESPONSE_ACTION,
    WSTRUST_PUBLIC_KEY_TYPE, WSTRUST_RENEW_REQUEST_TYPE, WSTRUST_SYMMETRIC_KEY_TYPE,
    WSTRUST_VALIDATE_REQUEST_TYPE, WSTRUST13_NS, WSTRUST14_NS, WSU_NS, XMLDSIG_NS, XMLENC_NS,
};
pub use envelope::{
    ParsedSoapEnvelope, SoapEnvelopeLimits, SoapVersion, WsAddressingEndpointReference,
    WsAddressingHeaders, parse_soap_envelope, write_soap_envelope,
};
pub use error::{SoapSecurityError, SoapSecurityFailureKind, build_soap_fault_xml};
pub use middleware::{WsSecurityLayer, WsSecurityService};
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
