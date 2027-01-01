//! Hardened SOAP 1.2 envelope codec, WS-Addressing 1.0, and type-state Tower pipeline.
//!
//! `corexml-soap::pipeline` sits inside `corexml-soap` directly above [`corexml_http::streaming_mtom`]:
//! - Parses and validates bounded SOAP 1.2 envelopes using streaming `corexml-core`, hard-rejecting
//!   SOAP 1.1, DTDs, Processing Instructions, disallowed entities, and quota violations.
//! - Extracts and validates WS-Addressing 1.0 headers (`Action`, `MessageID`, `To`, `ReplyTo`,
//!   `RelatesTo`, `FaultTo`) and provides synchronous/asynchronous correlation helpers.
//! - Provides the generic Layer 3–5 type-state Tower pipeline ([`SoapEnvelopeAndWsaLayer`],
//!   [`SecurityEnforcementLayer`], [`WsaActionRouter`]) enforcing that handlers only receive
//!   [`AuthenticatedSoapRequest`] values minted by Layer 4.
//!
//! > **Disclaimer:** Independent open-source implementation of public IHE, HL7, and TEFCA QTF v2.1 technical specifications. Not affiliated with, endorsed by, or designated by HHS, ASTP/ONC, or The Sequoia Project (RCE); use does not confer QHIN designation.

mod envelope;
mod fault;
mod layer;
mod qname;
mod quotas;
mod wsa;

pub use envelope::{
    HeaderBlock, ParsedEnvelope, SoapEnvelopeConfig, build_soap_envelope,
    build_soap_envelope_with_headers, parse_soap_envelope, strip_xml_decl, strip_xml_decl_str,
};
pub use fault::{FaultCode, SoapFault, Subcode, parse_soap_fault, parse_soap_fault_from_body};
pub use layer::{
    AuthVerification, AuthenticatedSoapRequest, AuthenticatedSoapRequestParts, BoxFuture,
    COREXML_SOAP_PIPELINE_TELEMETRY_TARGET, ParsedSoapRequest, ParsedSoapRequestParts,
    SecurityEnforcementLayer, SecurityEnforcementService, SoapAuthenticator,
    SoapEnvelopeAndWsaLayer, SoapEnvelopeAndWsaService, SoapPipelineTelemetry,
    SoapPipelineTelemetrySnapshot, SoapResponse, SoapResponseBody, WsaActionRouter,
    normalize_soap_path,
};
pub use qname::{
    QName, SOAP_1_1_ENV_NS, SOAP_1_2_CONTENT_TYPE, SOAP_1_2_ENV_NS, SOAP_1_2_ROLE_NEXT,
    SOAP_1_2_ROLE_NONE, SOAP_1_2_ROLE_ULTIMATE_RECEIVER, WSA_ANONYMOUS_URI,
    WSA_DEFAULT_REPLY_RELATIONSHIP, WSA_NONE_URI, WSA_NS, WSSE_NS, WSU_NS,
};
pub use quotas::SoapQuotas;
pub use wsa::{EndpointReference, ExchangeMode, RelatesTo, WsAddressingHeaders};
