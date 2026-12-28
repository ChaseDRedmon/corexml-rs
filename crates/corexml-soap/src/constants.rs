//! Protocol namespace and URI constants for SOAP 1.1/1.2, WS-Addressing 1.0, WS-Security 1.1.1,
//! and OASIS WS-Trust 1.3 / 1.4.

/// SOAP 1.1 envelope XML namespace URI.
pub const SOAP11_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// SOAP 1.2 envelope XML namespace URI.
pub const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
/// WS-Addressing 1.0 XML namespace URI.
pub const WSA_NS: &str = "http://www.w3.org/2005/08/addressing";
/// WS-Addressing 1.0 anonymous endpoint URI.
pub const WSA_ANONYMOUS_URI: &str = "http://www.w3.org/2005/08/addressing/anonymous";
/// WS-Security 1.0 secext namespace URI.
pub const WSSE_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
/// WS-Security Utility 1.0 namespace URI.
pub const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
/// SAML 2.0 assertion XML namespace URI.
pub const SAML2_ASSERTION_NS: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// XMLDSig namespace URI.
pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// XML Encryption 1.0 namespace URI.
pub const XMLENC_NS: &str = "http://www.w3.org/2001/04/xmlenc#";
/// WS-Trust 1.3 XML namespace URI.
pub const WSTRUST13_NS: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512";
/// WS-Trust 1.4 XML namespace URI.
pub const WSTRUST14_NS: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200802";
/// WS-Policy 1.2 XML namespace URI.
pub const WS_POLICY_NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/policy";
/// WS-Identity claims dialect URI.
pub const IDENTITY_CLAIMS_DIALECT: &str = "http://schemas.xmlsoap.org/ws/2005/05/identity";

/// WS-Trust 1.3 Issue RST action URI.
pub const WSTRUST_ISSUE_ACTION: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RST/Issue";
/// WS-Trust 1.3 Issue RSTR action URI.
pub const WSTRUST_ISSUE_RESPONSE_ACTION: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RSTR/Issue";
/// WS-Trust 1.3 Issue final RSTRC action URI.
pub const WSTRUST_ISSUE_FINAL_RESPONSE_ACTION: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/RSTRC/IssueFinal";
/// WS-Trust 1.3 Issue `RequestType`.
pub const WSTRUST_ISSUE_REQUEST_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue";
/// WS-Trust 1.3 Renew `RequestType`.
pub const WSTRUST_RENEW_REQUEST_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Renew";
/// WS-Trust 1.3 Validate `RequestType`.
pub const WSTRUST_VALIDATE_REQUEST_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Validate";
/// WS-Trust 1.3 Cancel `RequestType`.
pub const WSTRUST_CANCEL_REQUEST_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Cancel";
/// WS-Trust 1.3 Bearer `KeyType`.
pub const WSTRUST_BEARER_KEY_TYPE: &str = "http://docs.oasis-open.org/ws-sx/ws-trust/200512/Bearer";
/// WS-Trust 1.3 PublicKey `KeyType`.
pub const WSTRUST_PUBLIC_KEY_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/PublicKey";
/// WS-Trust 1.3 SymmetricKey `KeyType`.
pub const WSTRUST_SYMMETRIC_KEY_TYPE: &str =
    "http://docs.oasis-open.org/ws-sx/ws-trust/200512/SymmetricKey";
/// OASIS WSS SAML 2.0 token type URI.
pub const SAML2_TOKEN_TYPE: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLV2.0";
/// SAML 2.0 assertion URN token type.
pub const SAML2_ASSERTION_URN_TOKEN_TYPE: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
