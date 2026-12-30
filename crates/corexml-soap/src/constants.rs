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
/// WS-Security 1.1 secext namespace URI.
pub const WSSE11_NS: &str = "http://docs.oasis-open.org/wss/oasis-wss-wssecurity-secext-1.1.xsd";
/// OASIS WS-Security 1.0 `STR-Transform` URI.
pub const STR_TRANSFORM_URI: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#STR-Transform";
/// OASIS WS-Security SwA Profile 1.1 `Attachment-Content-Signature-Transform` URI.
pub const SWA_ATTACHMENT_CONTENT_TRANSFORM_URI: &str = "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Signature-Transform";
/// OASIS WS-Security SwA Profile 1.1 `Attachment-Complete-Signature-Transform` URI.
pub const SWA_ATTACHMENT_COMPLETE_TRANSFORM_URI: &str = "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Complete-Signature-Transform";
/// OASIS WS-Security SwA Profile 1.1 `Attachment-Content-Only` `EncryptedData/@Type` URI.
pub const SWA_ATTACHMENT_CONTENT_ONLY_TYPE_URI: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Content-Only";
/// OASIS WS-Security SwA Profile 1.1 `Attachment-Complete` `EncryptedData/@Type` URI.
pub const SWA_ATTACHMENT_COMPLETE_TYPE_URI: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-SwAProfile-1.1#Attachment-Complete";
/// OASIS WS-Security X.509v3 `BinarySecurityToken/@ValueType` URI.
pub const X509_V3_TOKEN_TYPE: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3";
/// OASIS WS-Security `Base64Binary` `BinarySecurityToken/@EncodingType` URI.
pub const BASE64_ENCODING_TYPE: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";
/// OASIS WS-Security SAML 2.0 `KeyIdentifier/@ValueType` URI (`#SAMLID`).
pub const SAML2_ID_VALUE_TYPE: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-saml-token-profile-1.1#SAMLID";
/// W3C XOP Include namespace URI.
pub const XOP_NS: &str = "http://www.w3.org/2004/08/xop/include";
/// Generic OASIS XSPA 1.0 `subject-id` attribute URI.
pub const XSPA_SUBJECT_ID: &str = "urn:oasis:names:tc:xspa:1.0:subject:subject-id";
/// Generic OASIS XSPA 1.0 `organization` attribute URI.
pub const XSPA_ORGANIZATION: &str = "urn:oasis:names:tc:xspa:1.0:subject:organization";
/// Generic OASIS XSPA 1.0 `organization-id` attribute URI.
pub const XSPA_ORGANIZATION_ID: &str = "urn:oasis:names:tc:xspa:1.0:subject:organization-id";
/// Generic OASIS XSPA 1.0 `purposeofuse` attribute URI.
pub const XSPA_PURPOSE_OF_USE: &str = "urn:oasis:names:tc:xspa:1.0:subject:purposeofuse";
/// Generic OASIS XACML 2.0 `subject:role` attribute URI (used by IHE XUA).
pub const XSPA_ROLE: &str = "urn:oasis:names:tc:xacml:2.0:subject:role";
/// Generic IHE XCA `homeCommunityId` attribute URI (used by IHE XUA).
pub const IHE_HOME_COMMUNITY_ID: &str = "urn:ihe:iti:xca:2010:homeCommunityId";
