//! OASIS SAML 2.0 (2005-03-15) namespace, binding, NameID, status, and authn-context URIs.

/// SAML 2.0 Assertion namespace URI.
pub const SAML2_ASSERTION_NS_URI: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
/// SAML 2.0 Protocol namespace URI.
pub const SAML2_PROTOCOL_NS_URI: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
/// SAML 2.0 Metadata namespace URI.
pub const SAML2_METADATA_NS_URI: &str = "urn:oasis:names:tc:SAML:2.0:metadata";

/// SAML 2.0 HTTP-Redirect binding URI.
pub const HTTP_REDIRECT_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
/// SAML 2.0 HTTP-POST binding URI.
pub const HTTP_POST_BINDING: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";

/// Unspecified NameID format URI.
pub const NAME_ID_FORMAT_UNSPECIFIED: &str =
    "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
/// Email-address NameID format URI.
pub const NAME_ID_FORMAT_EMAIL_ADDRESS: &str =
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
/// Persistent NameID format URI.
pub const NAME_ID_FORMAT_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
/// Transient NameID format URI.
pub const NAME_ID_FORMAT_TRANSIENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
/// Entity NameID format URI.
pub const NAME_ID_FORMAT_ENTITY: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:entity";

/// Bearer subject confirmation method URI.
pub const SUBJECT_CONFIRMATION_METHOD_BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

/// Status code `Success`.
pub const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// Status code `Requester`.
pub const STATUS_REQUESTER: &str = "urn:oasis:names:tc:SAML:2.0:status:Requester";
/// Status code `Responder`.
pub const STATUS_RESPONDER: &str = "urn:oasis:names:tc:SAML:2.0:status:Responder";

/// AuthnContext class `PasswordProtectedTransport`.
pub const AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT: &str =
    "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";
