//! Standalone zero-`unsafe` OASIS SAML 2.0 WebSSO, bindings (`HTTP-Redirect`, `HTTP-POST`),
//! wire scanner (`Saml2XmlScanner`), federation metadata (`EntityDescriptor`,
//! `EntitiesDescriptor`), and `EncryptedAssertion` ported from `CoreXml.Saml2`.
//!
//! Anti-XSW invariant: verified SAML models are parsed strictly from
//! `corexml_crypto::VerifiedXmlSelection::primary_target_xml_utf8()`, never from untrusted
//! input bytes.

#![forbid(unsafe_code)]

pub mod bindings;
pub mod constants;
pub mod encrypted;
pub mod error;
pub mod limits;
pub mod metadata;
pub mod models;
pub mod profiles;
pub mod protocol;
pub mod scanner;

pub use bindings::{
    Saml2HttpRedirectMessage, Saml2RedirectMessageKind, decode_and_verify_redirect,
    decode_http_post_payload, deflate_compress, deflate_decompress, encode_http_post_payload,
    encode_redirect_request, encode_redirect_response, has_canonical_base64_padding,
};
pub use constants::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, HTTP_POST_BINDING, HTTP_REDIRECT_BINDING,
    NAME_ID_FORMAT_EMAIL_ADDRESS, NAME_ID_FORMAT_ENTITY, NAME_ID_FORMAT_PERSISTENT,
    NAME_ID_FORMAT_TRANSIENT, NAME_ID_FORMAT_UNSPECIFIED, SAML2_ASSERTION_NS_URI,
    SAML2_METADATA_NS_URI, SAML2_PROTOCOL_NS_URI, STATUS_REQUESTER, STATUS_RESPONDER,
    STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER,
};
pub use encrypted::{
    decrypt_and_verify_assertion, encrypt_assertion, wrap_encrypted_assertion_in_response,
};
pub use error::{Saml2Error, Saml2FailureKind};
pub use limits::Saml2Limits;
pub use metadata::{
    read_entities_descriptor, read_entity_descriptor, resolve_trusted_entity,
    sign_entities_descriptor, sign_entity_descriptor, validate_trusted_entity_certificates,
    verify_signed_entities_descriptor, verify_signed_entity_descriptor, write_entities_descriptor,
    write_entity_descriptor,
};
pub use models::{
    DEFAULT_SAML2_MAX_ASSERTION_LIFETIME_SECS, InMemorySaml2ReplayCache, Saml2Action,
    Saml2Assertion, Saml2Attribute, Saml2AttributeStatement, Saml2AttributeValue,
    Saml2AudienceRestriction, Saml2AuthnContext, Saml2AuthnRequest, Saml2AuthnStatement,
    Saml2AuthzDecisionStatement, Saml2Conditions, Saml2Endpoint, Saml2EntitiesDescriptor,
    Saml2EntityDescriptor, Saml2IdpSsoDescriptor, Saml2IndexedEndpoint, Saml2Issuer,
    Saml2KeyDescriptor, Saml2KeyUse, Saml2LogoutRequest, Saml2LogoutResponse, Saml2NameId,
    Saml2ProxyRestriction, Saml2ReplayCache, Saml2Response, Saml2SpSsoDescriptor, Saml2Status,
    Saml2StatusCode, Saml2Subject, Saml2SubjectConfirmation, Saml2SubjectConfirmationData,
    Saml2SubjectLocality, Saml2TrustedEntity, Saml2VerificationOptions, Saml2VerifiedAssertion,
    Saml2VerifiedResponse, saml2_replay_key_hash_hex, saml2_replay_key_sha256,
};
pub use profiles::{Saml2EncryptionProfiles, Saml2SignatureProfiles};
pub use protocol::{
    parse_assertion, parse_authn_request, parse_logout_request, parse_logout_response,
    parse_response, sign_assertion, sign_assertion_async, sign_assertion_xml,
    sign_assertion_xml_async, sign_authn_request, sign_logout_request, sign_response,
    verify_signed_assertion, verify_signed_assertion_async, verify_signed_assertion_strict,
    verify_signed_response, verify_signed_response_async, write_assertion, write_authn_request,
    write_logout_request, write_logout_response, write_response,
};
pub use scanner::{Saml2WireInspection, inspect_wire_safety};
