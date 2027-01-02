//! M29 (#54) real-world synthetic SAML 2.0 IdP interop test suite modeled on:
//! 1. Microsoft Entra ID (Azure AD) claim & assertion structure
//! 2. Okta signed Response with multi-attribute user profile
//! 3. Keycloak signed & encrypted (`EncryptedAssertion`) assertion with multi-value roles

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDecryptionOptions, XmlDigestAlgorithm, XmlEncryptionOptions, XmlEncryptionRecipient,
    XmlSignatureAlgorithm,
};
use corexml_saml2::{
    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT, NAME_ID_FORMAT_EMAIL_ADDRESS,
    NAME_ID_FORMAT_PERSISTENT, STATUS_SUCCESS, SUBJECT_CONFIRMATION_METHOD_BEARER, Saml2Assertion,
    Saml2Attribute, Saml2AttributeStatement, Saml2AudienceRestriction, Saml2AuthnContext,
    Saml2AuthnStatement, Saml2Conditions, Saml2Issuer, Saml2Limits, Saml2NameId, Saml2Response,
    Saml2SignatureProfiles, Saml2Status, Saml2StatusCode, Saml2Subject, Saml2SubjectConfirmation,
    Saml2SubjectConfirmationData, Saml2VerificationOptions, decrypt_and_verify_assertion,
    encrypt_assertion, sign_assertion, sign_response, verify_signed_assertion_strict,
    verify_signed_response, wrap_encrypted_assertion_in_response,
};

const NOW: i64 = 1_760_000_000;

fn base_verify_opts(
    issuer: &str,
    audience: &str,
    recipient: &str,
    irt: &str,
) -> Saml2VerificationOptions {
    Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_issuer: Some(issuer.to_owned()),
        expected_audience: Some(audience.to_owned()),
        expected_recipient: Some(recipient.to_owned()),
        expected_in_response_to: Some(irt.to_owned()),
        ..Saml2VerificationOptions::default()
    }
}

#[test]
fn entra_id_okta_and_keycloak_synthetic_saml2_profiles_round_trip() {
    let limits = Saml2Limits::default();

    // 1. Microsoft Entra ID shape (signed Assertion inside unsigned Response; Microsoft claim URIs)
    let entra_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let entra_trust = StaticPublicKeyTrustPolicy::new(vec![entra_signer.public_key()]);
    let entra_issuer = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/";
    let entra_assertion = Saml2Assertion {
        id: "_entra_assert_01".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: entra_issuer.to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: "dr.smith@contosohealth.org".to_owned(),
                format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                confirmation_data: Some(Saml2SubjectConfirmationData {
                    not_before_unix: Some(NOW - 30),
                    not_on_or_after_unix: Some(NOW + 300),
                    recipient: Some("https://sp.contosohealth.org/saml/acs".to_owned()),
                    in_response_to: Some("_entra_req_01".to_owned()),
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 30),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["api://sp.contosohealth.org".to_owned()],
            }],
            ..Saml2Conditions::default()
        }),
        advice_xml: None,
        authn_statements: vec![Saml2AuthnStatement {
            authn_instant_unix: NOW,
            authn_context: Saml2AuthnContext {
                authn_context_class_ref: Some(
                    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT.to_owned(),
                ),
                authn_context_decl_ref: None,
                authenticating_authorities: Vec::new(),
            },
            session_index: Some("_entra_sess_01".to_owned()),
            session_not_on_or_after_unix: Some(NOW + 3600),
            subject_locality: None,
        }],
        authz_decision_statements: Vec::new(),
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![
                Saml2Attribute {
                    name: "http://schemas.microsoft.com/identity/claims/tenantid".to_owned(),
                    name_format: None,
                    friendly_name: None,
                    values: vec!["11111111-2222-3333-4444-555555555555".to_owned()],
                    structured_values: Vec::new(),
                },
                Saml2Attribute {
                    name: "http://schemas.microsoft.com/identity/claims/objectidentifier"
                        .to_owned(),
                    name_format: None,
                    friendly_name: None,
                    values: vec!["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".to_owned()],
                    structured_values: Vec::new(),
                },
                Saml2Attribute {
                    name: "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups"
                        .to_owned(),
                    name_format: None,
                    friendly_name: None,
                    values: vec!["clinicians".to_owned(), "qhin-operators".to_owned()],
                    structured_values: Vec::new(),
                },
            ],
        }],
    };
    let entra_signed = sign_assertion(
        &entra_assertion,
        &entra_signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let entra_verified = verify_signed_assertion_strict(
        entra_signed.as_slice(),
        &entra_trust,
        &base_verify_opts(
            entra_issuer,
            "api://sp.contosohealth.org",
            "https://sp.contosohealth.org/saml/acs",
            "_entra_req_01",
        ),
    )
    .unwrap();
    assert_eq!(entra_verified.assertion.attribute_statements.len(), 1);
    assert_eq!(
        entra_verified
            .assertion
            .attribute_statements
            .first()
            .unwrap()
            .attributes
            .get(2)
            .unwrap()
            .values
            .len(),
        2
    );

    // 2. Okta shape (signed Response containing profile Assertion)
    let okta_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let okta_trust = StaticPublicKeyTrustPolicy::new(vec![okta_signer.public_key()]);
    let okta_issuer = "http://www.okta.com/exk1234567890abcdef";
    let okta_resp = Saml2Response {
        id: "_okta_resp_01".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        destination: Some("https://app.example.org/sso/saml".to_owned()),
        in_response_to: Some("_okta_req_01".to_owned()),
        issuer: Some(Saml2Issuer {
            value: okta_issuer.to_owned(),
            format: None,
        }),
        status: Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: None,
        },
        assertions: vec![Saml2Assertion {
            id: "_okta_assert_01".to_owned(),
            version: "2.0".to_owned(),
            issue_instant_unix: NOW,
            issuer: Saml2Issuer {
                value: okta_issuer.to_owned(),
                format: None,
            },
            subject: Some(Saml2Subject {
                name_id: Some(Saml2NameId {
                    value: "nurse.jones@example.org".to_owned(),
                    format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
                    name_qualifier: None,
                    sp_name_qualifier: None,
                }),
                confirmations: vec![Saml2SubjectConfirmation {
                    method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                    confirmation_data: Some(Saml2SubjectConfirmationData {
                        not_before_unix: Some(NOW - 30),
                        not_on_or_after_unix: Some(NOW + 300),
                        recipient: Some("https://app.example.org/sso/saml".to_owned()),
                        in_response_to: Some("_okta_req_01".to_owned()),
                        address: None,
                        ..Saml2SubjectConfirmationData::default()
                    }),
                }],
            }),
            conditions: Some(Saml2Conditions {
                not_before_unix: Some(NOW - 30),
                not_on_or_after_unix: Some(NOW + 300),
                audience_restrictions: vec![Saml2AudienceRestriction {
                    audiences: vec!["https://app.example.org/sp".to_owned()],
                }],
                ..Saml2Conditions::default()
            }),
            advice_xml: None,
            authn_statements: vec![Saml2AuthnStatement {
                authn_instant_unix: NOW,
                authn_context: Saml2AuthnContext {
                    authn_context_class_ref: Some(
                        AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT.to_owned(),
                    ),
                    authn_context_decl_ref: None,
                    authenticating_authorities: Vec::new(),
                },
                session_index: Some("_okta_sess_01".to_owned()),
                session_not_on_or_after_unix: None,
                subject_locality: None,
            }],
            authz_decision_statements: Vec::new(),
            attribute_statements: vec![Saml2AttributeStatement {
                attributes: vec![
                    Saml2Attribute {
                        name: "Email".to_owned(),
                        name_format: Some(
                            "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified".to_owned(),
                        ),
                        friendly_name: None,
                        values: vec!["nurse.jones@example.org".to_owned()],
                        structured_values: Vec::new(),
                    },
                    Saml2Attribute {
                        name: "Department".to_owned(),
                        name_format: Some(
                            "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified".to_owned(),
                        ),
                        friendly_name: None,
                        values: vec!["Cardiology".to_owned()],
                        structured_values: Vec::new(),
                    },
                ],
            }],
        }],
    };
    let okta_signed = sign_response(
        &okta_resp,
        &okta_signer,
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let okta_verified = verify_signed_response(
        okta_signed.as_slice(),
        &okta_trust,
        &base_verify_opts(
            okta_issuer,
            "https://app.example.org/sp",
            "https://app.example.org/sso/saml",
            "_okta_req_01",
        ),
    )
    .unwrap();
    assert_eq!(okta_verified.response.assertions.len(), 1);

    // 3. Keycloak shape (basic attrname-format, multi-value Role, EncryptedAssertion round-trip)
    let kc_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP521Sha512, None).unwrap();
    let kc_trust = StaticPublicKeyTrustPolicy::new(vec![kc_signer.public_key()]);
    let kc_issuer = "https://sso.keycloak.example.org/realms/hie";
    let kc_assertion = Saml2Assertion {
        id: "_kc_assert_01".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: kc_issuer.to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: "G-9001-kc-user".to_owned(),
                format: Some(NAME_ID_FORMAT_PERSISTENT.to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                confirmation_data: Some(Saml2SubjectConfirmationData {
                    not_before_unix: Some(NOW - 30),
                    not_on_or_after_unix: Some(NOW + 300),
                    recipient: Some("https://qhin.example.org/acs".to_owned()),
                    in_response_to: Some("_kc_req_01".to_owned()),
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 30),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["https://qhin.example.org/sp".to_owned()],
            }],
            ..Saml2Conditions::default()
        }),
        advice_xml: None,
        authn_statements: vec![Saml2AuthnStatement {
            authn_instant_unix: NOW,
            authn_context: Saml2AuthnContext {
                authn_context_class_ref: Some(
                    AUTHN_CONTEXT_PASSWORD_PROTECTED_TRANSPORT.to_owned(),
                ),
                authn_context_decl_ref: None,
                authenticating_authorities: Vec::new(),
            },
            session_index: Some("kc-sess-uuid-42".to_owned()),
            session_not_on_or_after_unix: None,
            subject_locality: None,
        }],
        authz_decision_statements: Vec::new(),
        attribute_statements: vec![Saml2AttributeStatement {
            attributes: vec![Saml2Attribute {
                name: "Role".to_owned(),
                name_format: Some("urn:oasis:names:tc:SAML:2.0:attrname-format:basic".to_owned()),
                friendly_name: None,
                values: vec!["physician".to_owned(), "tefca-treatment".to_owned()],
                structured_values: Vec::new(),
            }],
        }],
    };
    let kc_signed = sign_assertion(
        &kc_assertion,
        &kc_signer,
        XmlDigestAlgorithm::Sha512,
        &limits,
    )
    .unwrap();
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let recipient = XmlEncryptionRecipient::from_rsa_public_key(
        &rsa_priv.public_key(),
        Some("kc-sp-enc".to_owned()),
        None,
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_rsa("kc-sp-enc", Arc::clone(&rsa_priv));
    let enc = encrypt_assertion(
        kc_signed.as_slice(),
        &recipient,
        &XmlEncryptionOptions::default(),
        &limits,
    )
    .unwrap();
    let wrapped = wrap_encrypted_assertion_in_response(
        "_kc_resp_01",
        NOW,
        &Saml2Issuer {
            value: kc_issuer.to_owned(),
            format: None,
        },
        &Saml2Status {
            status_code: Saml2StatusCode {
                value: STATUS_SUCCESS.to_owned(),
                sub_code: None,
            },
            status_message: None,
        },
        enc.as_slice(),
        Some("https://qhin.example.org/acs"),
        Some("_kc_req_01"),
        &limits,
    )
    .unwrap();
    let kc_verified = decrypt_and_verify_assertion(
        wrapped.as_slice(),
        &resolver,
        &kc_trust,
        &XmlDecryptionOptions::default(),
        &base_verify_opts(
            kc_issuer,
            "https://qhin.example.org/sp",
            "https://qhin.example.org/acs",
            "_kc_req_01",
        ),
    )
    .unwrap();
    assert_eq!(kc_verified.assertion.id, "_kc_assert_01");
}
