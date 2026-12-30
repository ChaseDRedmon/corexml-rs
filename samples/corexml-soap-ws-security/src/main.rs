#![forbid(unsafe_code)]

use std::error::Error;

use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlSignatureAlgorithm,
};
use corexml_soap::{
    InMemorySoapReplayCache, SoapEnvelopeLimits, SoapProtectOptions, SoapValidationOptions,
    SoapVersion, WsAddressingEndpointReference, WsAddressingHeaders, WsSecuritySoapProfile,
    protect_soap_envelope, validate_soap_envelope,
};

const NOW: i64 = 1_760_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None)?;
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let wsa = WsAddressingHeaders {
        action: Some("urn:ihe:iti:2007:CrossGatewayQuery".to_owned()),
        to: Some("https://qhin.example.org/ihe/iti38".to_owned()),
        message_id: Some("urn:uuid:7d9444bc-3a45-4c0c-9f28-3a1e28d10001".to_owned()),
        relates_to: None,
        reply_to: Some(WsAddressingEndpointReference {
            address: "http://www.w3.org/2005/08/addressing/anonymous".to_owned(),
        }),
        fault_to: None,
        from: None,
    };

    // 1. Protect SOAP 1.2 envelope with WS-Security signature + timestamp (ECDSA-P384/SHA-384)
    let signed = protect_soap_envelope(
        r#"<AdhocQueryRequest xmlns="urn:oasis:names:tc:ebxml-regrep:xsd:query:3.0" id="q-1"/>"#,
        &SoapProtectOptions {
            version: SoapVersion::Soap12,
            addressing: &wsa,
            created_unix: NOW - 5,
            expires_unix: NOW + 300,
            embedded_saml_assertion_xml: None,
            signer: &signer,
            digest_algorithm: XmlDigestAlgorithm::Sha384,
            encrypt_recipient: None,
            encrypt_options: None,
            limits: SoapEnvelopeLimits::default(),
        },
    )?;

    // 2. Validate envelope with shared replay cache
    let profile = WsSecuritySoapProfile::soap12_signed_v1();
    let replay = InMemorySoapReplayCache::default();
    let vopts = SoapValidationOptions {
        profile: &profile,
        signer_trust_policy: &trust,
        decryption_resolver: None,
        replay_cache: Some(&replay),
        xua_trust_policy: None,
        xua_options: None,
        now_unix: NOW,
    };

    let ctx = validate_soap_envelope(signed.as_slice(), &vopts)?;
    assert_eq!(ctx.soap_version, SoapVersion::Soap12);
    assert!(ctx.soap_body_is_protected);

    // 3. Replaying the exact same signed envelope is rejected fail-closed
    assert!(validate_soap_envelope(signed.as_slice(), &vopts).is_err());

    println!(
        "[soap-ws-security] Verified SOAP 1.2 envelope ({}B) and rejected replay",
        signed.len()
    );
    println!("PASS corexml-soap-ws-security");
    Ok(())
}
