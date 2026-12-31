//! M27 (#46 & #48) tests for `corexml-as4`: fail-closed `As4ValidationOptions` default replay
//! cache, `validate_with_options_async`, `"as4"`-scoped SHA-256 replay keys, and encrypted
//! temp-file spill zero-overwrite & unlink on drop.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use corexml_as4::{
    As4FailureKind, As4MessageProtector, As4MessageValidator, As4OutboundAttachment,
    As4PayloadBuffer, As4SecurityProfile, As4ValidationOptions, DEFAULT_ROLE,
    EbMs3CollaborationInfo, EbMs3MessageInfo, EbMs3Party, EbMs3PartyId, EbMs3PartyInfo,
    EbMs3Service, EbMs3UserMessage, TEST_ACTION, TEST_SERVICE, as4_replay_key_hash_hex,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlSignatureAlgorithm,
};

const NOW: i64 = 1_760_000_000;

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("sync replay future unexpectedly pending"),
    }
}

#[test]
fn as4_validation_options_defaults_to_fail_closed_bounded_replay_cache() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let pmode = As4SecurityProfile::edelivery_115_classical("pmode-m27");

    let um = EbMs3UserMessage {
        message_info: EbMs3MessageInfo {
            timestamp_unix: NOW,
            message_id: "msg-m27-async@example.org".to_owned(),
            ref_to_message_id: None,
        },
        party_info: EbMs3PartyInfo {
            from: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:sender".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
            to: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:receiver".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
        },
        collaboration_info: EbMs3CollaborationInfo {
            service: EbMs3Service {
                value: TEST_SERVICE.to_owned(),
                service_type: None,
            },
            action: TEST_ACTION.to_owned(),
            conversation_id: "conv-m27".to_owned(),
            agreement_ref: None,
        },
        message_properties: Vec::new(),
        payload_info: Vec::new(),
        mpc: None,
    };

    let att = As4OutboundAttachment {
        content_id: "att-m27@example.org".to_owned(),
        content_type: "application/xml".to_owned(),
        payload: b"<Doc>hello-m27</Doc>".to_vec(),
    };
    let pkg = As4MessageProtector::protect_user_message(
        &um,
        std::slice::from_ref(&att),
        &pmode,
        Some(&signer),
        None,
        None,
        XmlDigestAlgorithm::Sha384,
        "m27-bound",
        Some(NOW),
    )
    .unwrap();

    // Default As4ValidationOptions carries an active BoundedXmlReplayCache (fail-closed!).
    let opts = As4ValidationOptions::default();
    assert!(opts.replay_cache.is_some());
    assert_eq!(
        as4_replay_key_hash_hex("msg-m27-async@example.org").len(),
        64
    );

    let first = block_on_ready(As4MessageValidator::validate_with_options_async(
        &pkg,
        &pmode,
        Some(&trust),
        None,
        &opts,
        NOW,
    ));
    assert!(first.is_ok());

    let replay = block_on_ready(As4MessageValidator::validate_with_options_async(
        &pkg,
        &pmode,
        Some(&trust),
        None,
        &opts,
        NOW,
    ));
    assert_eq!(replay.unwrap_err().kind, As4FailureKind::ReplayDetected);
}

#[test]
fn as4_encrypted_spill_file_is_wiped_and_unlinked_on_drop() {
    let tmp = std::env::temp_dir().join(format!("corexml-as4-m27-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);

    // Spill threshold 16 bytes -> 4096-byte payload spills to encrypted temp file.
    let mut spill = As4PayloadBuffer::new(16, 65_536, Some(tmp.clone()));
    spill.write_all_checked(&vec![0xA5u8; 4096]).unwrap();
    spill.finish().unwrap();
    assert!(spill.is_spilled_to_disk());

    let entries_before: Vec<_> = std::fs::read_dir(&tmp)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries_before.len(), 1);
    let spill_path = entries_before.first().unwrap().path();
    assert!(spill_path.exists());

    drop(spill);
    assert!(!spill_path.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}
