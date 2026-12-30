//! M25 depth, negative, and quota tests for `corexml-broadcast`.

use corexml_broadcast::{BroadcastOptions, BxfCodec, EbuCoreCodec, Scte224Codec};

#[test]
fn rejects_wrong_roots_malformed_xml_and_document_byte_quotas() {
    let opts = BroadcastOptions::default();

    // Wrong root elements fail cleanly across all three codecs.
    assert!(EbuCoreCodec::read_utf8(b"<WrongRoot/>", &opts).is_err());
    assert!(BxfCodec::read_utf8(b"<WrongRoot/>", &opts).is_err());
    assert!(Scte224Codec::read_utf8(b"<WrongRoot/>", &opts).is_err());

    // Malformed XML rejected.
    assert!(EbuCoreCodec::read_utf8(b"<ebuCoreMain><unclosed></ebuCoreMain>", &opts).is_err());
    assert!(BxfCodec::read_utf8(b"<BxfMessage><unclosed>", &opts).is_err());
    assert!(Scte224Codec::read_utf8(b"<Media><Policy>", &opts).is_err());

    // Tight max_document_bytes quota enforced across all codecs.
    let tight = BroadcastOptions {
        max_document_bytes: 16,
        ..BroadcastOptions::default()
    };
    assert!(
        EbuCoreCodec::read_utf8(
            br#"<ebuCoreMain xmlns="urn:ebu:metadata-schema:ebucore"><coreMetadata/></ebuCoreMain>"#,
            &tight
        )
        .is_err()
    );
    assert!(
        BxfCodec::read_utf8(
            br#"<BxfMessage xmlns="http://smpte-ra.org/schemas/2021/2008/BXF" id="m1"/>"#,
            &tight
        )
        .is_err()
    );
    assert!(
        Scte224Codec::read_utf8(
            br#"<Media xmlns="https://www.scte.org/schemas/224" id="m1"><Audience id="a1"/></Media>"#,
            &tight
        )
        .is_err()
    );
}

#[test]
fn handles_empty_collections_and_special_xml_characters_in_round_trips() {
    let opts = BroadcastOptions::default();

    let ebu =
        br#"<ebuCoreMain xmlns="urn:ebu:metadata-schema:ebucore" version="1.10" xml:lang="en">
      <coreMetadata>
        <title xml:lang="en">News &amp; &lt;Special&gt; "Quotes"</title>
      </coreMetadata>
    </ebuCoreMain>"#;
    let parsed = EbuCoreCodec::read_utf8(ebu, &opts);
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(doc) = parsed {
        let written = EbuCoreCodec::write_utf8(&doc);
        assert!(written.is_ok(), "{written:?}");
        if let Ok(buf) = written {
            let re = EbuCoreCodec::read_utf8(buf.as_slice(), &opts);
            assert!(re.is_ok(), "{re:?}");
            if let Ok(r) = re {
                assert_eq!(
                    r.core_metadata.titles.first().map(|t| t.value.as_str()),
                    Some("News & <Special> \"Quotes\"")
                );
            }
        }
    }
}
