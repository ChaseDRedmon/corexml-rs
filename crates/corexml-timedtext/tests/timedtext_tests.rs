//! Integration tests for `corexml-timedtext`.

use corexml_timedtext::{
    EbuTtdValidator, ImscProfile, ImscProfileValidator, SmpteTtReader, TtmlDocument,
    TtmlFailureKind, TtmlOptions, TtmlTimecode, TtmlTimecodeContext,
};

#[test]
fn exact_ntsc_and_pal_drop_frame_timecode_roundtrips_and_rejections() {
    let ntsc = TtmlTimecodeContext::ntsc_2997_drop();
    let t = TtmlTimecode::parse("00:01:00;02", &ntsc);
    assert!(t.is_ok(), "{t:?}");
    if let Ok(tc) = t {
        assert_eq!(tc.to_exact_frame_number(&ntsc).ok(), Some(1800));
        assert_eq!(
            tc.format_clock_time(&ntsc, true).ok().as_deref(),
            Some("00:01:00;02")
        );
    }
    assert_eq!(
        TtmlTimecode::parse("00:01:00;00", &ntsc)
            .err()
            .map(|e| e.code),
        Some("TTML_DROPPED_TIMECODE".to_owned())
    );

    let pal = TtmlTimecodeContext::pal_25_drop();
    let p = TtmlTimecode::parse("00:02:00;04", &pal);
    assert!(p.is_ok(), "{p:?}");
    if let Ok(tc) = p {
        assert_eq!(
            tc.format_clock_time(&pal, true).ok().as_deref(),
            Some("00:02:00;04")
        );
    }
    assert_eq!(
        TtmlTimecode::parse("00:02:00;00", &pal)
            .err()
            .map(|e| e.code),
        Some("TTML_DROPPED_TIMECODE".to_owned())
    );
}

#[test]
fn parses_cascades_validates_imsc_ebuttd_and_rejects_cycles_fonts_and_dtd() {
    let xml = br#"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xmlns:tts="http://www.w3.org/ns/ttml#styling"
        xml:lang="en"
        ttp:timeBase="media"
        ttp:cellResolution="32 15">
      <head>
        <styling>
          <style xml:id="base" tts:color="white"/>
          <style xml:id="accent" style="base" tts:fontStyle="italic"/>
        </styling>
        <layout><region xml:id="bottom"/></layout>
      </head>
      <body>
        <div>
          <p xml:id="c1" region="bottom" style="accent" begin="0s" end="2.5s">Hello <span>World</span></p>
        </div>
      </body>
    </tt>"#;

    let opts = TtmlOptions::default();
    let doc = TtmlDocument::parse_utf8(xml, &opts);
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };
    assert_eq!(doc.cues.len(), 1);
    if let Some(cue) = doc.cues.first() {
        assert_eq!(
            cue.computed_styles.get("color").map(String::as_str),
            Some("white")
        );
        assert_eq!(
            cue.computed_styles.get("fontStyle").map(String::as_str),
            Some("italic")
        );
    }
    assert!(ImscProfileValidator::validate_document(&doc, ImscProfile::Imsc11Text).is_valid());
    assert!(!ImscProfileValidator::validate_document(&doc, ImscProfile::Imsc12Image).is_valid());
    assert!(EbuTtdValidator::validate_document(&doc).is_valid());
    let serialized = doc.write_utf8();
    assert!(serialized.is_ok());

    let cyclic = br#"<tt xmlns="http://www.w3.org/ns/ttml"><head><styling>
        <style xml:id="a" style="b"/><style xml:id="b" style="a"/>
    </styling></head><body/></tt>"#;
    assert_eq!(
        TtmlDocument::parse_utf8(cyclic, &opts)
            .err()
            .map(|e| e.kind),
        Some(TtmlFailureKind::InvalidStructure)
    );

    let ext_font = br#"<tt xmlns="http://www.w3.org/ns/ttml" xmlns:ttp="http://www.w3.org/ns/ttml#parameter" xmlns:tts="http://www.w3.org/ns/ttml#styling" ttp:timeBase="media" xml:lang="en">
        <head><styling><style xml:id="s" tts:fontFamily="https://evil.invalid/font.woff2"/></styling></head><body/>
    </tt>"#;
    let font_res = ImscProfileValidator::validate_utf8(ext_font, ImscProfile::Imsc12Text, &opts);
    assert!(font_res.is_ok_and(|r| !r.is_valid()));

    assert_eq!(
        TtmlDocument::parse_utf8(b"<!DOCTYPE tt><tt/>", &opts)
            .err()
            .map(|e| e.kind),
        Some(TtmlFailureKind::InvalidXml)
    );
}

#[test]
fn decodes_smpte_tt_image_and_enforces_base64_cap() {
    let xml = br##"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xmlns:smpte="http://www.smpte-ra.org/schemas/2052-1/2013/smpte-tt"
        ttp:timeBase="media" xml:lang="en">
      <head>
        <metadata>
          <smpte:image xml:id="img1" imagetype="PNG" encoding="Base64">AQIDBA==</smpte:image>
        </metadata>
      </head>
      <body><div><p begin="0s" end="1s" smpte:backgroundImage="#img1"/></div></body>
    </tt>"##;

    let ok = SmpteTtReader::read_utf8(xml, &TtmlOptions::default());
    assert!(ok.is_ok(), "{ok:?}");
    if let Ok(doc) = ok {
        assert_eq!(doc.total_decoded_image_bytes, 4);
        assert!(doc.ttml.uses_smpte_images);
        assert!(
            !ImscProfileValidator::validate_document(&doc.ttml, ImscProfile::Imsc11Text).is_valid()
        );
    }

    let capped = TtmlOptions {
        max_base64_bytes: 2,
        ..TtmlOptions::default()
    };
    assert!(SmpteTtReader::read_utf8(xml, &capped).is_err());
}
