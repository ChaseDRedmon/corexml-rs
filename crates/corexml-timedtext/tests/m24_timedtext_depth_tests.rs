//! M24 depth parity tests for `corexml-timedtext`.

use std::io::Cursor;

use corexml_timedtext::{
    EbuTtdValidator, IMSC_12_TEXT_PROFILE_URI, ImscProfile, ImscProfileValidator, SmpteTtReader,
    TtmlDocument, TtmlDropMode, TtmlFailureKind, TtmlOptions, TtmlTimecode, TtmlValidationSeverity,
};

#[test]
fn nested_spans_container_begin_region_nested_region_style_and_min_end_dur() {
    let xml = r#"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xmlns:tts="http://www.w3.org/ns/ttml#styling"
        xml:lang="en"
        ttp:timeBase="media"
        ttp:frameRate="24"
        ttp:frameRateMultiplier="1000 1001">
      <head>
        <styling>
          <style xml:id="base" tts:color="white"/>
        </styling>
        <layout>
          <region xml:id="r1">
            <style style="base" tts:textAlign="center"/>
          </region>
        </layout>
      </head>
      <body begin="10s">
        <div begin="2s" region="r1">
          <p xml:id="c1" begin="1s" end="8s" dur="3s">Pre <span tts:color="yellow">Outer <span tts:fontWeight="bold">Inner</span> Tail</span> Post</p>
        </div>
      </body>
    </tt>"#;

    let opts = TtmlOptions::default();
    let doc = TtmlDocument::parse_str(xml, &opts);
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };

    assert_eq!(doc.timecode_context.frame_rate, 24);
    assert_eq!(doc.timecode_context.frame_rate_multiplier_numerator, 1000);
    assert_eq!(doc.timecode_context.frame_rate_multiplier_denominator, 1001);
    assert_eq!(doc.cues.len(), 1);

    let Some(cue) = doc.cues.first() else { return };
    assert_eq!(cue.region_id.as_deref(), Some("r1"));
    // 10s (body) + 2s (div) + 1s (p) = 13s
    assert_eq!(cue.begin, TtmlTimecode::from_seconds(13));
    // min(10 + 2 + 8 = 20s, 13 + 3 = 16s) = 16s
    assert_eq!(cue.end, TtmlTimecode::from_seconds(16));
    assert_eq!(
        cue.computed_styles.get("color").map(String::as_str),
        Some("white")
    );
    assert_eq!(
        cue.computed_styles.get("textAlign").map(String::as_str),
        Some("center")
    );
    assert_eq!(cue.text, "Pre Outer Inner Tail Post");
    assert_eq!(cue.spans.len(), 3);
    let span_texts: Vec<&str> = cue.spans.iter().map(|s| s.text.as_str()).collect();
    assert_eq!(span_texts, vec!["Outer ", "Inner", " Tail"]);
    if let Some(inner) = cue.spans.get(1) {
        assert_eq!(
            inner.computed_styles.get("color").map(String::as_str),
            Some("yellow")
        );
        assert_eq!(
            inner.computed_styles.get("fontWeight").map(String::as_str),
            Some("bold")
        );
    }

    // Round-trip through write_utf8 and parse_reader preserves timing context and spans.
    let written = doc.write_utf8();
    assert!(written.is_ok(), "{written:?}");
    let Ok(written) = written else { return };
    let reparsed = TtmlDocument::parse_reader(Cursor::new(written.as_slice()), &opts);
    assert!(reparsed.is_ok(), "{reparsed:?}");
    let Ok(reparsed) = reparsed else { return };
    assert_eq!(reparsed.timecode_context.frame_rate, 24);
    assert_eq!(
        reparsed.timecode_context.frame_rate_multiplier_numerator,
        1000
    );
    assert_eq!(
        reparsed.timecode_context.frame_rate_multiplier_denominator,
        1001
    );
    if let Some(rcue) = reparsed.cues.first() {
        assert_eq!(rcue.text, "Pre Outer Inner Tail Post");
        assert_eq!(rcue.spans.len(), 3);
    }
}

#[test]
fn rejects_malformed_frame_rate_multiplier_and_enforces_imsc_depth_rules() {
    let opts = TtmlOptions::default();

    for bad_mul in ["1000", "1000 1001 1002", "abc 1001"] {
        let xml = format!(
            r#"<tt xmlns="http://www.w3.org/ns/ttml"
                xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
                ttp:frameRateMultiplier="{bad_mul}"><body/></tt>"#
        );
        assert_eq!(
            TtmlDocument::parse_str(&xml, &opts).err().map(|e| e.kind),
            Some(TtmlFailureKind::InvalidTimecode),
            "expected failure for multiplier '{bad_mul}'"
        );
    }

    // IMSC 1.1 rejects IMSC 1.2 features, <font>, url(...) fontFamily, profile URI mismatch,
    // and unresolved span/style references.
    let imsc_bad = format!(
        r#"<tt xmlns="http://www.w3.org/ns/ttml"
            xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
            xmlns:tts="http://www.w3.org/ns/ttml#styling"
            xmlns:ittp="http://www.w3.org/ns/ttml/profile/imsc1#parameter"
            xml:lang="en"
            ttp:timeBase="media"
            ttp:profile="{IMSC_12_TEXT_PROFILE_URI}"
            ittp:activeArea="0% 0% 100% 100%">
          <head>
            <resources><font family="Custom"/></resources>
            <styling>
              <style xml:id="s1" tts:fontFamily="url(custom.woff2)" tts:ruby="container"/>
            </styling>
          </head>
          <body>
            <div>
              <p xml:id="p1" begin="0s" end="1s"><span style="missingStyle">Hi</span></p>
            </div>
          </body>
        </tt>"#
    );
    let doc = TtmlDocument::parse_str(&imsc_bad, &opts);
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };

    let res = ImscProfileValidator::validate_document(&doc, ImscProfile::Imsc11Text);
    assert!(!res.is_valid());
    let codes: Vec<&str> = res.issues.iter().map(|i| i.code.as_str()).collect();
    assert!(codes.contains(&"IMSC_FONT_ELEMENT_FORBIDDEN"), "{codes:?}");
    assert!(codes.contains(&"IMSC_EXTERNAL_FONT_FORBIDDEN"), "{codes:?}");
    assert!(codes.contains(&"IMSC_12_FEATURE_IN_11"), "{codes:?}");
    assert!(codes.contains(&"IMSC_PROFILE_URI_MISMATCH"), "{codes:?}");
    assert!(codes.contains(&"TTML_UNKNOWN_STYLE"), "{codes:?}");
    assert!(res.issues.iter().any(|i| {
        i.code == "IMSC_PROFILE_URI_MISMATCH" && i.severity == TtmlValidationSeverity::Error
    }));

    // IMSC Image profile without media emits IMSC_IMAGE_MISSING_MEDIA warning.
    let empty_img = r#"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xml:lang="en" ttp:timeBase="media"><body/></tt>"#;
    let img_res =
        ImscProfileValidator::validate_utf8(empty_img.as_bytes(), ImscProfile::Imsc12Image, &opts);
    assert!(img_res.is_ok(), "{img_res:?}");
    if let Ok(r) = img_res {
        assert!(r.is_valid());
        assert!(r.issues.iter().any(|i| {
            i.code == "IMSC_IMAGE_MISSING_MEDIA" && i.severity == TtmlValidationSeverity::Warning
        }));
    }
}

#[test]
fn enforces_strict_ebu_tt_d_structural_constraints_and_smpte_read_str() {
    let opts = TtmlOptions::default();

    // Missing explicit timeBase, explicit dropMode & tickRate, nested <div>, <font>,
    // cue missing begin/end and using dur, multi-space valid cellResolution vs bad 3-part.
    let bad_ebu = r#"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xml:lang="en"
        ttp:dropMode="nonDrop"
        ttp:tickRate="1000"
        ttp:cellResolution="32 15 1">
      <head><resources><font/></resources></head>
      <body>
        <div>
          <div>
            <p xml:id="c1" dur="2s">Hi</p>
          </div>
        </div>
      </body>
    </tt>"#;
    let doc = TtmlDocument::parse_str(bad_ebu, &opts);
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };
    assert_eq!(doc.timecode_context.drop_mode, TtmlDropMode::NonDrop);

    let res = EbuTtdValidator::validate_document(&doc);
    assert!(!res.is_valid());
    let codes: Vec<&str> = res.issues.iter().map(|i| i.code.as_str()).collect();
    assert!(
        codes.contains(&"EBUTTD_TIMEBASE_MEDIA_REQUIRED"),
        "{codes:?}"
    );
    assert!(codes.contains(&"EBUTTD_DROP_MODE_FORBIDDEN"), "{codes:?}");
    assert!(codes.contains(&"EBUTTD_TICK_RATE_FORBIDDEN"), "{codes:?}");
    assert!(
        codes.contains(&"EBUTTD_FONT_ELEMENT_FORBIDDEN"),
        "{codes:?}"
    );
    assert!(codes.contains(&"EBUTTD_NESTED_DIV_FORBIDDEN"), "{codes:?}");
    assert!(codes.contains(&"EBUTTD_CUE_BEGIN_REQUIRED"), "{codes:?}");
    assert!(codes.contains(&"EBUTTD_CUE_END_REQUIRED"), "{codes:?}");
    assert!(codes.contains(&"EBUTTD_DUR_FORBIDDEN"), "{codes:?}");
    assert!(
        codes.contains(&"EBUTTD_INVALID_CELL_RESOLUTION"),
        "{codes:?}"
    );

    // Multiple spaces in cellResolution are valid whitespace separation.
    let good_ebu = r#"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xml:lang="en"
        ttp:timeBase="media"
        ttp:cellResolution="32   15">
      <body><div><p xml:id="c1" begin="0s" end="1s">Ok</p></div></body>
    </tt>"#;
    let ok_res = EbuTtdValidator::validate_utf8(good_ebu.as_bytes(), &opts);
    assert!(ok_res.is_ok_and(|r| r.is_valid()));

    // SmpteTtReader::read_str convenience helper.
    let smpte = r##"<tt xmlns="http://www.w3.org/ns/ttml"
        xmlns:ttp="http://www.w3.org/ns/ttml#parameter"
        xmlns:smpte="http://www.smpte-ra.org/schemas/2052-1/2013/smpte-tt"
        ttp:timeBase="media" xml:lang="en">
      <head><metadata><smpte:image xml:id="i1" imagetype="PNG" encoding="Base64">AQID</smpte:image></metadata></head>
      <body><div><p begin="0s" end="1s" smpte:backgroundImage="#i1"/></div></body>
    </tt>"##;
    let parsed = SmpteTtReader::read_str(smpte, &opts);
    assert!(parsed.is_ok_and(|d| d.total_decoded_image_bytes == 3));
}
