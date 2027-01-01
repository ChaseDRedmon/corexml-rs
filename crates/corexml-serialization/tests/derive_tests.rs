//! Integration and security tests for `#[derive(XmlSerialize, XmlDeserialize)]`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_serialization::{
    ScrubbedBuf, ScrubbedString, XmlDeserialize, XmlSerialize, XmlSerializerErrorKind,
    XmlSerializerOptions, XmlUnmappedMemberHandling, XsdDateTime, XsdDuration, from_xml_str,
    scrubbed_string, to_xml_string,
};

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
enum Status {
    #[xml(rename = "active")]
    Active,
    #[xml(rename = "retired")]
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
struct Code {
    #[xml(attr)]
    system: String,
    #[xml(text)]
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
struct NoteA {
    #[xml(attr)]
    author: String,
    #[xml(text)]
    body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
struct NoteB {
    code: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
enum TaggedChoice {
    #[xml(rename = "alpha")]
    Alpha(NoteA),
    #[xml(rename = "beta")]
    Beta(NoteB),
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(polymorphic)]
enum PolyPayload {
    #[xml(rename = "NoteAType")]
    A(NoteA),
    #[xml(rename = "NoteBType")]
    B(NoteB),
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(polymorphic, discriminator = "kind")]
enum CustomPoly {
    #[xml(rename = "first")]
    First(NoteB),
    #[xml(rename = "second")]
    Second(NoteA),
}

#[derive(Debug, Clone, PartialEq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Patient", namespace = "urn:example:hl7")]
struct Patient {
    #[xml(attr)]
    id: String,
    #[xml(attr)]
    opt_attr: Option<u32>,
    status: Status,
    #[xml(nillable)]
    middle_name: Option<String>,
    nickname: Option<String>,
    #[xml(default)]
    score: u32,
    #[xml(skip)]
    local_only: usize,
    secret_ssn: ScrubbedString,
    digest: ScrubbedBuf,
    recorded_at: XsdDateTime,
    duration: XsdDuration,
    ratio: f64,
    code: Code,
    tag: Vec<String>,
    #[xml(item = "entry")]
    items: Vec<NoteB>,
    choice: TaggedChoice,
    payload: PolyPayload,
    custom_poly: CustomPoly,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "StrictDoc", deny_unknown)]
struct StrictDoc {
    #[xml(attr)]
    id: String,
    value: String,
}

#[test]
fn round_trips_derived_struct_enums_polymorphic_and_scrubbed_types() {
    let mut digest = ScrubbedBuf::new();
    digest.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let sample = Patient {
        id: "p-1".to_owned(),
        opt_attr: Some(7),
        status: Status::Active,
        middle_name: None,
        nickname: None,
        score: 42,
        local_only: 99,
        secret_ssn: scrubbed_string("000-00-0000"),
        digest,
        recorded_at: XsdDateTime {
            year: 2026,
            month: 12,
            day: 28,
            hour: 10,
            minute: 30,
            second: 45,
            nanoseconds: 500_000_000,
            offset_minutes: Some(0),
        },
        duration: XsdDuration {
            negative: false,
            years: 1,
            months: 2,
            days: 3,
            hours: 4,
            minutes: 5,
            seconds: 6,
            nanoseconds: 0,
        },
        ratio: 1.5,
        code: Code {
            system: "http://loinc.org".to_owned(),
            value: "34133-9".to_owned(),
        },
        tag: vec!["one".to_owned(), "two".to_owned()],
        items: vec![NoteB { code: 10 }, NoteB { code: 20 }],
        choice: TaggedChoice::Alpha(NoteA {
            author: "dr".to_owned(),
            body: "ok".to_owned(),
        }),
        payload: PolyPayload::B(NoteB { code: 77 }),
        custom_poly: CustomPoly::First(NoteB { code: 5 }),
    };

    let opts = XmlSerializerOptions::default();
    let xml = to_xml_string(&sample, &opts).unwrap();
    assert!(
        xml.as_str().contains("xsi:nil=\"true\""),
        "xml: {}",
        xml.as_str()
    );
    assert!(
        xml.as_str().contains("xsi:type=\"NoteBType\""),
        "xml: {}",
        xml.as_str()
    );

    let decoded: Patient = from_xml_str(xml.as_str(), &opts).unwrap();
    let mut expected = sample;
    expected.local_only = 0; // skipped field resets to Default
    assert_eq!(decoded, expected);
}

#[test]
fn rejects_dtd_pi_nil_violations_duplicates_unknowns_and_bad_polymorphic() {
    let opts = XmlSerializerOptions::default();

    // 1. DTD hard-rejected.
    let err = from_xml_str::<StrictDoc>(
        r#"<!DOCTYPE StrictDoc><StrictDoc id="1"><value>a</value></StrictDoc>"#,
        &opts,
    )
    .unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::DtdProhibited);

    // 2. PI hard-rejected by default, allowed when opted out.
    let pi_xml = r#"<?pi test?><StrictDoc id="1"><value>a</value></StrictDoc>"#;
    let err = from_xml_str::<StrictDoc>(pi_xml, &opts).unwrap_err();
    assert_eq!(
        err.kind,
        XmlSerializerErrorKind::ProcessingInstructionProhibited
    );
    let allow_pi = XmlSerializerOptions {
        reject_processing_instructions: false,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<StrictDoc>(pi_xml, &allow_pi).unwrap().value,
        "a"
    );

    // 3. Duplicate non-Vec element rejected (both required and Option).
    let dup_xml = r#"<StrictDoc id="1"><value>a</value><value>b</value></StrictDoc>"#;
    let err = from_xml_str::<StrictDoc>(dup_xml, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::DuplicateMember);

    #[allow(dead_code)]
    #[derive(Debug, XmlDeserialize)]
    #[xml(root = "OptBox")]
    struct OptBox {
        #[xml(nillable)]
        a: Option<String>,
        b: Option<String>,
    }
    let dup_opt = r#"<OptBox><a>1</a><a>2</a></OptBox>"#;
    let err = from_xml_str::<OptBox>(dup_opt, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::DuplicateMember);

    // 4. Strict xsi:nil: whitespace-only nil allowed on nillable; content or non-nillable rejected.
    let nil_ok = r#"<OptBox xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a xsi:nil="true">   </a></OptBox>"#;
    assert!(from_xml_str::<OptBox>(nil_ok, &opts).unwrap().a.is_none());

    let nil_content = r#"<OptBox xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a xsi:nil="true">bad</a></OptBox>"#;
    let err = from_xml_str::<OptBox>(nil_content, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::NilViolation);

    let nil_child = r#"<OptBox xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a xsi:nil="true"><x/></a></OptBox>"#;
    let err = from_xml_str::<OptBox>(nil_child, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::NilViolation);

    let nil_non_nillable = r#"<OptBox xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><b xsi:nil="true"/></OptBox>"#;
    let err = from_xml_str::<OptBox>(nil_non_nillable, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::NilViolation);

    // 5. deny_unknown and Disallow reject unknown attributes/elements; Skip allows unknown subtrees.
    let extra_attr = r#"<StrictDoc id="1" evil="x"><value>a</value></StrictDoc>"#;
    assert_eq!(
        from_xml_str::<StrictDoc>(extra_attr, &opts)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::UnexpectedAttribute
    );
    let extra_elem = r#"<StrictDoc id="1"><value>a</value><extra/></StrictDoc>"#;
    assert_eq!(
        from_xml_str::<StrictDoc>(extra_elem, &opts)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::UnexpectedElement
    );

    let disallow_opts = XmlSerializerOptions {
        unmapped_member_handling: XmlUnmappedMemberHandling::Disallow,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<OptBox>(
            r#"<OptBox><unknown><nested/></unknown></OptBox>"#,
            &disallow_opts
        )
        .unwrap_err()
        .kind,
        XmlSerializerErrorKind::UnexpectedElement
    );
    assert!(
        from_xml_str::<OptBox>(r#"<OptBox><unknown><nested/></unknown></OptBox>"#, &opts).is_ok()
    );

    // 6. Unknown polymorphic xsi:type rejected fail-closed.
    #[allow(dead_code)]
    #[derive(Debug, XmlDeserialize)]
    #[xml(root = "Holder")]
    struct Holder {
        p: PolyPayload,
    }
    let bad_poly = r#"<Holder xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><p xsi:type="EvilType"><code/></p></Holder>"#;
    let err = from_xml_str::<Holder>(bad_poly, &opts).unwrap_err();
    assert_eq!(err.kind, XmlSerializerErrorKind::UnknownPolymorphicType);

    // 7. Quotas, non-finite floats, and canonical base64.
    let deep_opts = XmlSerializerOptions {
        max_depth: 3,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<OptBox>(r#"<OptBox><x><a><b><c/></b></a></x></OptBox>"#, &deep_opts)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::LimitExceeded
    );

    let tiny_elem = XmlSerializerOptions {
        max_elements: 2,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<OptBox>(r#"<OptBox><x/><y/></OptBox>"#, &tiny_elem)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::LimitExceeded
    );

    #[derive(Debug, XmlSerialize, XmlDeserialize)]
    #[xml(root = "Num")]
    struct Num {
        v: f64,
    }
    assert_eq!(
        to_xml_string(&Num { v: f64::NAN }, &opts).unwrap_err().kind,
        XmlSerializerErrorKind::NonFiniteFloat
    );
    assert_eq!(
        from_xml_str::<Num>("<Num><v>NaN</v></Num>", &opts)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::NonFiniteFloat
    );

    #[allow(dead_code)]
    #[derive(Debug, XmlDeserialize)]
    #[xml(root = "Bin")]
    struct Bin {
        data: ScrubbedBuf,
    }
    // Non-canonical trailing padding bit in RFC 4648 base64 (`AB==`).
    assert!(from_xml_str::<Bin>("<Bin><data>AB==</data></Bin>", &opts).is_err());
    let small_bin = XmlSerializerOptions {
        max_decoded_binary_bytes: 2,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<Bin>("<Bin><data>AQID</data></Bin>", &small_bin)
            .unwrap_err()
            .kind,
        XmlSerializerErrorKind::LimitExceeded
    );
}

#[test]
fn tier1_fast_path_handles_namespaces_prolog_and_declines_xml_space() {
    use corexml_serialization::{FastXmlReader, FastXmlWriter};

    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "Flat")]
    struct Flat {
        #[xml(rename = "Id")]
        id: i32,
        #[xml(rename = "Name")]
        name: String,
        #[xml(rename = "Active")]
        active: bool,
    }

    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "record", namespace = "urn:root")]
    struct MixedNs {
        #[xml(attr, rename = "id")]
        id: i32,
        #[xml(rename = "Same", namespace = "urn:root")]
        same: i32,
        #[xml(rename = "Other", namespace = "urn:other")]
        other: String,
        #[xml(rename = "Plain", namespace = "")]
        plain: bool,
        #[xml(rename = "Again", namespace = "urn:root")]
        again: String,
    }

    let opts = XmlSerializerOptions::default();

    let flat = Flat {
        id: 42,
        name: "Ω & Co".to_owned(),
        active: true,
    };
    let mut fw = FastXmlWriter::with_capacity(128, &opts);
    assert!(
        flat.serialize_xml_fast(&mut fw, "Flat", None, None)
            .unwrap()
    );
    let flat_bytes = fw.finish().unwrap();
    assert_eq!(
        flat_bytes.as_slice(),
        b"<Flat><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>"
    );

    let mut fr = FastXmlReader::new(flat_bytes.as_slice(), &opts).unwrap();
    assert_eq!(
        Flat::deserialize_xml_fast(&mut fr, Some("Flat"), None).unwrap(),
        Some(flat.clone())
    );

    let prolog = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Flat><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>";
    let mut fr_p = FastXmlReader::new(prolog, &opts).unwrap();
    assert_eq!(
        Flat::deserialize_xml_fast(&mut fr_p, Some("Flat"), None).unwrap(),
        Some(flat.clone())
    );

    // xml:space must decline cleanly from Tier 1 and succeed on Tier 2 via from_xml_str.
    let xml_space = b"<Flat xml:space=\"preserve\"><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>";
    let mut fr_s = FastXmlReader::new(xml_space, &opts).unwrap();
    assert_eq!(
        Flat::deserialize_xml_fast(&mut fr_s, Some("Flat"), None).unwrap(),
        None
    );
    assert_eq!(
        corexml_serialization::from_xml_bytes::<Flat>(xml_space, &opts).unwrap(),
        flat
    );

    // Mixed namespace with explicit empty namespace (`xmlns=""`).
    let mix = MixedNs {
        id: 7,
        same: 42,
        other: "W & D".to_owned(),
        plain: false,
        again: "last".to_owned(),
    };
    let mut mw = FastXmlWriter::with_capacity(256, &opts);
    assert!(
        mix.serialize_xml_fast(&mut mw, "record", Some("urn:root"), None)
            .unwrap()
    );
    let mix_bytes = mw.finish().unwrap();
    assert_eq!(
        mix_bytes.as_slice(),
        b"<record xmlns=\"urn:root\" id=\"7\"><Same>42</Same><Other xmlns=\"urn:other\">W &amp; D</Other><Plain xmlns=\"\">false</Plain><Again>last</Again></record>"
    );
    let mut mr = FastXmlReader::new(mix_bytes.as_slice(), &opts).unwrap();
    assert_eq!(
        MixedNs::deserialize_xml_fast(&mut mr, Some("record"), Some("urn:root")).unwrap(),
        Some(mix)
    );
}

#[test]
fn pass2_tier2_session_borrowed_and_single_pass_escaped_text() {
    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "TextBox")]
    struct TextBox {
        #[xml(rename = "Val")]
        val: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "Doc")]
    struct Doc {
        #[xml(attr, rename = "id")]
        id: i32,
        #[xml(rename = "Val")]
        val: String,
        #[xml(rename = "Flag")]
        flag: bool,
    }

    let opts = XmlSerializerOptions::default();

    // Long escaped text crossing the 512-byte stack stage, including multi-byte UTF-8, CRLF, and `]]&gt;`.
    let wire_val = format!(
        "{}]]&gt;Ω😀\r\n&apos;&quot;&lt;&gt;&amp;",
        "a&amp;&lt;z".repeat(300)
    );
    let expected_val = format!("{}]]>Ω😀\n'\"<>&", "a&<z".repeat(300));
    let wire = format!("<TextBox><Val>{wire_val}</Val></TextBox>");
    let parsed: TextBox = from_xml_str(&wire, &opts).unwrap();
    assert_eq!(parsed.val, expected_val);

    // Literal `]]>` must fail closed on Tier 1 single-pass decoder.
    assert!(from_xml_str::<TextBox>("<TextBox><Val>a&amp;b]]>c</Val></TextBox>", &opts).is_err());

    // Numeric char ref declines cleanly to Tier 2 borrowed session and decodes accurately.
    let num_ref: TextBox =
        from_xml_str("<TextBox><Val>a&amp;&#65;b</Val></TextBox>", &opts).unwrap();
    assert_eq!(num_ref.val, "a&Ab");

    // Enforces max_text_bytes during staged flushing.
    let tight = XmlSerializerOptions {
        max_text_bytes: 100,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        from_xml_str::<TextBox>(&wire, &tight).unwrap_err().kind,
        XmlSerializerErrorKind::LimitExceeded
    );

    // Tier-2 borrowed session handles `xml:space="preserve"` with attributes and escaped scalars.
    let xml_space =
        "<Doc xml:space=\"preserve\" id=\"7\"><Val>Ω &amp; Co</Val><Flag>true</Flag></Doc>";
    let doc: Doc = from_xml_str(xml_space, &opts).unwrap();
    assert_eq!(
        doc,
        Doc {
            id: 7,
            val: "Ω & Co".to_owned(),
            flag: true,
        }
    );
}
