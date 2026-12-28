//! Integration and security tests for the bounded `corexml-serde` serde bridge.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use corexml_serde::{
    XmlSerdeErrorKind, XmlSerdeOptions, XmlUnmappedMemberHandling, serde_from_xml_str,
    serde_to_xml_string,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
enum Mode {
    Fast,
    Safe,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Label {
    #[serde(rename = "@lang")]
    lang: String,
    #[serde(rename = "$text")]
    text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Record {
    name: String,
    #[serde(rename = "@version")]
    version: u32,
    mode: Mode,
    note: Option<String>,
    score: f64,
    label: Label,
    #[serde(default)]
    item: Vec<String>,
    props: BTreeMap<String, String>,
}

#[test]
fn round_trips_serde_struct_with_late_attr_text_option_vec_map_and_enum() {
    let mut props = BTreeMap::new();
    props.insert("env".to_owned(), "prod".to_owned());
    let rec = Record {
        name: "alpha".to_owned(),
        version: 2,
        mode: Mode::Safe,
        note: None,
        score: 3.25,
        label: Label {
            lang: "en".to_owned(),
            text: "hello".to_owned(),
        },
        item: vec!["x".to_owned(), "y".to_owned()],
        props,
    };

    let opts = XmlSerdeOptions {
        root_name: Some("Record".to_owned()),
        ..XmlSerdeOptions::default()
    };
    let xml = serde_to_xml_string(&rec, &opts).unwrap();
    assert!(
        xml.as_str().contains("version=\"2\""),
        "xml: {}",
        xml.as_str()
    );

    let parsed: Record = serde_from_xml_str(xml.as_str(), &opts).unwrap();
    assert_eq!(parsed, rec);
}

#[test]
fn serde_bridge_enforces_dtd_pi_duplicates_nil_unmapped_and_quotas() {
    #[derive(Debug, Deserialize)]
    struct Simple {
        a: String,
        b: Option<String>,
    }

    let opts = XmlSerdeOptions {
        root_name: Some("Simple".to_owned()),
        ..XmlSerdeOptions::default()
    };

    assert_eq!(
        serde_from_xml_str::<Simple>("<!DOCTYPE Simple><Simple><a>x</a></Simple>", &opts)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::DtdProhibited
    );
    assert_eq!(
        serde_from_xml_str::<Simple>("<?pi ok?><Simple><a>x</a></Simple>", &opts)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::ProcessingInstructionProhibited
    );
    assert_eq!(
        serde_from_xml_str::<Simple>("<Simple><a>1</a><a>2</a></Simple>", &opts)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::DuplicateMember
    );
    assert_eq!(
        serde_from_xml_str::<Simple>(
            r#"<Simple xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a>ok</a><b xsi:nil="true">bad</b></Simple>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlSerdeErrorKind::NilViolation
    );
    let nil_ok = serde_from_xml_str::<Simple>(
        r#"<Simple xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><a>ok</a><b xsi:nil="true">  </b></Simple>"#,
        &opts,
    )
    .unwrap();
    assert_eq!(nil_ok.a, "ok");
    assert_eq!(nil_ok.b, None);

    let disallow = XmlSerdeOptions {
        root_name: Some("Simple".to_owned()),
        unmapped_member_handling: XmlUnmappedMemberHandling::Disallow,
        ..XmlSerdeOptions::default()
    };
    assert_eq!(
        serde_from_xml_str::<Simple>("<Simple><a>ok</a><extra>1</extra></Simple>", &disallow)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::UnexpectedElement
    );

    let tiny_depth = XmlSerdeOptions {
        max_depth: 2,
        ..XmlSerdeOptions::default()
    };
    assert_eq!(
        serde_from_xml_str::<Simple>("<Simple><a><x><y/></x></a></Simple>", &tiny_depth)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::LimitExceeded
    );

    #[derive(Debug, Serialize, Deserialize)]
    struct FloatBox {
        v: f64,
    }
    let fopts = XmlSerdeOptions {
        root_name: Some("FloatBox".to_owned()),
        ..XmlSerdeOptions::default()
    };
    assert_eq!(
        serde_to_xml_string(&FloatBox { v: f64::INFINITY }, &fopts)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::NonFiniteFloat
    );
    assert_eq!(
        serde_from_xml_str::<FloatBox>("<FloatBox><v>NaN</v></FloatBox>", &fopts)
            .unwrap_err()
            .kind,
        XmlSerdeErrorKind::NonFiniteFloat
    );
}
