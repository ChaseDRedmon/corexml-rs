//! Opt-in, non-redistributed pinned W3C `w3c/xsdtests` (XSD 1.0 Second Edition) conformance
//! harness matching `CoreXml`'s `tools/XmlConformance/SchemaValidationMatrix.cs`.
//!
//! No W3C XML/XSD corpus files are embedded or redistributed in this crate. When
//! `COREXML_W3C_XSDTESTS_DIR` points at a local checkout of `w3c/xsdtests` at commit
//! `7bc3365c652a322f3d762021b3879eb92dae7e30`, the `#[ignore]` runner verifies every file's
//! SHA-256 digest before parsing, rejects external `xs:include`/`xs:import`/`xs:redefine` in
//! the finite profile, and checks `abstract00101m`, `addA003`, and `addA005`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_schema::{
    XSD_NS_URI, XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet,
    XmlSchemaValidationOptions,
};

const PINNED_COMMIT: &str = "7bc3365c652a322f3d762021b3879eb92dae7e30";
const TS_NS: &str = "http://www.w3.org/XML/2004/xml-schema-test-suite/";
const XLINK_NS: &str = "http://www.w3.org/1999/xlink";

/// Pinned W3C `xsdtests` relative paths and their SHA-256 digests (commit `7bc3365c...`).
const PINNED_DIGESTS: &[(&str, &str)] = &[
    (
        "msMeta/Additional_w3c.xml",
        "03446f965f65351d7e70550d2f62490a89aeffee4272d88c842a327efd66d16f",
    ),
    (
        "msData/additional/adhocAddA003e.xsd",
        "fe4055cbb82bbe52da0fb5e2a9a8ac8b86d187befc3f7de62d06a884b3b04014",
    ),
    (
        "msData/additional/adhocAddB001.xsd",
        "fc5b94d44d908480220dd427244868a44d76beb538b376049c5c55a8c348aa6a",
    ),
    (
        "msData/additional/adhocAddB001.xml",
        "d80dbae4bdcfba16ba83ed5fce64f9021773e84e310e7759248d1aa793c5cd5d",
    ),
    (
        "sunMeta/ElemDecl.testSet",
        "8dd39a8a0c40af89625afeac3d479edf78b0e906b6cd8fa3c99f991f0cf76a86",
    ),
    (
        "sunData/ElemDecl/abstract/abstract00101m/abstract00101m.xsd",
        "70c2d8b821108aa2bad4ab2933f1e31ecd1c465102718a4d0d2e4ef94959212b",
    ),
    (
        "sunData/ElemDecl/abstract/abstract00101m/abstract00101m1_p.xml",
        "54006dab08e75927c16e9d9cae07f9a03d493ad778d864d715a0740ec1a90f11",
    ),
    (
        "sunData/ElemDecl/abstract/abstract00101m/abstract00101m1_n.xml",
        "e1ed03564d0269323a69c30791ff7b38d18cb36ed1c17000bb3d3749818436e7",
    ),
];

/// Self-contained FIPS 180-4 SHA-256 used solely to authenticate local pinned test fixtures
/// without adding cryptographic dependencies to `corexml-schema`.
fn sha256_hex_lower(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            if let Some(slot) = w.get_mut(i) {
                *slot = u32::from_be_bytes(*word);
            }
        }
        for i in 16..64 {
            let w15 = *w.get(i - 15).unwrap_or(&0);
            let w2 = *w.get(i - 2).unwrap_or(&0);
            let w16 = *w.get(i - 16).unwrap_or(&0);
            let w7 = *w.get(i - 7).unwrap_or(&0);
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            if let Some(slot) = w.get_mut(i) {
                *slot = w16.wrapping_add(s0).wrapping_add(w7).wrapping_add(s1);
            }
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let ki = *K.get(i).unwrap_or(&0);
            let wi = *w.get(i).unwrap_or(&0);
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(ki)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{word:08x}");
    }
    out
}

fn read_pinned_fixture(
    root: &Path,
    approved: &HashMap<&'static str, &'static str>,
    rel: &str,
) -> Result<Vec<u8>, String> {
    let expected = approved
        .get(rel)
        .ok_or_else(|| format!("Unapproved W3C fixture path: {rel}"))?;
    let full = root.join(rel);
    let bytes = fs::read(&full).map_err(|e| format!("Failed reading {}: {e}", full.display()))?;
    let actual = sha256_hex_lower(&bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "Pinned SHA-256 digest mismatch for {rel} (commit {PINNED_COMMIT}): expected {expected}, got {actual}"
        ));
    }
    Ok(bytes)
}

fn preflight_dependency_free_schema(schema_bytes: &[u8]) -> Result<(), String> {
    let doc = XmlDocument::parse(schema_bytes, XmlDocumentOptions::default())
        .map_err(|e| format!("Schema XML parse error: {e}"))?;
    for el in doc.root().descendants(true) {
        if el.namespace_uri() == XSD_NS_URI
            && matches!(el.local_name(), "include" | "import" | "redefine")
        {
            return Err("External schema dependency prohibited in finite XSD profile.".to_owned());
        }
    }
    Ok(())
}

fn resolve_relative_suite_path(metadata_rel: &str, href: &str) -> String {
    let base = Path::new(metadata_rel)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = base.join(href);
    let mut parts: Vec<String> = Vec::new();
    for comp in joined.components() {
        match comp {
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(s) => {
                parts.push(s.to_string_lossy().into_owned());
            }
            _ => {}
        }
    }
    parts.join("/")
}

#[derive(Debug)]
struct ParsedTestGroup {
    schema_hrefs: Vec<String>,
    schema_expected: String,
    instances: Vec<(String, String, String)>, // (name, href, expected)
}

fn parse_test_group_from_metadata(
    metadata_xml: &[u8],
    group_name: &str,
) -> Result<ParsedTestGroup, String> {
    let doc = XmlDocument::parse(metadata_xml, XmlDocumentOptions::default())
        .map_err(|e| format!("Metadata parse error: {e}"))?;
    let root = doc.root();
    if root.namespace_uri() != TS_NS || root.local_name() != "testSet" {
        return Err("Expected <ts:testSet> root element.".to_owned());
    }
    let group_el = root
        .child_elements()
        .find(|e| {
            e.namespace_uri() == TS_NS
                && e.local_name() == "testGroup"
                && e.attribute("name", "") == Some(group_name)
        })
        .ok_or_else(|| format!("Group '{group_name}' not found in testSet."))?;

    let schema_test = group_el
        .child_elements()
        .find(|e| e.namespace_uri() == TS_NS && e.local_name() == "schemaTest")
        .ok_or_else(|| format!("Missing schemaTest in group '{group_name}'."))?;
    let schema_hrefs: Vec<String> = schema_test
        .child_elements()
        .filter(|e| e.namespace_uri() == TS_NS && e.local_name() == "schemaDocument")
        .filter_map(|e| e.attribute("href", XLINK_NS).map(str::to_owned))
        .collect();
    let schema_expected = schema_test
        .child_elements()
        .find(|e| e.namespace_uri() == TS_NS && e.local_name() == "expected")
        .and_then(|e| e.attribute("validity", ""))
        .unwrap_or("valid")
        .to_owned();

    let mut instances = Vec::new();
    for inst in group_el
        .child_elements()
        .filter(|e| e.namespace_uri() == TS_NS && e.local_name() == "instanceTest")
    {
        let name = inst.attribute("name", "").unwrap_or("").to_owned();
        let href = inst
            .child_elements()
            .find(|e| e.namespace_uri() == TS_NS && e.local_name() == "instanceDocument")
            .and_then(|e| e.attribute("href", XLINK_NS))
            .unwrap_or("")
            .to_owned();
        let expected = inst
            .child_elements()
            .find(|e| e.namespace_uri() == TS_NS && e.local_name() == "expected")
            .and_then(|e| e.attribute("validity", ""))
            .unwrap_or("valid")
            .to_owned();
        instances.push((name, href, expected));
    }

    Ok(ParsedTestGroup {
        schema_hrefs,
        schema_expected,
        instances,
    })
}

/// Opt-in live W3C `w3c/xsdtests` 1.0 Second Edition runner.
///
/// Execute locally via:
/// `COREXML_W3C_XSDTESTS_DIR=/path/to/xsdtests cargo test -p corexml-schema --test w3c_xsd_conformance -- --ignored`
#[test]
#[ignore = "Requires local non-redistributed w3c/xsdtests checkout via COREXML_W3C_XSDTESTS_DIR"]
fn w3c_xsdtests_1_0_second_edition_pinned_runner() {
    let dir = std::env::var("COREXML_W3C_XSDTESTS_DIR")
        .expect("Set COREXML_W3C_XSDTESTS_DIR to a local checkout of w3c/xsdtests");
    let root = PathBuf::from(dir);
    let approved: HashMap<&'static str, &'static str> = PINNED_DIGESTS.iter().copied().collect();

    let reviewed = [
        ("sunMeta/ElemDecl.testSet", "abstract00101m"),
        ("msMeta/Additional_w3c.xml", "addA003"),
        ("msMeta/Additional_w3c.xml", "addA005"),
    ];

    for (meta_rel, group_name) in reviewed {
        let meta_bytes = read_pinned_fixture(&root, &approved, meta_rel).unwrap();
        let group = parse_test_group_from_metadata(&meta_bytes, group_name).unwrap();
        let mut set = XmlSchemaSet::new();
        for href in &group.schema_hrefs {
            let rel = resolve_relative_suite_path(meta_rel, href);
            let bytes = read_pinned_fixture(&root, &approved, &rel).unwrap();
            preflight_dependency_free_schema(&bytes).unwrap();
            set.add_bytes(None, Some(&rel), &bytes);
        }
        let compiled = set.compile(&XmlSchemaCompilationOptions::default());
        if group.schema_expected == "invalid" {
            assert!(
                compiled.is_err(),
                "Expected schema group '{group_name}' to be invalid."
            );
            continue;
        }
        let schema = compiled.unwrap();
        for (inst_name, href, expected) in group.instances {
            let rel = resolve_relative_suite_path(meta_rel, &href);
            let inst_bytes = read_pinned_fixture(&root, &approved, &rel).unwrap();
            let res = schema.validate_bytes(&inst_bytes, &XmlSchemaValidationOptions::default());
            if expected == "valid" {
                assert!(
                    res.is_valid(),
                    "Expected '{inst_name}' to be valid: {:?}",
                    res.diagnostics
                );
            } else {
                assert!(
                    !res.is_valid(),
                    "Expected '{inst_name}' to be invalid, but validation succeeded."
                );
            }
        }
    }
}

#[test]
fn pinned_provenance_sha256_and_metadata_parser_verify_fail_closed() {
    // Known FIPS 180-4 SHA-256 test vector for "abc".
    assert_eq!(
        sha256_hex_lower(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Every pinned provenance entry must be a 64-char hex digest.
    assert_eq!(PINNED_COMMIT.len(), 40);
    for (path, digest) in PINNED_DIGESTS {
        assert!(!path.is_empty());
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Tampered or unapproved fixture fails closed.
    let approved: HashMap<&'static str, &'static str> = PINNED_DIGESTS.iter().copied().collect();
    assert!(read_pinned_fixture(Path::new("/nonexistent"), &approved, "evil/path.xsd").is_err());

    // Synthetic testSet metadata parser round-trip.
    let meta = br#"<ts:testSet xmlns:ts="http://www.w3.org/XML/2004/xml-schema-test-suite/" xmlns:xlink="http://www.w3.org/1999/xlink" name="ElemDecl">
      <ts:testGroup name="abstract00101m">
        <ts:schemaTest name="abstract00101m">
          <ts:schemaDocument xlink:href="../sunData/ElemDecl/abstract/abstract00101m/abstract00101m.xsd"/>
          <ts:expected validity="valid"/>
        </ts:schemaTest>
        <ts:instanceTest name="abstract00101m1_p">
          <ts:instanceDocument xlink:href="../sunData/ElemDecl/abstract/abstract00101m/abstract00101m1_p.xml"/>
          <ts:expected validity="valid"/>
        </ts:instanceTest>
        <ts:instanceTest name="abstract00101m1_n">
          <ts:instanceDocument xlink:href="../sunData/ElemDecl/abstract/abstract00101m/abstract00101m1_n.xml"/>
          <ts:expected validity="invalid"/>
        </ts:instanceTest>
      </ts:testGroup>
    </ts:testSet>"#;
    let parsed = parse_test_group_from_metadata(meta, "abstract00101m").unwrap();
    assert_eq!(parsed.schema_expected, "valid");
    assert_eq!(parsed.instances.len(), 2);
    assert_eq!(
        resolve_relative_suite_path(
            "sunMeta/ElemDecl.testSet",
            parsed.schema_hrefs.first().unwrap()
        ),
        "sunData/ElemDecl/abstract/abstract00101m/abstract00101m.xsd"
    );

    // Preflight rejects xs:include / xs:redefine inside the finite dependency-free profile.
    assert!(
        preflight_dependency_free_schema(
            br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:redefine schemaLocation="x.xsd"/></xs:schema>"#
        )
        .is_err()
    );
}

#[test]
fn synthetic_equivalents_of_abstract00101m_adda003_and_adda005() {
    // 1. abstract00101m equivalent: abstract head element with concrete substitution member.
    let abstract_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:test:abstract" xmlns:t="urn:test:abstract" elementFormDefault="qualified">
      <xs:element name="head" type="xs:string" abstract="true"/>
      <xs:element name="member" type="xs:string" substitutionGroup="t:head"/>
      <xs:element name="root">
        <xs:complexType>
          <xs:sequence>
            <xs:element ref="t:head"/>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let schema =
        XmlCompiledSchema::compile(abstract_xsd, &XmlSchemaCompilationOptions::default()).unwrap();
    let valid_inst = r#"<t:root xmlns:t="urn:test:abstract"><t:member>ok</t:member></t:root>"#;
    assert!(
        schema
            .validate_str(valid_inst, &XmlSchemaValidationOptions::default())
            .is_valid()
    );
    let invalid_inst = r#"<t:root xmlns:t="urn:test:abstract"><t:head>nope</t:head></t:root>"#;
    assert!(
        !schema
            .validate_str(invalid_inst, &XmlSchemaValidationOptions::default())
            .is_valid()
    );

    // 2. addA003 equivalent: invalid schema with duplicate conflicting global element declarations.
    let invalid_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="dup" type="xs:string"/>
      <xs:element name="dup" type="xs:int"/>
    </xs:schema>"#;
    assert!(
        XmlCompiledSchema::compile(invalid_xsd, &XmlSchemaCompilationOptions::default()).is_err()
    );

    // 3. addA005 equivalent: valid schema with xsi:type extension & valid instance.
    let ext_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:test:ext" xmlns:e="urn:test:ext" elementFormDefault="qualified">
      <xs:complexType name="Base">
        <xs:sequence><xs:element name="a" type="xs:string"/></xs:sequence>
      </xs:complexType>
      <xs:complexType name="Derived">
        <xs:complexContent>
          <xs:extension base="e:Base">
            <xs:sequence><xs:element name="b" type="xs:int"/></xs:sequence>
          </xs:extension>
        </xs:complexContent>
      </xs:complexType>
      <xs:element name="item" type="e:Base"/>
    </xs:schema>"#;
    let ext_schema =
        XmlCompiledSchema::compile(ext_xsd, &XmlSchemaCompilationOptions::default()).unwrap();
    let ext_inst = r#"<e:item xmlns:e="urn:test:ext" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="e:Derived"><e:a>x</e:a><e:b>42</e:b></e:item>"#;
    assert!(
        ext_schema
            .validate_str(ext_inst, &XmlSchemaValidationOptions::default())
            .is_valid()
    );
}
