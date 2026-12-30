//! M24 depth parity and adversarial tests for `corexml-s1000d`.

use std::collections::BTreeMap;

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_s1000d::{
    ActTable, ApplicabilityEvaluationOptions, ApplicabilityEvaluator, ApplicabilityPropertyType,
    BrexDocument, BrexValidationOptions, BrexValidator, CctTable, CsdbPackageOptions,
    CsdbPackageReader, IcnParser, PctTable, PmcParser, S1000DFailureKind, S1000DIssue,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn validates_pmc_element_alnum_number_and_rejects_zero_icn_security_code() {
    let pmc_xml = br#"<pmIdent>
      <pmCode modelIdentCode="AERO" pmIssuer="12345" pmNumber="AB12C" pmVolume="01"/>
      <issueInfo issueNumber="00001" inWork="00"/>
      <language languageIsoCode="en" countryIsoCode="US"/>
    </pmIdent>"#;
    let Ok(doc) = XmlDocument::parse(pmc_xml, XmlDocumentOptions::default()) else {
        return;
    };
    let pm_code_el = doc.root().first_child_element("pmCode", "");
    let issue_el = doc.root().first_child_element("issueInfo", "");
    let lang_el = doc.root().first_child_element("language", "");
    assert!(pm_code_el.is_some());
    if let Some(el) = pm_code_el {
        let pmc = PmcParser::parse_element(el, issue_el, lang_el);
        assert!(pmc.is_ok(), "{pmc:?}");
        if let Ok(code) = pmc {
            assert_eq!(code.pm_number, "AB12C");
            assert!(code.has_extended_issue_number());
            assert_eq!(code.inferred_minimum_issue(), S1000DIssue::Issue50);
        }
    }

    // Security code "00" is invalid per S1000D.
    assert!(IcnParser::try_parse("ICN-12345-00001-00001-00.SVG", true).is_none());
    if let Some(icn) = IcnParser::try_parse("ICN-12345-00001-00001-01.SVG", true) {
        assert_eq!(icn.inferred_minimum_issue(), S1000DIssue::Issue50);
    }
}

#[test]
fn validates_act_cct_pct_decimal_ranges_domains_and_safe_regex_guards() {
    // CCT rejects unknown condTypeRefId.
    let bad_cct = br#"<cct><cond id="c1" condTypeRefId="missing"/></cct>"#;
    assert_eq!(
        CctTable::parse(bad_cct).err().map(|e| e.kind),
        Some(S1000DFailureKind::InvalidApplicability)
    );

    // PCT rejects duplicate product and invalid applicPropertyType.
    let dup_pct = br#"<pct><product id="p1"/><product id="p1"/></pct>"#;
    assert_eq!(
        PctTable::parse(dup_pct).err().map(|e| e.kind),
        Some(S1000DFailureKind::DuplicateElement)
    );
    let bad_prop_pct = br#"<pct><product id="p1">
      <assign applicPropertyIdent="m" applicPropertyType="invalid" applicPropertyValue="A"/>
    </product></pct>"#;
    assert_eq!(
        PctTable::parse(bad_prop_pct).err().map(|e| e.kind),
        Some(S1000DFailureKind::InvalidApplicability)
    );

    // Decimal range 1.5~2.75 matches 2.0 and rejects 10.0 (would fail under string compare!).
    let act = ActTable::parse(
        br#"<act>
          <productAttribute id="rev"><enumeration applicPropertyValues="1.0~10.0"/></productAttribute>
          <productAttribute id="code" valuePattern="[A-Z]{2}-[0-9]{3}"/>
        </act>"#,
    );
    assert!(act.is_ok(), "{act:?}");
    let Ok(act) = act else { return };
    let opts = ApplicabilityEvaluationOptions {
        act: Some(&act),
        ..ApplicabilityEvaluationOptions::default()
    };

    let applic_xml = br#"<dmodule><applic>
      <evaluate andOr="and">
        <assert applicPropertyIdent="rev" applicPropertyType="prodattr" applicPropertyValues="1.5~2.75"/>
        <assert applicPropertyIdent="code" applicPropertyType="prodattr" applicPropertyValues="AB-123"/>
      </evaluate>
    </applic></dmodule>"#;
    let Ok(doc) = XmlDocument::parse(applic_xml, XmlDocumentOptions::default()) else {
        return;
    };
    if let Some(el) = doc.root().first_child_element("applic", "") {
        let node = ApplicabilityEvaluator::parse_applic_element(el, &opts);
        assert!(node.is_ok(), "{node:?}");
        if let Ok(n) = node {
            let mut m = BTreeMap::new();
            m.insert(
                (
                    ApplicabilityPropertyType::ProductAttribute,
                    "rev".to_owned(),
                ),
                "2.0".to_owned(),
            );
            m.insert(
                (
                    ApplicabilityPropertyType::ProductAttribute,
                    "code".to_owned(),
                ),
                "AB-123".to_owned(),
            );
            assert!(ApplicabilityEvaluator::evaluate(&n, &m, &opts).is_ok_and(|r| r.is_applicable));
            m.insert(
                (
                    ApplicabilityPropertyType::ProductAttribute,
                    "rev".to_owned(),
                ),
                "10.0".to_owned(),
            );
            assert!(
                ApplicabilityEvaluator::evaluate(&n, &m, &opts).is_ok_and(|r| !r.is_applicable)
            );
        }
    }

    // Domain violation against ACT valuePattern fails closed at parse time.
    let bad_val = br#"<dmodule><applic>
      <assert applicPropertyIdent="code" applicPropertyType="prodattr" applicPropertyValues="bad"/>
    </applic></dmodule>"#;
    if let Ok(d) = XmlDocument::parse(bad_val, XmlDocumentOptions::default())
        && let Some(el) = d.root().first_child_element("applic", "")
    {
        assert_eq!(
            ApplicabilityEvaluator::parse_applic_element(el, &opts)
                .err()
                .map(|e| e.kind),
            Some(S1000DFailureKind::InvalidApplicability)
        );
    }

    // Safe regex rejects nested quantifier bomb `(a{100}){100}`, backreference `\1`, and lookahead `(?=a)`.
    for (pat, expected) in [
        ("(a{100}){100}", S1000DFailureKind::LimitExceeded),
        (r"(a)\1", S1000DFailureKind::InvalidApplicability),
        ("(?=a)a", S1000DFailureKind::InvalidApplicability),
    ] {
        let bomb_act = format!(r#"<act><productAttribute id="x" valuePattern="{pat}"/></act>"#);
        let Ok(ba) = ActTable::parse(bomb_act.as_bytes()) else {
            return;
        };
        let bopts = ApplicabilityEvaluationOptions {
            act: Some(&ba),
            ..ApplicabilityEvaluationOptions::default()
        };
        let probe = br#"<dmodule><applic><assert applicPropertyIdent="x" applicPropertyType="prodattr" applicPropertyValues="a"/></applic></dmodule>"#;
        if let Ok(pd) = XmlDocument::parse(probe, XmlDocumentOptions::default())
            && let Some(el) = pd.root().first_child_element("applic", "")
        {
            assert_eq!(
                ApplicabilityEvaluator::parse_applic_element(el, &bopts)
                    .err()
                    .map(|e| e.kind),
                Some(expected),
                "pattern {pat} should fail with {expected:?}"
            );
        }
    }
}

#[test]
fn brex_and_csdb_enforce_xslt_external_ref_urn_icn_duplicate_dmc_and_ndata_guards() {
    // 1. Descendant <xslt> element and external xlink:href on brexDmRef rejected.
    assert_eq!(
        BrexDocument::parse(br#"<dmodule><content><xslt/></content></dmodule>"#)
            .err()
            .map(|e| e.kind),
        Some(S1000DFailureKind::XsltProhibited)
    );
    let ext_brex_ref = br#"<dmodule xmlns:xlink="http://www.w3.org/1999/xlink">
      <identAndStatusSection><dmStatus><brexDmRef>
        <dmRef xlink:href="https://evil.example/brex.xml"><dmRefIdent>
          <dmCode modelIdentCode="BIKE" systemDiffCode="AAA" systemCode="D00" subSystemCode="0" subSubSystemCode="0" assyCode="00" disassyCode="00" disassyCodeVariant="AA" infoCode="022" infoCodeVariant="A" itemLocationCode="D"/>
        </dmRefIdent></dmRef>
      </brexDmRef></dmStatus></identAndStatusSection>
    </dmodule>"#;
    assert_eq!(
        BrexValidator::validate(ext_brex_ref, |_| None, &BrexValidationOptions::default())
            .err()
            .map(|e| e.kind),
        Some(S1000DFailureKind::ExternalReferenceProhibited)
    );

    // 2. Missing brexDmRef fails closed with BrexReferenceNotFound.
    assert_eq!(
        BrexValidator::validate(
            br#"<dmodule><content/></dmodule>"#,
            |_| None,
            &BrexValidationOptions::default()
        )
        .err()
        .map(|e| e.kind),
        Some(S1000DFailureKind::BrexReferenceNotFound)
    );

    // 3. CSDB: URN:S1000D ICN resolution + #fragment skip + external SSRF block + external NDATA block.
    let Ok(mut w) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    let svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>"#;
    let bad_ndata_dm = br#"<!DOCTYPE dmodule [
      <!NOTATION svg SYSTEM "svg">
      <!ENTITY BAD SYSTEM "http://evil.example/x.svg" NDATA svg>
    ]><dmodule/>"#;
    let _ = w.write_entry("graphics/ICN-12345-00001-00001-01.SVG", svg, true);
    let _ = w.write_entry("DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML", bad_ndata_dm, true);
    if let Ok(zip_buf) = w.finish() {
        let opts = CsdbPackageOptions {
            enable_dtd_infoset_for_unparsed_entities: true,
            ..CsdbPackageOptions::default()
        };
        let csdb = CsdbPackageReader::open_zip(zip_buf.as_slice(), opts);
        assert!(csdb.is_ok(), "{csdb:?}");
        if let Ok(pkg) = csdb {
            // URN:S1000D resolves to graphics/ICN-12345-00001-00001-01.SVG!
            let san = pkg.read_and_sanitize_svg_icn("URN:S1000D:ICN-12345-00001-00001-01");
            assert!(san.is_ok(), "{san:?}");

            // resolve_icn_references skips #frag, resolves URN, deduplicates.
            let ref_xml = br##"<dmodule xmlns:xlink="http://www.w3.org/1999/xlink">
              <a xlink:href="#local"/>
              <graphic xlink:href="URN:S1000D:ICN-12345-00001-00001-01"/>
              <graphic xlink:href="URN:S1000D:ICN-12345-00001-00001-01"/>
            </dmodule>"##;
            if let Ok(doc) = XmlDocument::parse(ref_xml, XmlDocumentOptions::default()) {
                let refs = pkg.resolve_icn_references(&doc);
                assert!(refs.is_ok(), "{refs:?}");
                if let Ok(list) = refs {
                    assert_eq!(list.len(), 1);
                    assert_eq!(
                        list.first().map(|r| r.normalized_entry_path.as_str()),
                        Some("graphics/ICN-12345-00001-00001-01.SVG")
                    );
                }
            }

            // Unparsed NDATA entity with http:// system_id fails closed!
            assert_eq!(
                pkg.read_with_dtd_infoset("DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML")
                    .err()
                    .map(|e| e.kind),
                Some(S1000DFailureKind::ExternalReferenceProhibited)
            );
        }
    }

    // 4. Duplicate DMC across folders in CSDB fails closed.
    let Ok(mut w2) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    let _ = w2.write_entry(
        "a/DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML",
        b"<dmodule/>",
        true,
    );
    let _ = w2.write_entry(
        "b/DMC-BIKE-AAA-D00-00-00-00AA-041A-A.XML",
        b"<dmodule/>",
        true,
    );
    if let Ok(buf) = w2.finish() {
        assert_eq!(
            CsdbPackageReader::open_zip(buf.as_slice(), CsdbPackageOptions::default())
                .err()
                .map(|e| e.kind),
            Some(S1000DFailureKind::DuplicateElement)
        );
    }
}
