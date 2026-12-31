use std::hint::black_box;
use std::time::Instant;

use corexml_compression::{ZstdXmlLimits, compress_zstd_xml, decompress_zstd_xml};
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_gml::{GmlCoordinateOptions, GmlPosListStream};
use corexml_iso20022::{
    Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions, Iso20022HmacAlgorithm,
    Iso20022LauAuthenticator,
};
use corexml_json::{XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json};
use corexml_relaxng::{
    RelaxNgCompilationOptions, RelaxNgSchema, RelaxNgSyntax, RelaxNgValidationOptions,
};
use corexml_schema::{
    XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaValidationOptions,
};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_svg_sanitizer::SvgSanitizer;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};
use corexml_xpath::{
    XmlXPathContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathExpression,
};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter};

fn measure_us<T>(
    crate_name: &str,
    workload: &str,
    payload_bytes: usize,
    warmup: usize,
    iters: usize,
    mut f: impl FnMut() -> T,
) {
    for _ in 0..warmup {
        black_box(f());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        black_box(f());
        samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let min_us = samples[0];
    let med_us = if iters % 2 == 1 {
        samples[iters / 2]
    } else {
        (samples[iters / 2 - 1] + samples[iters / 2]) * 0.5
    };
    let p95_idx = ((0.95 * iters as f64).ceil() as usize)
        .saturating_sub(1)
        .min(iters - 1);
    let p95_us = samples[p95_idx];
    let ops_per_s = 1_000_000.0 / med_us;
    println!(
        "{{\"lang\":\"rust\",\"engine\":\"corexml-rs\",\"crate\":\"{crate_name}\",\"workload\":\"{workload}\",\"payload_bytes\":{payload_bytes},\"min_us\":{min_us:.2},\"median_us\":{med_us:.2},\"p95_us\":{p95_us:.2},\"ops_per_s\":{ops_per_s:.1}}}"
    );
}

pub fn run_companions(verify_only: bool) {
    // 1. XPath 1.0 & XPath 2.0 over a 500-item order XML
    let mut order_xml = String::from("<Orders>");
    for i in 1..=500u32 {
        order_xml.push_str(&format!(
            "<Order id=\"{i}\" region=\"us\"><Amount>{}</Amount></Order>",
            i * 10
        ));
    }
    order_xml.push_str("</Orders>");
    let order_bytes = order_xml.as_bytes();
    let dom = XmlDocument::parse(order_bytes, XmlDocumentOptions::default()).expect("dom");
    let xdoc = XmlXPathDocument::from_document(&dom);

    let xp1 = XmlXPathExpression::compile("sum(/Orders/Order/Amount)", None, None).expect("xp1");
    let xp1_val = xp1
        .evaluate_string(&xdoc, xdoc.root_node(), &XmlXPathContext::new())
        .expect("xp1 eval");
    assert_eq!(xp1_val.as_str(), "1252500");

    let xp2 = XmlXPath2Expression::compile("count(/Orders/Order[@region = 'us'])", None, None)
        .expect("xp2");
    let xp2_opts = XmlXPath2Options::default();
    let xp2_budget = XmlXPathExecutionBudget::new(
        xp2_opts.max_evaluation_steps,
        xp2_opts.max_total_string_chars,
    );
    let xp2_val = xp2
        .evaluate(&xdoc, xdoc.root_node(), &XmlXPath2Context::new())
        .and_then(|s| s.to_string_value(&xdoc, &xp2_budget, xp2_opts.max_string_length))
        .expect("xp2 eval");
    assert_eq!(xp2_val, "500");

    if !verify_only {
        measure_us("corexml-xpath", "xpath1_sum_500", order_bytes.len(), 10, 50, || {
            xp1.evaluate_string(&xdoc, xdoc.root_node(), &XmlXPathContext::new())
                .expect("xp1")
        });
        measure_us("corexml-xpath2", "xpath2_count_500", order_bytes.len(), 10, 50, || {
            let b = XmlXPathExecutionBudget::new(
                xp2_opts.max_evaluation_steps,
                xp2_opts.max_total_string_chars,
            );
            xp2.evaluate(&xdoc, xdoc.root_node(), &XmlXPath2Context::new())
                .and_then(|s| s.to_string_value(&xdoc, &b, xp2_opts.max_string_length))
                .expect("xp2")
        });
    }

    // 2. XSD 1.0 streaming validation
    let xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="Orders">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="Order" maxOccurs="unbounded">
              <xs:complexType>
                <xs:sequence>
                  <xs:element name="Amount" type="xs:integer"/>
                </xs:sequence>
                <xs:attribute name="id" type="xs:integer" use="required"/>
                <xs:attribute name="region" type="xs:string" use="required"/>
              </xs:complexType>
            </xs:element>
          </xs:sequence>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let compiled_xsd =
        XmlCompiledSchema::compile_bytes(xsd, &XmlSchemaCompilationOptions::default())
            .expect("xsd compile");
    let xsd_opts = XmlSchemaValidationOptions::default();
    assert!(compiled_xsd.validate_bytes(order_bytes, &xsd_opts).is_valid());
    if !verify_only {
        measure_us("corexml-schema", "xsd10_validate_500", order_bytes.len(), 5, 30, || {
            let r = compiled_xsd.validate_bytes(order_bytes, &xsd_opts);
            assert!(r.is_valid());
            r
        });
    }

    // 3. ISO Schematron validation
    let sch = br#"<schema xmlns="http://purl.oclc.org/dsdl/schematron">
      <pattern id="p1">
        <rule context="Order">
          <assert test="number(Amount) &gt; 0">Amount must be positive</assert>
        </rule>
      </pattern>
    </schema>"#;
    let compiled_sch =
        SchematronSchema::compile(sch, &SchematronCompilationOptions::default()).expect("sch");
    let sch_opts = SchematronValidationOptions::default();
    assert!(
        compiled_sch
            .validate_bytes(order_bytes, &sch_opts)
            .expect("sch val")
            .is_valid
    );
    if !verify_only {
        measure_us("corexml-schematron", "schematron_500", order_bytes.len(), 5, 25, || {
            let r = compiled_sch.validate_bytes(order_bytes, &sch_opts).expect("sch");
            assert!(r.is_valid);
            r
        });
    }

    // 4. RELAX NG Compact validation
    let rnc = br#"
      start = element Orders {
        element Order {
          attribute id { text },
          attribute region { text },
          element Amount { text }
        }+
      }
    "#;
    let compiled_rng = RelaxNgSchema::compile_bytes(
        rnc,
        RelaxNgSyntax::Compact,
        &RelaxNgCompilationOptions::default(),
    )
    .expect("rng");
    let rng_opts = RelaxNgValidationOptions::default();
    assert!(compiled_rng.validate_bytes(order_bytes, &rng_opts).is_valid);
    if !verify_only {
        measure_us("corexml-relaxng", "rnc_validate_500", order_bytes.len(), 5, 30, || {
            let r = compiled_rng.validate_bytes(order_bytes, &rng_opts);
            assert!(r.is_valid);
            r
        });
    }

    // 5. FHIR R4 XML <-> JSON round-trip (single Organization, rich Patient, Bundle-50, Bundle-250)
    let fhir_xml = br#"<Organization xmlns="http://hl7.org/fhir"><id value="org-1"/><active value="true"/><name value="Acme Health QHIN"/><identifier><system value="urn:ietf:rfc:3986"/><value value="urn:oid:2.16.840.1.113883.3.7204.1"/></identifier><telecom><system value="url"/><value value="https://qhin.example.org/fhir"/></telecom></Organization>"#;
    let json_opts = XmlJsonTranscodeOptions::default();
    let fhir_json = fhir_xml_to_json(fhir_xml, &json_opts).expect("fhir xml->json");
    let fhir_rt = fhir_json_to_xml(fhir_json.as_slice(), &json_opts).expect("fhir json->xml");
    assert!(!fhir_rt.is_empty());

    let fhir_patient_xml = concat!(
        r#"<Patient xmlns="http://hl7.org/fhir">"#,
        r#"<id value="pat-bench-1"/>"#,
        r#"<text><status value="generated"/><div xmlns="http://www.w3.org/1999/xhtml"><p>Patient <b>Jane Doe</b> &amp; clinical summary</p></div></text>"#,
        r#"<identifier><use value="official"/><system value="urn:oid:2.16.840.1.113883.4.1"/><value value="MRN-90042"/></identifier>"#,
        r#"<active value="true"/>"#,
        r#"<name><use value="official"/><family value="Doe"/><given value="Jane"/><given value="Marie"/></name>"#,
        r#"<telecom><system value="phone"/><value value="+1-555-0100"/><use value="home"/><rank value="1"/></telecom>"#,
        r#"<gender value="female"/>"#,
        r#"<birthDate value="1985-04-12"><extension url="http://hl7.org/fhir/StructureDefinition/patient-birthTime"><valueDateTime value="1985-04-12T08:15:00Z"/></extension></birthDate>"#,
        r#"<deceasedBoolean value="false"/>"#,
        r#"<address><use value="home"/><line value="123 Main St"/><city value="Columbus"/><state value="OH"/><postalCode value="43215"/><country value="US"/></address>"#,
        r#"<contact><name><family value="Doe"/><given value="John"/></name><gender value="male"/></contact>"#,
        r#"<communication><language><coding><system value="urn:ietf:bcp:47"/><code value="en"/></coding></language><preferred value="true"/></communication>"#,
        r#"</Patient>"#
    );
    let fhir_patient_bytes = fhir_patient_xml.as_bytes();
    let fhir_patient_json =
        fhir_xml_to_json(fhir_patient_bytes, &json_opts).expect("patient xml->json");
    let fhir_patient_rt =
        fhir_json_to_xml(fhir_patient_json.as_slice(), &json_opts).expect("patient json->xml");
    assert!(
        std::str::from_utf8(fhir_patient_json.as_slice())
            .unwrap_or("")
            .contains("\"resourceType\":\"Patient\"")
    );
    assert!(!fhir_patient_rt.is_empty());

    let build_fhir_bundle = |entries: usize| -> String {
        let mut s = format!(
            r#"<Bundle xmlns="http://hl7.org/fhir"><id value="bnd-{entries}"/><type value="searchset"/><total value="{entries}"/>"#
        );
        for i in 0..entries {
            match i % 3 {
                0 => s.push_str(&format!(
                    r#"<entry><fullUrl value="https://qhin.example.org/fhir/Patient/p-{i}"/><resource><Patient xmlns="http://hl7.org/fhir"><id value="p-{i}"/><active value="true"/><name><family value="Doe{i}"/><given value="Jane"/></name><gender value="female"/><birthDate value="1985-04-12"/></Patient></resource><search><mode value="match"/><score value="0.9500"/></search></entry>"#
                )),
                1 => s.push_str(&format!(
                    r#"<entry><fullUrl value="https://qhin.example.org/fhir/Observation/o-{i}"/><resource><Observation xmlns="http://hl7.org/fhir"><id value="o-{i}"/><status value="final"/><code><coding><system value="http://loinc.org"/><code value="8310-5"/></coding></code><subject><reference value="Patient/p-{i}"/></subject><valueQuantity><value value="98.60"/><unit value="degF"/></valueQuantity></Observation></resource><search><mode value="include"/></search></entry>"#
                )),
                _ => s.push_str(&format!(
                    r#"<entry><fullUrl value="https://qhin.example.org/fhir/Organization/org-{i}"/><resource><Organization xmlns="http://hl7.org/fhir"><id value="org-{i}"/><active value="true"/><name value="Hospital {i}"/></Organization></resource></entry>"#
                )),
            }
        }
        s.push_str("</Bundle>");
        s
    };

    let bundle_50_xml = build_fhir_bundle(50);
    let bundle_50_bytes = bundle_50_xml.as_bytes();
    let bundle_50_json = fhir_xml_to_json(bundle_50_bytes, &json_opts).expect("b50 xml->json");
    let bundle_50_rt =
        fhir_json_to_xml(bundle_50_json.as_slice(), &json_opts).expect("b50 json->xml");
    assert!(
        std::str::from_utf8(bundle_50_json.as_slice())
            .unwrap_or("")
            .contains("\"total\":50")
    );
    assert!(!bundle_50_rt.is_empty());

    let bundle_250_opts = XmlJsonTranscodeOptions {
        max_elements: 200_000,
        max_document_bytes: 16 * 1024 * 1024,
        ..XmlJsonTranscodeOptions::default()
    };
    let bundle_250_xml = build_fhir_bundle(250);
    let bundle_250_bytes = bundle_250_xml.as_bytes();
    let bundle_250_json =
        fhir_xml_to_json(bundle_250_bytes, &bundle_250_opts).expect("b250 xml->json");
    let bundle_250_rt =
        fhir_json_to_xml(bundle_250_json.as_slice(), &bundle_250_opts).expect("b250 json->xml");
    assert!(
        std::str::from_utf8(bundle_250_json.as_slice())
            .unwrap_or("")
            .contains("\"total\":250")
    );
    assert!(!bundle_250_rt.is_empty());

    if !verify_only {
        measure_us("corexml-json", "fhir_r4_xml_to_json", fhir_xml.len(), 15, 100, || {
            fhir_xml_to_json(fhir_xml, &json_opts).expect("xml->json")
        });
        measure_us("corexml-json", "fhir_r4_json_to_xml", fhir_json.len(), 15, 100, || {
            fhir_json_to_xml(fhir_json.as_slice(), &json_opts).expect("json->xml")
        });
        measure_us(
            "corexml-json",
            "fhir_r4_patient_xml_to_json",
            fhir_patient_bytes.len(),
            15,
            100,
            || fhir_xml_to_json(fhir_patient_bytes, &json_opts).expect("patient xml->json"),
        );
        measure_us(
            "corexml-json",
            "fhir_r4_patient_json_to_xml",
            fhir_patient_json.len(),
            15,
            100,
            || {
                fhir_json_to_xml(fhir_patient_json.as_slice(), &json_opts)
                    .expect("patient json->xml")
            },
        );
        measure_us(
            "corexml-json",
            "fhir_r4_bundle_50_xml_to_json",
            bundle_50_bytes.len(),
            5,
            25,
            || fhir_xml_to_json(bundle_50_bytes, &json_opts).expect("b50 xml->json"),
        );
        measure_us(
            "corexml-json",
            "fhir_r4_bundle_50_json_to_xml",
            bundle_50_json.len(),
            5,
            25,
            || fhir_json_to_xml(bundle_50_json.as_slice(), &json_opts).expect("b50 json->xml"),
        );
        measure_us(
            "corexml-json",
            "fhir_r4_bundle_250_xml_to_json",
            bundle_250_bytes.len(),
            3,
            15,
            || fhir_xml_to_json(bundle_250_bytes, &bundle_250_opts).expect("b250 xml->json"),
        );
        measure_us(
            "corexml-json",
            "fhir_r4_bundle_250_json_to_xml",
            bundle_250_json.len(),
            3,
            15,
            || {
                fhir_json_to_xml(bundle_250_json.as_slice(), &bundle_250_opts)
                    .expect("b250 json->xml")
            },
        );
    }

    // 6. SVG 1.1/2 allowlist sanitization
    let svg = br##"<svg xmlns="http://www.w3.org/2000/svg" width="100" height="100" onload="alert(1)"><script>evil()</script><g fill="#0055aa"><rect x="10" y="10" width="80" height="80"/><circle cx="50" cy="50" r="25"/></g></svg>"##;
    let sanitizer = SvgSanitizer::default();
    let (san_svg, _) = sanitizer.sanitize(svg).expect("svg");
    assert!(!std::str::from_utf8(san_svg.as_slice()).unwrap_or("").contains("script"));
    if !verify_only {
        measure_us("corexml-svg-sanitizer", "svg_sanitize", svg.len(), 15, 100, || {
            sanitizer.sanitize(svg).expect("svg")
        });
    }

    // 7. Trivia minimal-diff span patching
    let csproj = br#"<Project Sdk="Microsoft.NET.Sdk">
  <!-- Keep comment & formatting verbatim -->
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <Version>0.1.0</Version>
  </PropertyGroup>
</Project>
"#;
    let trivia_opts = XmlTriviaOptions::default();
    let parsed_trivia = XmlTriviaDocument::parse(csproj, trivia_opts).expect("trivia");
    let find_version_idx = |doc: &XmlTriviaDocument| {
        (0usize..)
            .map_while(|i| doc.element(i).map(|e| (i, e)))
            .find(|(_, e)| e.local_name == "Version")
            .map(|(i, _)| i)
            .expect("Version elem")
    };
    let ver_idx = find_version_idx(&parsed_trivia);
    let mut patcher = XmlSpanPatcher::new(&parsed_trivia);
    patcher.replace_element_text(ver_idx, "0.2.0").expect("patch");
    let patched = patcher.apply().expect("apply");
    assert!(std::str::from_utf8(patched.as_slice()).unwrap_or("").contains("<Version>0.2.0</Version>"));
    if !verify_only {
        measure_us("corexml-trivia", "minimal_diff_patch", csproj.len(), 15, 100, || {
            let doc = XmlTriviaDocument::parse(csproj, trivia_opts).expect("parse");
            let idx = find_version_idx(&doc);
            let mut p = XmlSpanPatcher::new(&doc);
            p.replace_element_text(idx, "0.2.0").expect("patch");
            p.apply().expect("apply")
        });
    }

    // 8. ZIP + Zstandard XML compression round-trip
    let zstd_limits = ZstdXmlLimits::default();
    let zstd_comp = compress_zstd_xml(order_bytes, None, &zstd_limits).expect("zstd comp");
    let zstd_dec = decompress_zstd_xml(zstd_comp.as_slice(), None, &zstd_limits).expect("zstd dec");
    assert_eq!(zstd_dec.as_slice(), order_bytes);

    let zip_limits = XmlZipPackageLimits::default();
    let mut zw = XmlZipPackageWriter::new(zip_limits.clone()).expect("zip writer");
    zw.write_entry("orders.xml", order_bytes, true).expect("zip write");
    let zip_bytes = zw.finish().expect("zip finish");
    let mut zr = XmlZipPackageReader::open(zip_bytes.as_slice(), zip_limits.clone()).expect("zip open");
    assert_eq!(zr.read_entry_bytes("orders.xml").expect("zip read").as_slice(), order_bytes);

    if !verify_only {
        measure_us("corexml-compression", "zstd_compress_orders", order_bytes.len(), 10, 50, || {
            compress_zstd_xml(order_bytes, None, &zstd_limits).expect("zstd comp")
        });
        measure_us("corexml-compression", "zstd_decompress_orders", zstd_comp.len(), 10, 50, || {
            decompress_zstd_xml(zstd_comp.as_slice(), None, &zstd_limits).expect("zstd dec")
        });
        measure_us("corexml-zip", "zip_write_read_orders", order_bytes.len(), 5, 30, || {
            let mut w = XmlZipPackageWriter::new(zip_limits.clone()).expect("w");
            w.write_entry("orders.xml", order_bytes, true).expect("we");
            let buf = w.finish().expect("fin");
            let mut r = XmlZipPackageReader::open(buf.as_slice(), zip_limits.clone()).expect("open");
            r.read_entry_bytes("orders.xml").expect("re")
        });
    }

    // 9. GML streaming coordinate parsing (10,000 points = 20,000 f64s)
    let mut gml = String::from(
        r#"<gml:LineString xmlns:gml="http://www.opengis.net/gml/3.2" srsDimension="2"><gml:posList>"#,
    );
    for i in 0..10_000usize {
        if i > 0 {
            gml.push(' ');
        }
        gml.push_str(&format!("{:.4} {:.4}", 35.0 + (i as f64) * 0.0001, -97.0 - (i as f64) * 0.0001));
    }
    gml.push_str("</gml:posList></gml:LineString>");
    let gml_bytes = gml.as_bytes();
    let gml_opts = GmlCoordinateOptions {
        max_coordinate_count: 100_000,
        ..GmlCoordinateOptions::default()
    };
    let count_gml = || {
        let mut reader = GmlPosListStream::new(gml_bytes, gml_opts).expect("gml init");
        let mut total = 0usize;
        let mut buf = [0.0f64; 256];
        while reader.move_next_pos_list().expect("pos_list") {
            loop {
                let n = reader.read_doubles(&mut buf).expect("read_doubles");
                if n == 0 {
                    break;
                }
                total += n;
            }
        }
        total
    };
    assert_eq!(count_gml(), 20_000);
    if !verify_only {
        measure_us("corexml-gml", "gml_stream_10k_points", gml_bytes.len(), 5, 30, count_gml);
    }

    // 10. ISO 20022 Business Message envelope validation + HMAC-SHA256 LAU
    let iso_xml = br#"<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02"><AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02"><Fr><FIId><FinInstnId><BICFI>BANKUS33XXX</BICFI></FinInstnId></FIId></Fr><To><FIId><FinInstnId><BICFI>BANKGB2LXXX</BICFI></FinInstnId></FIId></To><BizMsgIdr>MSG-2026-0001</BizMsgIdr><MsgDefIdr>pacs.008.001.08</MsgDefIdr><CreDt>2026-12-30T15:00:00Z</CreDt></AppHdr><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf><GrpHdr><MsgId>MSG-2026-0001</MsgId><CreDtTm>2026-12-30T15:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf></GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>E2E-1</EndToEndId></PmtId><IntrBkSttlmAmt Ccy="USD">1250.00</IntrBkSttlmAmt></CdtTrfTxInf></FIToFICstmrCdtTrf></Document></Envelope>"#;
    let iso_opts = Iso20022EnvelopeValidationOptions::default();
    assert!(Iso20022EnvelopeReader::validate_envelope(iso_xml, &iso_opts, None).is_valid());
    let lau_key = [0x42u8; 32];
    let mac = Iso20022LauAuthenticator::compute_exact_mac(
        iso_xml,
        &lau_key,
        Iso20022HmacAlgorithm::HmacSha256,
    )
    .expect("lau compute");
    assert!(
        Iso20022LauAuthenticator::verify_exact_mac(
            iso_xml,
            &mac,
            &lau_key,
            Iso20022HmacAlgorithm::HmacSha256
        )
        .is_ok()
    );
    if !verify_only {
        measure_us("corexml-iso20022", "envelope_validate_and_lau", iso_xml.len(), 15, 100, || {
            let r = Iso20022EnvelopeReader::validate_envelope(iso_xml, &iso_opts, None);
            assert!(r.is_valid());
            Iso20022LauAuthenticator::verify_exact_mac(
                iso_xml,
                &mac,
                &lau_key,
                Iso20022HmacAlgorithm::HmacSha256,
            )
            .expect("lau")
        });
    }
}
