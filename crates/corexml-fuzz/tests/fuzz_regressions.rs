//! Permanent deterministic fuzz regression corpus & xorshift64 mutation suite (12,000+ runs).

use corexml_fuzz::{
    fuzz_as4_rm_wsdl, fuzz_c14n_idempotency, fuzz_catalog_parse, fuzz_crypto_legacy_and_xades,
    fuzz_dom_arena, fuzz_dtd_infoset, fuzz_epub_publishing, fuzz_finance_xbrl, fuzz_geospatial,
    fuzz_gov_tax_codelists, fuzz_http_axum_soap, fuzz_media_buildtools_localization,
    fuzz_relaxng_and_nvdl, fuzz_s1000d_manufacturing, fuzz_saml2_protocol_redirect_metadata,
    fuzz_scalar_and_retry, fuzz_schematron_compile_and_validate, fuzz_serde_bridge,
    fuzz_trivia_linking_svg, fuzz_utf8_reader, fuzz_utf8_writer, fuzz_xml_json_transcode,
    fuzz_xmldsig_xsw, fuzz_xmlenc_decrypt, fuzz_xpath_eval, fuzz_xpath2_eval,
    fuzz_xsd_compile_and_validate, fuzz_zip_asic_compression,
};
use proptest::prelude::*;

const SEEDS: &[&[u8]] = &[
    b"",
    b"<a/>",
    b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><r xmlns=\"urn:d\" xmlns:p=\"urn:p\" p:a=\"1\">hi</r>",
    b"<?xml version=\"1.1\"?><a xmlns:p=\"urn:x\"><b xmlns:p=\"\">&#x1;\xC2\x85</b></a>",
    b"\xEF\xBB\xBF<a/>",
    b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>",
    b"\xFF\xFE<\x00?\x00x\x00m\x00l\x00 \x00e\x00n\x00c\x00o\x00d\x00i\x00n\x00g\x00=\x00'\x00u\x00t\x00f\x00-\x008\x00'\x00?\x00>\x00<r/>",
    b"\x00\x00\xFE\xFF\x00\x00\x00<\x00\x00\x00a\x00\x00\x00/\x00\x00\x00>",
    b"<!DOCTYPE r [<!ENTITY a \"x\">]><r>&a;</r>",
    b"<!DOCTYPE r SYSTEM \"file:///etc/passwd\" [<!ENTITY xxe SYSTEM \"file:///etc/hostname\">]><r>&xxe;</r>",
    b"<!DOCTYPE r [<!ENTITY a \"0123456789\"><!ENTITY b \"&a;&a;&a;&a;\">]><r>&b;</r>",
    b"<r>&#x0;</r>",
    b"<r>&#x1;</r>",
    b"<r>&#xD800;</r>",
    b"<r>&#99999999999999999999999999;</r>",
    b"<r>&#0000000000000000009;</r>",
    b"<r xmlns:a=\"urn:same\" xmlns:b=\"urn:same\" a:id=\"1\" b:id=\"2\"/>",
    b"<r><![CDATA[a]]>b<!--c--><?pi d?></r>",
    b"<r><![CDATA[split]]]]><![CDATA[>ok]]></r>",
    b"<r><!--bad--comment--></r>",
    b"<r><?xml version=\"1.0\"?></r>",
    b"<r><?pi bad?>tail?></r>",
    b"<doc xml:base=\"http://example.org/a/b/c/\"><sub xml:base=\"../d/\"><t xml:base=\"e.xml#f\"/></sub></doc>",
    b"<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" ID=\"x\"><ds:Signature><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/><ds:SignatureMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#rsa-sha1\"/><ds:Reference URI=\"#x\"><ds:DigestMethod Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/><ds:DigestValue>AA==</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature></doc>",
    b"<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" xmlns:wsu=\"http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd\" ID=\"dup\"><a wsu:Id=\"dup\"/><ds:Signature><ds:KeyInfo><ds:RetrievalMethod URI=\"http://evil/\"/></ds:KeyInfo></ds:Signature></doc>",
    b"<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Signature><ds:SignedInfo><ds:Reference URI=\"http://evil/x\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>",
    b"<doc xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:Signature><ds:SignedInfo><ds:Reference URI=\"#x\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xslt-19991116\"/></ds:Transforms></ds:Reference></ds:SignedInfo></ds:Signature></doc>",
    b"\x30\x06\x02\x01\x01\x02\x01\x02",
    b"\x30\x06\x02\x01\x01\x02\x01\x02\x00",
    b"AB==",
    b"2024-02-29T24:00:00.000Z",
    b"-P1Y2M3DT4H5M6.5S",
    b"<a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a><a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a></a>",
    // Curated synthetic non-W3C seeds for M22-M24 hardened parsers & verticals:
    b"<grammar xmlns=\"http://relaxng.org/ns/structure/1.0\"><start><element name=\"r\"><text/></element></start></grammar>",
    b"start = element r { attribute id { xsd:ID }?, text }",
    b"<rules xmlns=\"http://purl.oclc.org/dsdl/nvdl/ns/structure/1.0\"><namespace ns=\"urn:x\"><validate schema=\"s.rng\"/></namespace></rules>",
    b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script><use id=\"a\" href=\"#b\"/><use id=\"b\" href=\"#a\"/><a href=\"javascript:alert(1)\"><rect width=\"10\" height=\"10\"/></a></svg>",
    b"<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"r1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>",
    b"<definitions xmlns=\"http://schemas.xmlsoap.org/wsdl/\" targetNamespace=\"urn:svc\"/>",
    b"<gpx xmlns=\"http://www.topografix.com/GPX/1/1\" version=\"1.1\" creator=\"t\"><wpt lat=\"95.0\" lon=\"200.0\"/></gpx>",
    b"<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Document><NetworkLink><Link><href>https://evil.invalid/x.kml</href></Link></NetworkLink></Document></kml>",
    b"<gml:FeatureCollection xmlns:gml=\"http://www.opengis.net/gml/3.2\"><gml:posList srsDimension=\"2\">1 2 3</gml:posList></gml:FeatureCollection>",
    b"<tt xmlns=\"http://www.w3.org/ns/ttml\" xmlns:ttp=\"http://www.w3.org/ns/ttml#parameter\" ttp:timeBase=\"media\" ttp:frameRateMultiplier=\"1000 1001\"><body begin=\"1s\"><div begin=\"2s\"><p begin=\"0s\" end=\"5s\" dur=\"2s\"><span>Hi</span></p></div></body></tt>",
    b"<xbrli:xbrl xmlns:xbrli=\"http://www.xbrl.org/2003/instance\"><xbrli:context id=\"C1\"><xbrli:entity><xbrli:identifier scheme=\"urn:x\">1</xbrli:identifier></xbrli:entity><xbrli:period><xbrli:instant>2026-02-30</xbrli:instant></xbrli:period></xbrli:context></xbrli:xbrl>",
    b"<BusinessMessage xmlns=\"urn:iso:std:iso:20022:tech:xsd:business\"><AppHdr xmlns=\"urn:iso:std:iso:20022:tech:xsd:head.001.001.03\"><BizMsgIdr>M1</BizMsgIdr><MsgDefIdr>pacs.008.001.10</MsgDefIdr><CreDt>2026-03-15T10:30:00Z</CreDt></AppHdr><Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.001.001.11\"><CstmrCdtTrfInitn/></Document></BusinessMessage>",
];

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn mutate(seed: &[u8], rng: &mut u64, other: &[u8]) -> Vec<u8> {
    let mut out = seed.to_vec();
    let ops = (xorshift64(rng) % 4).saturating_add(1);
    for _ in 0..ops {
        let kind = xorshift64(rng) % 4;
        match kind {
            0 if !out.is_empty() => {
                let idx = (xorshift64(rng) as usize) % out.len();
                let bit = 1u8 << ((xorshift64(rng) % 8) as u8);
                if let Some(slot) = out.get_mut(idx) {
                    *slot ^= bit;
                }
            }
            1 if out.len() < 1024 => {
                let idx = (xorshift64(rng) as usize) % out.len().saturating_add(1);
                let byte = (xorshift64(rng) & 0xFF) as u8;
                out.insert(idx, byte);
            }
            2 if !out.is_empty() => {
                let idx = (xorshift64(rng) as usize) % out.len();
                let _ = out.remove(idx);
            }
            _ if !other.is_empty() && out.len() < 1024 => {
                let take = (xorshift64(rng) as usize) % other.len().min(16).saturating_add(1);
                if let Some(tail) = other.get(..take) {
                    out.extend_from_slice(tail);
                }
            }
            _ => {}
        }
    }
    out
}

#[test]
fn seed_corpus_and_deterministic_mutations_never_panic_or_violate_c14n() {
    let run_all_28 = |data: &[u8]| {
        fuzz_utf8_reader(data);
        fuzz_utf8_writer(data);
        fuzz_dom_arena(data);
        assert!(fuzz_c14n_idempotency(data));
        fuzz_xmldsig_xsw(data);
        fuzz_scalar_and_retry(data);
        fuzz_xpath_eval(data);
        fuzz_catalog_parse(data);
        fuzz_xsd_compile_and_validate(data);
        fuzz_serde_bridge(data);
        fuzz_xml_json_transcode(data);
        fuzz_schematron_compile_and_validate(data);
        fuzz_xpath2_eval(data);
        fuzz_relaxng_and_nvdl(data);
        fuzz_dtd_infoset(data);
        fuzz_xmlenc_decrypt(data);
        fuzz_crypto_legacy_and_xades(data);
        fuzz_saml2_protocol_redirect_metadata(data);
        fuzz_as4_rm_wsdl(data);
        fuzz_http_axum_soap(data);
        fuzz_zip_asic_compression(data);
        fuzz_trivia_linking_svg(data);
        fuzz_finance_xbrl(data);
        fuzz_gov_tax_codelists(data);
        fuzz_epub_publishing(data);
        fuzz_s1000d_manufacturing(data);
        fuzz_geospatial(data);
        fuzz_media_buildtools_localization(data);
    };

    for seed in SEEDS {
        run_all_28(seed);
    }

    let mut rng = 0xC0DE_FEED_5EED_2026u64;
    let total_mutations = 2_048usize;
    for iter in 0..total_mutations {
        let s1 = SEEDS.get(iter % SEEDS.len()).copied().unwrap_or(b"");
        let s2 = SEEDS
            .get((xorshift64(&mut rng) as usize) % SEEDS.len())
            .copied()
            .unwrap_or(b"");
        let mutated = mutate(s1, &mut rng, s2);
        run_all_28(&mutated);
    }
    for cat in [
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"><uri name="u" uri="a.xsd"/></catalog>"#.as_slice(),
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"><rewriteURI uriStartString="http://a/" rewritePrefix="b/"/></catalog>"#.as_slice(),
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"><nextCatalog catalog="../escape.xml"/></catalog>"#.as_slice(),
    ] {
        fuzz_catalog_parse(cat);
    }
    for xsd in [
        br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:element name="root" type="xs:string"/></xs:schema>"#.as_slice(),
        br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:redefine schemaLocation="x.xsd"/></xs:schema>"#.as_slice(),
        br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:simpleType name="s"><xs:restriction base="xs:string"><xs:pattern value="a{99999}"/></xs:restriction></xs:simpleType></xs:schema>"#.as_slice(),
    ] {
        fuzz_xsd_compile_and_validate(xsd);
    }
    for expr in [
        "//*//*//*",
        "/r/ancestor-or-self::*[last()]",
        "concat(translate('abc','a','x'), substring('12345', 1.5, 2.6))",
        "count(/r/p:* | id('x1')) + round(-0.5)",
        "boolean(lang('en') and /r/a = 1 and /r/c != 'no')",
        "1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1",
    ] {
        fuzz_xpath_eval(expr.as_bytes());
    }
}

proptest! {
    #[test]
    fn proptest_all_six_fuzz_targets(data in proptest::collection::vec(any::<u8>(), 0..256)) {
        fuzz_utf8_reader(&data);
        fuzz_utf8_writer(&data);
        fuzz_dom_arena(&data);
        prop_assert!(fuzz_c14n_idempotency(&data));
        fuzz_xmldsig_xsw(&data);
        fuzz_scalar_and_retry(&data);
        fuzz_xpath_eval(&data);
        fuzz_catalog_parse(&data);
        fuzz_xsd_compile_and_validate(&data);
        fuzz_serde_bridge(&data);
        fuzz_xml_json_transcode(&data);
        fuzz_schematron_compile_and_validate(&data);
        fuzz_xpath2_eval(&data);
        fuzz_relaxng_and_nvdl(&data);
        fuzz_dtd_infoset(&data);
        fuzz_xmlenc_decrypt(&data);
        fuzz_crypto_legacy_and_xades(&data);
        fuzz_saml2_protocol_redirect_metadata(&data);
        fuzz_as4_rm_wsdl(&data);
        fuzz_http_axum_soap(&data);
        fuzz_zip_asic_compression(&data);
        fuzz_trivia_linking_svg(&data);
        fuzz_finance_xbrl(&data);
        fuzz_gov_tax_codelists(&data);
        fuzz_epub_publishing(&data);
        fuzz_s1000d_manufacturing(&data);
        fuzz_geospatial(&data);
        fuzz_media_buildtools_localization(&data);
    }
}
