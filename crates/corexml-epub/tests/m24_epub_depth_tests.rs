//! Depth & adversarial parity tests for `corexml-epub` (Issue #42 Wave B1.2).

use corexml_epub::{
    EPUB_MEDIA_TYPE, EpubPackage, EpubPackageLimits, EpubValidationOptions, EpubValidator,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[allow(clippy::too_many_arguments)]
fn build_custom_epub(
    container_override: Option<&[u8]>,
    opf_override: Option<&[u8]>,
    nav_override: Option<&[u8]>,
    ch1_override: Option<&[u8]>,
    extra: &[(&str, &[u8])],
    opf_extra_manifest: &str,
    opf_extra_spine: &str,
    opf_meta_extra: &str,
) -> Vec<u8> {
    let Ok(mut w) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return Vec::new();
    };
    let _ = w.write_stored_first_entry("mimetype", EPUB_MEDIA_TYPE.as_bytes());
    let default_container = br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>"#;
    let default_opf = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="uid">urn:uuid:12345678-1234-1234-1234-123456789abc</dc:identifier>
    <dc:title>Depth Test Book</dc:title>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">2026-01-15T12:00:00Z</meta>
    {opf_meta_extra}
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/>
    {opf_extra_manifest}
  </manifest>
  <spine><itemref idref="ch1"/>{opf_extra_spine}</spine>
</package>"#
    );
    let default_nav =
        br#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>Contents</title></head>
<body><nav epub:type="toc"><ol><li><a href="ch1.xhtml">Chapter 1</a></li></ol></nav></body>
</html>"#;
    let default_ch1 = br#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Ch1</title></head><body><p>Hello</p></body></html>"#;

    let _ = w.write_entry(
        "META-INF/container.xml",
        container_override.unwrap_or(default_container),
        true,
    );
    let _ = w.write_entry(
        "EPUB/package.opf",
        opf_override.unwrap_or(default_opf.as_bytes()),
        true,
    );
    let _ = w.write_entry("EPUB/nav.xhtml", nav_override.unwrap_or(default_nav), true);
    let _ = w.write_entry("EPUB/ch1.xhtml", ch1_override.unwrap_or(default_ch1), true);
    for &(path, bytes) in extra {
        let _ = w.write_entry(path, bytes, true);
    }
    w.finish().map(|b| b.to_vec()).unwrap_or_default()
}

#[test]
fn rejects_prohibited_xml_stylesheet_pis_malformed_xhtml_and_hoists_inline_svgs() {
    let xsl_ch1 = br#"<?xml-stylesheet type="text/xsl" href="evil.xsl"?>
<?xml-stylesheet type="text/css" href="https://evil.invalid/a.css"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:xlink="http://www.w3.org/1999/xlink">
  <head><title>Ch1</title></head>
  <body>
    <svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><a xlink:href="javascript:alert(1)"/></svg>
    <svg xmlns="http://www.w3.org/2000/svg"><rect width="5" height="5"/><script>alert(2)</script></svg>
  </body>
</html>"#;
    let epub = build_custom_epub(None, None, None, Some(xsl_ch1), &[], "", "", "");
    let Ok(mut pkg) = EpubPackage::open(&epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let res = EpubValidator::validate(&mut pkg, &EpubValidationOptions::default());
    assert!(!res.is_valid);
    let codes: Vec<&str> = res.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(
        codes.contains(&"EPUB_PROHIBITED_XML_STYLESHEET"),
        "{codes:?}"
    );
    assert!(codes.contains(&"EPUB_EXTERNAL_LINK_BLOCKED"), "{codes:?}");
    assert!(
        codes.contains(&"EPUB_SVG_UNSAFE_CONTENT_STRIPPED"),
        "{codes:?}"
    );
    assert!(res.sanitized_svgs.contains_key("EPUB/ch1.xhtml#svg1"));
    assert!(res.sanitized_svgs.contains_key("EPUB/ch1.xhtml#svg2"));

    // DTD inside XHTML chapter must fail closed (never silently ignored).
    let dtd_ch1 = b"<!DOCTYPE html><html xmlns=\"http://www.w3.org/1999/xhtml\"/>";
    let dtd_epub = build_custom_epub(None, None, None, Some(dtd_ch1), &[], "", "", "");
    let Ok(mut pkg2) = EpubPackage::open(&dtd_epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&dtd_epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let res2 = EpubValidator::validate(&mut pkg2, &EpubValidationOptions::default());
    assert!(!res2.is_valid);
    assert!(
        res2.diagnostics
            .iter()
            .any(|d| d.code == "EPUB_XHTML_INVALID_XML"),
        "{:?}",
        res2.diagnostics
    );
}

#[test]
fn validates_opf_calendar_dates_spine_core_fallbacks_and_exact_smil_clocks() {
    let smil_ok = br##"<smil xmlns="http://www.w3.org/ns/SMIL" version="3.0">
      <body>
        <par><text src="ch1.xhtml#p1"/><audio src="a.mp3" clipBegin="01:02:03.5" clipEnd="1.5h"/></par>
        <par><text src="ch1.xhtml#p2"/><audio src="a.mp3" clipBegin="500ms" clipEnd="2min"/></par>
        <par><text src="ch1.xhtml#p3"/><audio src="a.mp3" clipBegin="05:30" clipEnd="05:31.25"/></par>
      </body>
    </smil>"##;
    let ok_epub = build_custom_epub(
        None,
        None,
        None,
        None,
        &[("EPUB/ch1.smil", smil_ok), ("EPUB/a.mp3", b"ID3")],
        r#"<item id="s1" href="ch1.smil" media-type="application/smil+xml"/>
           <item id="a1" href="a.mp3" media-type="audio/mpeg"/>"#,
        "",
        "",
    );
    let Ok(mut pkg_ok) = EpubPackage::open(&ok_epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&ok_epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let r_ok = EpubValidator::validate(&mut pkg_ok, &EpubValidationOptions::default());
    assert!(r_ok.is_valid, "{:?}", r_ok.diagnostics);

    // Bad calendar date (Feb 30), duplicate modified, duplicate spine idref, non-core spine item,
    // invalid media-overlay media-type, invalid SMIL clock & protocol-relative external URI.
    let bad_smil = br##"<smil xmlns="http://www.w3.org/ns/SMIL" version="3.0">
      <body>
        <par><text src="#p1"/><audio src="//evil.invalid/a.mp3" clipBegin="5.s" clipEnd="00:65"/></par>
      </body>
    </smil>"##;
    let bad_epub = build_custom_epub(
        None,
        None,
        None,
        None,
        &[("EPUB/bad.smil", bad_smil), ("EPUB/raw.pdf", b"%PDF-1.7")],
        r#"<item id="pdf1" href="raw.pdf" media-type="application/pdf" media-overlay="ch1"/>
           <item id="sbad" href="bad.smil" media-type="application/smil+xml"/>"#,
        r#"<itemref idref="ch1"/><itemref idref="pdf1"/>"#,
        r#"<meta property="dcterms:modified">2026-02-30T00:00:00Z</meta>"#,
    );
    let Ok(mut pkg_bad) = EpubPackage::open(&bad_epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&bad_epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let r_bad = EpubValidator::validate(&mut pkg_bad, &EpubValidationOptions::default());
    assert!(!r_bad.is_valid);
    let codes: Vec<&str> = r_bad.diagnostics.iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "EPUB_OPF_DUPLICATE_MODIFIED",
        "EPUB_OPF_INVALID_MODIFIED",
        "EPUB_SPINE_DUPLICATE_IDREF",
        "EPUB_SPINE_NON_CORE_MEDIATYPE",
        "EPUB_MANIFEST_INVALID_MEDIA_OVERLAY_TYPE",
        "EPUB_LINK_INVALID_FRAGMENT",
        "EPUB_EXTERNAL_LINK_BLOCKED",
        "EPUB_SMIL_INVALID_CLIP_TIME",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }
}

#[test]
fn enforces_signatures_fail_closed_encryption_allowlist_and_container_guards() {
    let sig_xml = br#"<signatures xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
      <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:SignedInfo>
          <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
          <ds:Reference URI="EPUB/ch1.xhtml">
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue>AAAA</ds:DigestValue>
          </ds:Reference>
        </ds:SignedInfo>
        <ds:SignatureValue>AAAA</ds:SignatureValue>
      </ds:Signature>
      <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:SignedInfo>
          <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
          <ds:Reference URI="META-INF/signatures.xml">
            <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
            <ds:DigestValue>AAAA</ds:DigestValue>
          </ds:Reference>
        </ds:SignedInfo>
        <ds:SignatureValue>AAAA</ds:SignatureValue>
      </ds:Signature>
    </signatures>"#;
    let enc_unknown = br#"<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
      <enc:EncryptedData xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
        <enc:EncryptionMethod Algorithm="http://example.invalid/custom-drm"/>
        <enc:CipherData><enc:CipherReference URI="EPUB/ch1.xhtml"/></enc:CipherData>
      </enc:EncryptedData>
    </encryption>"#;

    let epub = build_custom_epub(
        None,
        None,
        None,
        None,
        &[
            ("META-INF/signatures.xml", sig_xml),
            ("META-INF/encryption.xml", enc_unknown),
        ],
        "",
        "",
        "",
    );
    let Ok(mut pkg) = EpubPackage::open(&epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let res = EpubValidator::validate(&mut pkg, &EpubValidationOptions::default());
    assert!(!res.is_valid);
    let codes: Vec<&str> = res.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(
        codes.contains(&"EPUB_SIG_TRUST_POLICY_MISSING"),
        "{codes:?}"
    );
    assert!(codes.contains(&"EPUB_SIG_SELF_REFERENCE"), "{codes:?}");
    assert!(
        codes.contains(&"EPUB_ENC_UNSUPPORTED_ALGORITHM"),
        "{codes:?}"
    );

    // Duplicate <rootfiles> in container.xml rejected at open time.
    let dup_rf = br#"<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
      <rootfiles><rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/></rootfiles>
      <rootfiles><rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/></rootfiles>
    </container>"#;
    let dup_epub = build_custom_epub(Some(dup_rf), None, None, None, &[], "", "", "");
    assert!(EpubPackage::open(&dup_epub, EpubPackageLimits::default()).is_err());

    // Query string in manifest href rejected.
    let query_epub = build_custom_epub(
        None,
        None,
        None,
        None,
        &[],
        r#"<item id="q1" href="ch1.xhtml?x=1" media-type="application/xhtml+xml"/>"#,
        "",
        "",
    );
    let Ok(mut qpkg) = EpubPackage::open(&query_epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&query_epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let qres = EpubValidator::validate(&mut qpkg, &EpubValidationOptions::default());
    assert!(!qres.is_valid);
    assert!(
        qres.diagnostics
            .iter()
            .any(|d| d.code == "EPUB_OPF_INVALID_HREF"),
        "{:?}",
        qres.diagnostics
    );
}
