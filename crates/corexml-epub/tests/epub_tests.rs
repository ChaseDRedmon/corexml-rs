//! Integration tests for `corexml-epub`.

use corexml_epub::{
    ADOBE_ALGORITHM_URI, EPUB_MEDIA_TYPE, EpubPackage, EpubPackageLimits, EpubValidationOptions,
    EpubValidator, IDPF_ALGORITHM_URI, apply_adobe_mask, apply_idpf_mask, deobfuscate,
    deobfuscate_adobe, deobfuscate_idpf,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

fn build_epub(extra: &[(&str, &[u8])], opf_extra_manifest: &str, opf_meta_extra: &str) -> Vec<u8> {
    let mut w = match XmlZipPackageWriter::new(XmlZipPackageLimits::default()) {
        Ok(w) => w,
        Err(_) => return Vec::new(),
    };
    let _ = w.write_stored_first_entry("mimetype", EPUB_MEDIA_TYPE.as_bytes());
    let container = br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="EPUB/package.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>"#;
    let opf = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="uid">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="uid">urn:uuid:12345678-1234-1234-1234-123456789abc</dc:identifier>
    <dc:title>Sample Book</dc:title>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">2026-01-01T00:00:00Z</meta>
    {opf_meta_extra}
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/>
    {opf_extra_manifest}
  </manifest>
  <spine><itemref idref="ch1"/></spine>
</package>"#
    );
    let nav =
        br#"<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops">
<head><title>Contents</title></head>
<body><nav epub:type="toc"><ol><li><a href="ch1.xhtml">Chapter 1</a></li></ol></nav></body>
</html>"#;
    let ch1 = br#"<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Ch1</title></head><body><p>Hello</p></body></html>"#;

    let _ = w.write_entry("META-INF/container.xml", container, true);
    let _ = w.write_entry("EPUB/package.opf", opf.as_bytes(), true);
    let _ = w.write_entry("EPUB/nav.xhtml", nav, true);
    let _ = w.write_entry("EPUB/ch1.xhtml", ch1, true);
    for &(path, bytes) in extra {
        let _ = w.write_entry(path, bytes, true);
    }
    w.finish().map(|b| b.to_vec()).unwrap_or_default()
}

#[test]
fn validates_epub33_package_and_accessibility_report() {
    let epub = build_epub(
        &[],
        "",
        r#"<meta property="schema:accessMode">textual</meta>
           <meta property="schema:accessibilityFeature">structuralNavigation</meta>
           <meta property="schema:accessibilityHazard">none</meta>
           <meta property="schema:accessibilitySummary">Full text navigation.</meta>"#,
    );
    let opened = EpubPackage::open(&epub, EpubPackageLimits::default());
    assert!(opened.is_ok(), "{opened:?}");
    let Ok(mut pkg) = opened else { return };
    let opts = EpubValidationOptions {
        require_accessibility_metadata: true,
        ..EpubValidationOptions::default()
    };
    let res = EpubValidator::validate(&mut pkg, &opts);
    assert!(res.is_valid, "{res:?}");
    assert!(res.accessibility_report.is_conformant);
    assert!(res.requires_downstream_html_sanitization_and_csp);
}

#[test]
fn rejects_fallback_cycles_legacy_drm_and_smil_ssrf() {
    let enc_xml = br#"<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
      <enc:EncryptedData xmlns:enc="http://www.w3.org/2001/04/xmlenc#">
        <enc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
        <enc:CipherData><enc:CipherReference URI="mimetype"/></enc:CipherData>
      </enc:EncryptedData>
    </encryption>"#;
    let smil = br#"<smil xmlns="http://www.w3.org/ns/SMIL" version="3.0">
      <body><par><text src="ch1.xhtml#p1"/><audio src="https://evil.invalid/a.mp3" clipBegin="5s" clipEnd="2s"/></par></body>
    </smil>"#;
    let epub = build_epub(
        &[
            ("META-INF/encryption.xml", enc_xml),
            ("EPUB/ch1.smil", smil),
        ],
        r#"<item id="a" href="ch1.xhtml" media-type="application/xhtml+xml" fallback="b"/>
           <item id="b" href="ch1.xhtml" media-type="application/xhtml+xml" fallback="a"/>
           <item id="s1" href="ch1.smil" media-type="application/smil+xml"/>"#,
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
        codes.contains(&"EPUB_ENCRYPTION_FORBIDDEN_TARGET"),
        "{codes:?}"
    );
    assert!(
        codes.contains(&"EPUB_ENCRYPTION_LEGACY_DRM_REJECTED"),
        "{codes:?}"
    );
    assert!(codes.contains(&"EPUB_EXTERNAL_LINK_BLOCKED"), "{codes:?}");
    assert!(codes.contains(&"EPUB_SMIL_INVALID_CLIP_TIME"), "{codes:?}");
}

#[test]
fn sanitizes_svg_and_roundtrips_non_cryptographic_font_deobfuscation() {
    let bad_svg = br#"<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script><rect width="10" height="10"/></svg>"#;
    let epub = build_epub(
        &[("EPUB/fig.svg", bad_svg)],
        r#"<item id="fig" href="fig.svg" media-type="image/svg+xml"/>"#,
        "",
    );
    let Ok(mut pkg) = EpubPackage::open(&epub, EpubPackageLimits::default()) else {
        assert!(EpubPackage::open(&epub, EpubPackageLimits::default()).is_ok());
        return;
    };
    let res = EpubValidator::validate(&mut pkg, &EpubValidationOptions::default());
    assert!(
        res.sanitized_svgs
            .get("EPUB/fig.svg")
            .is_some_and(|r| r.removed_elements >= 1),
        "{:?}",
        res.sanitized_svgs
    );

    let uid = "urn:uuid:12345678-1234-1234-1234-123456789abc";
    let original = vec![0x42u8; 2048];
    let mut idpf_buf = original.clone();
    assert!(apply_idpf_mask(&mut idpf_buf, uid).is_ok());
    assert_ne!(idpf_buf, original);
    assert_eq!(
        deobfuscate_idpf(&idpf_buf, uid).ok(),
        Some(original.clone())
    );
    assert_eq!(
        deobfuscate(&idpf_buf, IDPF_ALGORITHM_URI, uid).ok(),
        Some(original.clone())
    );

    let mut adobe_buf = original.clone();
    assert!(apply_adobe_mask(&mut adobe_buf, uid).is_ok());
    assert_ne!(adobe_buf, original);
    assert_eq!(
        deobfuscate_adobe(&adobe_buf, uid).ok(),
        Some(original.clone())
    );
    assert_eq!(
        deobfuscate(&adobe_buf, ADOBE_ALGORITHM_URI, uid).ok(),
        Some(original)
    );

    assert!(
        deobfuscate(
            &adobe_buf,
            "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
            uid
        )
        .is_err()
    );
}
