//! M24 depth parity and adversarial tests for `corexml-kml`.

use corexml_kml::{
    KmlFailureKind, KmlLinkPolicy, KmlOptions, KmlReader, KmzPackageOptions, KmzPackageReader,
    KmzPackageWriter,
};
use corexml_linking::{AllowlistedLinkPolicy, AllowlistedLinkResolverPolicy};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn enforces_strict_network_link_ssrf_and_relative_base_uri_resolution() {
    let deny = KmlLinkPolicy::deny_all();
    // Same-document fragment is allowed under deny-by-default.
    assert!(deny.evaluate("#local-style", None).is_allowed);
    // Relative URI is DENIED under deny-by-default (no ambient resolution).
    assert!(!deny.evaluate("sub/layer.kml", None).is_allowed);

    let allow = KmlLinkPolicy {
        allowlist: Some(AllowlistedLinkPolicy::default().allow_host("maps.example.org")),
        allow_external_network_links: true,
    };
    // Relative URI with absolute allowlisted base_uri succeeds.
    assert!(
        allow
            .evaluate(
                "layers/child.kml",
                Some("https://maps.example.org/root/doc.kml")
            )
            .is_allowed
    );
    // Relative URI escaping root fails closed.
    assert!(
        !allow
            .evaluate("../../secret.kml", Some("https://maps.example.org/doc.kml"))
            .is_allowed
    );
    // Relative URI without base_uri fails closed.
    assert!(!allow.evaluate("child.kml", None).is_allowed);

    // Prohibited schemes, protocol-relative, localhost, private IPs, and userinfo fail closed.
    for blocked in [
        "file:///etc/passwd",
        "gopher://127.0.0.1:70/",
        "javascript:alert(1)",
        "data:text/plain,hello",
        "//maps.example.org/layer.kml",
        "https://localhost/layer.kml",
        "https://127.0.0.1/layer.kml",
        "https://169.254.169.254/latest/meta-data",
        "https://user@maps.example.org/layer.kml",
    ] {
        assert!(
            !allow.evaluate(blocked, None).is_allowed,
            "should deny {blocked}"
        );
    }

    // Full AllowlistedLinkResolverPolicy integration on KmlReader.
    let kml = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <NetworkLink><Link><href>layers/a.kml</href></Link></NetworkLink>
    </kml>"#;
    let rp = AllowlistedLinkResolverPolicy::new().allow_host("maps.example.org");
    let opts = KmlOptions {
        base_uri: Some("https://maps.example.org/root/main.kml".to_owned()),
        ..KmlOptions::default()
    };
    assert!(KmlReader::read_utf8_with_resolver_policy(kml, &opts, &rp).is_ok());
}

#[test]
fn validates_kml_point_booleans_networklink_duplicates_and_gx_track_datetime() {
    // Point with 2 coordinates rejected.
    let two_pt = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <Placemark><Point><coordinates>1,2 3,4</coordinates></Point></Placemark>
    </kml>"#;
    assert_eq!(
        KmlReader::read_utf8(two_pt, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidCoordinate)
    );

    // Invalid boolean rejected.
    let bad_bool = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <Placemark><visibility>maybe</visibility></Placemark>
    </kml>"#;
    assert_eq!(
        KmlReader::read_utf8(bad_bool, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidStructure)
    );

    // Duplicate <Link> and empty <href> rejected.
    let dup_link = br##"<kml xmlns="http://www.opengis.net/kml/2.2">
      <NetworkLink><Link><href>#a</href></Link><Link><href>#b</href></Link></NetworkLink>
    </kml>"##;
    assert_eq!(
        KmlReader::read_utf8(dup_link, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidStructure)
    );
    let empty_href = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <NetworkLink><Link><href>   </href></Link></NetworkLink>
    </kml>"#;
    assert_eq!(
        KmlReader::read_utf8(empty_href, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidStructure)
    );

    // Valid kml:dateTimeType variants (gYear, gYearMonth, leap date, 24:00:00Z, +14:00).
    let valid_gx = br#"<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2">
      <Placemark><gx:Track>
        <when>2024</when>
        <when>2024-02</when>
        <when>2024-02-29</when>
        <when>2024-02-29T24:00:00.000Z</when>
        <when>2024-02-29T12:00:00+14:00</when>
        <gx:coord>-122.4 37.7 10</gx:coord>
      </gx:Track></Placemark>
    </kml>"#;
    assert!(KmlReader::read_utf8(valid_gx, &KmlOptions::default()).is_ok());

    // Invalid dates/times (non-leap Feb 29, 24:00:01Z, +14:01) rejected.
    for bad_when in [
        "2023-02-29",
        "2024-02-29T24:00:01Z",
        "2024-02-29T12:00:00+14:01",
    ] {
        let xml = format!(
            r#"<kml xmlns="http://www.opengis.net/kml/2.2" xmlns:gx="http://www.google.com/kml/ext/2.2">
              <Placemark><gx:Track><when>{bad_when}</when></gx:Track></Placemark>
            </kml>"#
        );
        assert_eq!(
            KmlReader::read_utf8(xml.as_bytes(), &KmlOptions::default())
                .err()
                .map(|e| e.kind),
            Some(KmlFailureKind::InvalidStructure),
            "should reject <when>{bad_when}</when>"
        );
    }

    // Child element inside scalar <coordinates> rejected.
    let child_in_coords = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <Placemark><Point><coordinates><x/>1,2</coordinates></Point></Placemark>
    </kml>"#;
    assert_eq!(
        KmlReader::read_utf8(child_in_coords, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidStructure)
    );
}

#[test]
fn kmz_rejects_ambiguous_root_kmls_and_duplicate_main_writes() {
    let kml = br#"<kml xmlns="http://www.opengis.net/kml/2.2"><Document/></kml>"#;
    let Ok(mut z) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    let _ = z.write_entry("a.kml", kml, true);
    let _ = z.write_entry("b.kml", kml, true);
    if let Ok(buf) = z.finish() {
        assert_eq!(
            KmzPackageReader::open(buf.as_slice(), KmzPackageOptions::default())
                .err()
                .map(|e| e.kind),
            Some(KmlFailureKind::InvalidArchive)
        );
    }

    // Single fallback root .kml succeeds when allowed, fails when disallowed.
    let Ok(mut z2) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    let _ = z2.write_entry("only.kml", kml, true);
    if let Ok(buf) = z2.finish() {
        assert!(KmzPackageReader::open(buf.as_slice(), KmzPackageOptions::default()).is_ok());
        let strict = KmzPackageOptions {
            allow_fallback_root_kml: false,
            ..KmzPackageOptions::default()
        };
        assert_eq!(
            KmzPackageReader::open(buf.as_slice(), strict)
                .err()
                .map(|e| e.kind),
            Some(KmlFailureKind::InvalidArchive)
        );
    }

    // Duplicate write_main_kml_bytes rejected.
    if let Ok(mut w) = KmzPackageWriter::new(KmzPackageOptions::default()) {
        assert!(w.write_main_kml_bytes(kml).is_ok());
        assert_eq!(
            w.write_main_kml_bytes(kml).err().map(|e| e.kind),
            Some(KmlFailureKind::InvalidArchive)
        );
    }
}
