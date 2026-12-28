//! Integration tests for `corexml-kml`.

use corexml_kml::{
    KmlCoordinate, KmlDocument, KmlFailureKind, KmlFeature, KmlFeatureKind, KmlGeometry,
    KmlLinkPolicy, KmlOptions, KmlReader, KmzPackageOptions, KmzPackageReader, KmzPackageWriter,
};
use corexml_linking::AllowlistedLinkPolicy;

#[test]
fn roundtrips_kml_gx_track_and_kmz_archive() {
    let doc = KmlDocument {
        hint: None,
        feature: Some(KmlFeature {
            id: Some("d1".to_owned()),
            name: Some("Trip".to_owned()),
            description: None,
            visibility: Some(true),
            style_url: None,
            extended_data: Vec::new(),
            kind: KmlFeatureKind::Document(vec![KmlFeature {
                id: Some("p1".to_owned()),
                name: Some("Route".to_owned()),
                description: None,
                visibility: None,
                style_url: None,
                extended_data: Vec::new(),
                kind: KmlFeatureKind::Placemark(Some(KmlGeometry::GxTrack {
                    when: vec!["2026-01-01T00:00:00Z".to_owned()],
                    coordinates: vec![KmlCoordinate {
                        longitude: -122.4,
                        latitude: 37.7,
                        altitude: Some(12.0),
                    }],
                    altitude_mode: Some("clampToGround".to_owned()),
                    is_gx_altitude_mode: false,
                })),
            }]),
        }),
    };

    let Ok(mut w) = KmzPackageWriter::new(KmzPackageOptions::default()) else {
        assert!(KmzPackageWriter::new(KmzPackageOptions::default()).is_ok());
        return;
    };
    assert!(w.write_main_kml(&doc).is_ok());
    assert!(w.add_resource("files/note.txt", b"hello").is_ok());
    let Ok(kmz) = w.finish() else { return };

    let opened = KmzPackageReader::open(kmz.as_slice(), KmzPackageOptions::default());
    assert!(opened.is_ok(), "{opened:?}");
    if let Ok(mut r) = opened {
        assert_eq!(r.main_kml_entry_path(), "doc.kml");
        let parsed = r.read_main_kml();
        assert!(parsed.is_ok(), "{parsed:?}");
        let note = r.try_read_resource_bytes("files/note.txt");
        assert!(note.is_ok_and(|o| o.is_some_and(|b| b.as_slice() == b"hello")));
    }
}

#[test]
fn blocks_network_link_ssrf_by_default_and_allows_explicit_host() {
    let kml = br#"<kml xmlns="http://www.opengis.net/kml/2.2">
      <NetworkLink><Link><href>https://maps.example.org/layer.kml</href></Link></NetworkLink>
    </kml>"#;
    assert_eq!(
        KmlReader::read_utf8(kml, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::NetworkLinkDenied)
    );
    let allow_opts = KmlOptions {
        link_policy: KmlLinkPolicy {
            allowlist: Some(AllowlistedLinkPolicy::default().allow_host("maps.example.org")),
            allow_external_network_links: true,
        },
        ..KmlOptions::default()
    };
    assert!(KmlReader::read_utf8(kml, &allow_opts).is_ok());

    let bad_coord = br#"<kml xmlns="http://www.opengis.net/kml/2.2"><Placemark><Point><coordinates>200,10</coordinates></Point></Placemark></kml>"#;
    assert_eq!(
        KmlReader::read_utf8(bad_coord, &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidCoordinate)
    );
    assert_eq!(
        KmlReader::read_utf8(b"<!DOCTYPE kml><kml/>", &KmlOptions::default())
            .err()
            .map(|e| e.kind),
        Some(KmlFailureKind::InvalidXml)
    );
}
