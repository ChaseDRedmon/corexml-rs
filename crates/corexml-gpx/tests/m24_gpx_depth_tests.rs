//! M24 depth parity and adversarial tests for `corexml-gpx`.

use corexml_gpx::{
    GpxBounds, GpxDocument, GpxFailureKind, GpxItemKind, GpxMetadata, GpxOptions, GpxPoint,
    GpxReader, GpxStreamReader, GpxStreamWriter, GpxWriter,
};

#[test]
fn streams_gpx_items_incrementally_and_hoists_extension_namespaces_safely() {
    let xml = br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" xmlns:gpxtpx="http://example.com/tpx?a=1&amp;b=2" version="1.1" creator="stream-test">
      <metadata><name>Trail</name></metadata>
      <wpt lat="40.0" lon="-105.0"><ele>1600.5</ele><extensions><gpxtpx:TrackPointExtension><gpxtpx:hr>155</gpxtpx:hr></gpxtpx:TrackPointExtension></extensions></wpt>
      <trk><name>Climb</name><trkseg><trkpt lat="40.1" lon="-105.1"/></trkseg></trk>
    </gpx>"#;

    let mut sr = match GpxStreamReader::new(xml, GpxOptions::default()) {
        Ok(r) => r,
        Err(e) => {
            assert!(e.message.is_empty(), "{e}");
            return;
        }
    };
    assert_eq!(sr.version(), "1.1");
    assert_eq!(sr.creator(), "stream-test");

    let mut kinds = Vec::new();
    let mut ext_captured = None;
    while let Ok(Some(item)) = sr.try_read_next() {
        kinds.push(item.kind());
        if let corexml_gpx::GpxItem::Waypoint(wpt) = item {
            ext_captured = wpt.extensions_xml;
        }
    }
    assert_eq!(
        kinds,
        vec![
            GpxItemKind::Metadata,
            GpxItemKind::Waypoint,
            GpxItemKind::Track
        ]
    );
    assert_eq!(sr.point_count(), 2);
    assert!(ext_captured.as_deref().is_some_and(|e| {
        e.contains("xmlns:gpxtpx=\"http://example.com/tpx?a=1&amp;b=2\"")
            && e.contains("<gpxtpx:hr>155</gpxtpx:hr>")
    }));

    // Streaming writer round-trip with XML declaration.
    let sw = GpxStreamWriter::new(GpxOptions::default());
    assert!(sw.is_ok());
    if let Ok(mut w) = sw {
        assert!(w.write_start_document("1.1", "writer-test").is_ok());
        let mut pt = GpxPoint::new(40.0, -105.0);
        pt.extensions_xml = ext_captured;
        assert!(w.write_waypoint(&pt).is_ok());
        let out = w.finish();
        assert!(out.is_ok(), "{out:?}");
        if let Ok(buf) = out {
            assert!(
                buf.as_slice()
                    .starts_with(b"<?xml version=\"1.0\" encoding=\"utf-8\"?>")
            );
            let reparsed = GpxReader::read_utf8(buf.as_slice(), &GpxOptions::default());
            assert!(reparsed.is_ok(), "{reparsed:?}");
        }
    }
}

#[test]
fn rejects_wrong_child_ns_nested_scalar_invalid_bounds_dops_and_malformed_extensions() {
    // 1. Top-level child in wrong namespace rejected.
    let wrong_child_ns =
        br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1" creator="t">
      <wpt xmlns="urn:evil:ns" lat="10" lon="20"/>
    </gpx>"#;
    assert_eq!(
        GpxReader::read_utf8(wrong_child_ns, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidStructure)
    );

    // 2. Child element inside scalar <ele> rejected.
    let nested_scalar =
        br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1" creator="t">
      <wpt lat="10" lon="20"><ele><bad/>12.5</ele></wpt>
    </gpx>"#;
    assert_eq!(
        GpxReader::read_utf8(nested_scalar, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidStructure)
    );

    // 3. Invalid options rejected.
    let bad_opts = GpxOptions {
        min_elevation: Some(500.0),
        max_elevation: Some(100.0),
        ..GpxOptions::default()
    };
    assert_eq!(
        bad_opts.validate().err().map(|e| e.kind),
        Some(GpxFailureKind::InvalidValue)
    );

    // 4. Writer rejects inverted bounds, non-finite hdop, and DTD/injected extensions_xml.
    let bad_bounds_doc = GpxDocument {
        metadata: Some(GpxMetadata {
            bounds: Some(GpxBounds {
                min_latitude: 50.0,
                min_longitude: 0.0,
                max_latitude: 10.0,
                max_longitude: 5.0,
            }),
            ..GpxMetadata::default()
        }),
        ..GpxDocument::default()
    };
    assert_eq!(
        GpxWriter::write_utf8(&bad_bounds_doc, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidCoordinate)
    );

    let mut bad_dop_pt = GpxPoint::new(10.0, 20.0);
    bad_dop_pt.hdop = Some(f64::NAN);
    let bad_dop_doc = GpxDocument {
        waypoints: vec![bad_dop_pt],
        ..GpxDocument::default()
    };
    assert_eq!(
        GpxWriter::write_utf8(&bad_dop_doc, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidCoordinate)
    );

    let mut injected_pt = GpxPoint::new(10.0, 20.0);
    injected_pt.extensions_xml = Some("<!DOCTYPE x><extensions/>".to_owned());
    let injected_doc = GpxDocument {
        waypoints: vec![injected_pt],
        ..GpxDocument::default()
    };
    assert_eq!(
        GpxWriter::write_utf8(&injected_doc, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidXml)
    );
}
