//! Integration tests for `corexml-gpx`.

use corexml_gpx::{GpxFailureKind, GpxOptions, GpxReader, GpxWriter};

#[test]
fn roundtrips_gpx11_preserving_extension_namespaces() {
    let xml = br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" xmlns:ext="urn:example:hr" version="1.1" creator="test">
  <metadata><name>Run</name><bounds minlat="37.0" minlon="-122.5" maxlat="38.0" maxlon="-122.0"/></metadata>
  <wpt lat="37.7749" lon="-122.4194"><ele>15.5</ele><time>2026-01-01T10:00:00Z</time><name>SF</name><extensions><ext:hr>142</ext:hr></extensions></wpt>
  <trk><name>Loop</name><trkseg><trkpt lat="37.7" lon="-122.4"><ele>10</ele></trkpt></trkseg></trk>
</gpx>"#;
    let doc = GpxReader::read_utf8(xml, &GpxOptions::default());
    assert!(doc.is_ok(), "{doc:?}");
    let Ok(doc) = doc else { return };
    assert_eq!(doc.waypoints.len(), 1);
    assert_eq!(doc.tracks.len(), 1);
    if let Some(wpt) = doc.waypoints.first() {
        assert!(
            wpt.extensions_xml
                .as_deref()
                .is_some_and(|e| e.contains("urn:example:hr"))
        );
    }
    let out = GpxWriter::write_utf8(&doc, &GpxOptions::default());
    assert!(out.is_ok(), "{out:?}");
    if let Ok(buf) = out {
        let reparsed = GpxReader::read_utf8(buf.as_slice(), &GpxOptions::default());
        assert!(reparsed.is_ok(), "{reparsed:?}");
    }
}

#[test]
fn rejects_invalid_coordinates_limits_and_dtd() {
    let bad_lat = br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1" creator="t"><wpt lat="95" lon="0"/></gpx>"#;
    assert_eq!(
        GpxReader::read_utf8(bad_lat, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidCoordinate)
    );
    let nan_ele = br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1" creator="t"><wpt lat="0" lon="0"><ele>NaN</ele></wpt></gpx>"#;
    assert_eq!(
        GpxReader::read_utf8(nan_ele, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidCoordinate)
    );
    let two_pts = br#"<gpx xmlns="http://www.topografix.com/GPX/1/1" version="1.1" creator="t"><wpt lat="0" lon="0"/><wpt lat="1" lon="1"/></gpx>"#;
    let lim = GpxOptions {
        max_points: 1,
        ..GpxOptions::default()
    };
    assert_eq!(
        GpxReader::read_utf8(two_pts, &lim).err().map(|e| e.kind),
        Some(GpxFailureKind::LimitExceeded)
    );
    let dtd = b"<!DOCTYPE gpx><gpx/>";
    assert_eq!(
        GpxReader::read_utf8(dtd, &GpxOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GpxFailureKind::InvalidXml)
    );
}
