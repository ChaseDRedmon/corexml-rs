//! M24 depth parity and adversarial tests for `corexml-gml`.

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_gml::{
    CityGmlOwsBindings, GmlCoordinateOptions, GmlCoordinateStreamReader, GmlFailureKind,
    GmlIdIndex, GmlPosListChunkDecoder, GmlPosListStream, GmlReferenceOptions,
    GmlReferenceResolver,
};

#[test]
fn inherits_srs_from_enclosing_geometry_streams_in_slices_and_guards_controls_and_overflow() {
    let gml = br#"<gml:MultiCurve xmlns:gml="http://www.opengis.net/gml/3.2"
        srsName="EPSG:4979" srsDimension="3" axisLabels="lat lon h" uomLabels="deg deg m">
      <gml:curveMember>
        <gml:LineString>
          <gml:posList count="2">37.7 -122.4 10.5 37.8 -122.5 12.0</gml:posList>
        </gml:LineString>
      </gml:curveMember>
      <gml:curveMember>
        <gml:LineString srsDimension="2">
          <gml:posList>1.0 2.0 3.0 4.0</gml:posList>
        </gml:LineString>
      </gml:curveMember>
    </gml:MultiCurve>"#;

    let mut stream = match GmlPosListStream::new(gml, GmlCoordinateOptions::default()) {
        Ok(s) => s,
        Err(e) => {
            assert!(e.message.is_empty(), "{e}");
            return;
        }
    };

    // First posList inherits 3D EPSG:4979 + axisLabels + uomLabels from enclosing MultiCurve.
    assert!(stream.move_next_pos_list().is_ok_and(|b| b));
    assert_eq!(stream.current_srs().srs_name.as_deref(), Some("EPSG:4979"));
    assert_eq!(stream.current_srs().srs_dimension, 3);
    assert_eq!(stream.current_srs().axis_labels, vec!["lat", "lon", "h"]);
    assert_eq!(stream.current_srs().uom_labels, vec!["deg", "deg", "m"]);
    let mut small = [0.0f64; 2];
    let mut collected = Vec::new();
    while let Ok(n) = stream.read_doubles(&mut small) {
        if n == 0 {
            break;
        }
        if let Some(s) = small.get(..n) {
            collected.extend_from_slice(s);
        }
    }
    assert_eq!(collected, vec![37.7, -122.4, 10.5, 37.8, -122.5, 12.0]);

    // Second posList overrides srsDimension="2", clearing mismatched 3D parent labels while keeping srsName!
    assert!(stream.move_next_pos_list().is_ok_and(|b| b));
    assert_eq!(stream.current_srs().srs_name.as_deref(), Some("EPSG:4979"));
    assert_eq!(stream.current_srs().srs_dimension, 2);
    assert!(stream.current_srs().axis_labels.is_empty());
    assert!(stream.current_srs().uom_labels.is_empty());
    // Advancing without draining still drains and validates the 2nd posList.
    assert!(stream.move_next_pos_list().is_ok_and(|b| !b));
    assert_eq!(stream.total_doubles_read(), 10);

    // Unexpected child element inside <gml:posList> fails closed.
    let child_in_pos = br#"<gml:LineString xmlns:gml="http://www.opengis.net/gml/3.2">
      <gml:posList>1.0 <bad/> 2.0</gml:posList>
    </gml:LineString>"#;
    assert_eq!(
        GmlCoordinateStreamReader::read_all(child_in_pos, &GmlCoordinateOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GmlFailureKind::InvalidStructure)
    );

    // Overflowing count * srsDimension fails closed.
    let overflow_count = br#"<gml:LineString xmlns:gml="http://www.opengis.net/gml/3.2">
      <gml:posList srsDimension="2" count="18446744073709551615">1.0 2.0</gml:posList>
    </gml:LineString>"#;
    assert_eq!(
        GmlCoordinateStreamReader::read_all(overflow_count, &GmlCoordinateOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GmlFailureKind::InvalidCoordinate)
    );

    // Non-XML whitespace control byte (\x0C form feed) fails closed in chunk decoder.
    let mut dec = GmlPosListChunkDecoder::new(GmlCoordinateOptions::default());
    let mut out = Vec::new();
    assert_eq!(
        dec.decode(b"1.0\x0c2.0", true, &mut out)
            .err()
            .map(|e| e.kind),
        Some(GmlFailureKind::InvalidCoordinate)
    );
}

#[test]
fn enforces_id_index_cap_blocks_all_non_fragment_hrefs_and_validates_citygml_ows_roots() {
    // 1. max_graph_nodes enforced during GmlIdIndex::build.
    let many_ids = br#"<root xmlns:gml="http://www.opengis.net/gml/3.2">
      <a gml:id="i1"/><b gml:id="i2"/><c gml:id="i3"/>
    </root>"#;
    if let Ok(doc) = XmlDocument::parse(many_ids, XmlDocumentOptions::default()) {
        let tight = GmlReferenceOptions {
            max_graph_nodes: 2,
            ..GmlReferenceOptions::default()
        };
        assert_eq!(
            GmlIdIndex::build(&doc, &tight).err().map(|e| e.kind),
            Some(GmlFailureKind::LimitExceeded)
        );
    }

    // 2. Non-fragment xlink:href (relative, file:, urn:) rejected fail-closed.
    for href in [
        "other.gml#x",
        "file:secret.gml",
        "urn:ogc:def:crs:EPSG::4326",
    ] {
        let xml = format!(
            r#"<root xmlns:xlink="http://www.w3.org/1999/xlink"><ref xlink:href="{href}"/></root>"#
        );
        if let Ok(doc) = XmlDocument::parse(xml.as_bytes(), XmlDocumentOptions::default()) {
            let opts = GmlReferenceOptions::default();
            if let Ok(resolver) = GmlReferenceResolver::new(&doc, &opts) {
                assert_eq!(
                    resolver.traverse(doc.root()).err().map(|e| e.kind),
                    Some(GmlFailureKind::ReferenceResolutionFailed),
                    "should block non-fragment href '{href}'"
                );
            }
        }
    }

    // 3. CityGML <cityObjectMember>/<Building>/<boundedBy>/<gml:Envelope> SRS extraction.
    let city = br#"<CityModel xmlns="http://www.opengis.net/citygml/2.0" xmlns:gml="http://www.opengis.net/gml">
      <gml:name>CityA</gml:name>
      <cityObjectMember>
        <Building gml:id="bldg-1">
          <gml:boundedBy><gml:Envelope srsName="EPSG:25832" srsDimension="3"/></gml:boundedBy>
          <measuredHeight>18.5</measuredHeight>
          <storeysAboveGround>5</storeysAboveGround>
        </Building>
      </cityObjectMember>
    </CityModel>"#;
    if let Ok(doc) = XmlDocument::parse(city, XmlDocumentOptions::default()) {
        let model = CityGmlOwsBindings::read_city_model(&doc);
        assert!(model.is_ok(), "{model:?}");
        if let Ok(m) = model {
            assert_eq!(m.buildings.len(), 1);
            let srs = m.buildings.first().and_then(|b| b.srs_metadata.as_ref());
            assert_eq!(srs.and_then(|s| s.srs_name.as_deref()), Some("EPSG:25832"));
            assert_eq!(srs.map(|s| s.srs_dimension), Some(3));
        }
    }

    // 4. Wrong roots and empty OWS BoundingBox corners rejected.
    if let Ok(bad_doc) = XmlDocument::parse(b"<OtherRoot/>", XmlDocumentOptions::default()) {
        assert_eq!(
            CityGmlOwsBindings::read_city_model(&bad_doc)
                .err()
                .map(|e| e.kind),
            Some(GmlFailureKind::InvalidStructure)
        );
        assert_eq!(
            CityGmlOwsBindings::read_ows_exception_report(&bad_doc)
                .err()
                .map(|e| e.kind),
            Some(GmlFailureKind::InvalidStructure)
        );
    }
    let empty_bbox = br#"<BoundingBox xmlns="http://www.opengis.net/ows/2.0">
      <LowerCorner/><UpperCorner/>
    </BoundingBox>"#;
    if let Ok(bdoc) = XmlDocument::parse(empty_bbox, XmlDocumentOptions::default()) {
        assert_eq!(
            CityGmlOwsBindings::read_ows_bounding_box(bdoc.root())
                .err()
                .map(|e| e.kind),
            Some(GmlFailureKind::InvalidCoordinate)
        );
    }
}
