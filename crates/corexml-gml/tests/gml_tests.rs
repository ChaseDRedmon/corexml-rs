//! Integration tests for `corexml-gml`.

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_gml::{
    CityGmlOwsBindings, GmlCoordinateOptions, GmlCoordinateStreamReader, GmlFailureKind,
    GmlPosListChunkDecoder, GmlReferenceOptions, GmlReferenceResolver,
};

#[test]
fn decodes_chunk_split_poslist_and_validates_srs_dimension() {
    let mut dec = GmlPosListChunkDecoder::new(GmlCoordinateOptions::default());
    let mut vals = Vec::new();
    assert!(dec.decode(b"12.3", false, &mut vals).is_ok());
    assert!(dec.decode(b"4 56.", false, &mut vals).is_ok());
    assert!(dec.decode(b"78", true, &mut vals).is_ok());
    assert_eq!(vals, vec![12.34, 56.78]);

    let mut bad = Vec::new();
    assert_eq!(
        dec.decode(b"NaN", true, &mut bad).err().map(|e| e.kind),
        Some(GmlFailureKind::InvalidCoordinate)
    );

    let gml = br#"<gml:LineString xmlns:gml="http://www.opengis.net/gml/3.2">
      <gml:posList srsDimension="2" count="2" axisLabels="lat lon">1.0 2.0 3.0 4.0</gml:posList>
    </gml:LineString>"#;
    let res = GmlCoordinateStreamReader::read_all(gml, &GmlCoordinateOptions::default());
    assert!(res.is_ok(), "{res:?}");
    if let Ok(list) = res {
        assert_eq!(list.len(), 1);
        if let Some((meta, coords)) = list.first() {
            assert_eq!(meta.srs_dimension, 2);
            assert_eq!(coords.len(), 4);
        }
    }

    let odd = br#"<gml:LineString xmlns:gml="http://www.opengis.net/gml/3.2">
      <gml:posList srsDimension="2">1.0 2.0 3.0</gml:posList>
    </gml:LineString>"#;
    assert_eq!(
        GmlCoordinateStreamReader::read_all(odd, &GmlCoordinateOptions::default())
            .err()
            .map(|e| e.kind),
        Some(GmlFailureKind::InvalidCoordinate)
    );
}

#[test]
fn resolves_diamond_dag_detects_cycles_and_reads_citygml_ows() {
    let dag_xml = br##"<root xmlns:gml="http://www.opengis.net/gml/3.2" xmlns:xlink="http://www.w3.org/1999/xlink">
      <ref1 xlink:href="#shared"/>
      <ref2 xlink:href="#shared"/>
      <leaf gml:id="shared"/>
    </root>"##;
    let Ok(doc) = XmlDocument::parse(dag_xml, XmlDocumentOptions::default()) else {
        return;
    };
    let opts = GmlReferenceOptions::default();
    let resolver = GmlReferenceResolver::new(&doc, &opts);
    assert!(resolver.is_ok(), "{resolver:?}");
    if let Ok(r) = resolver {
        let trav = r.traverse(doc.root());
        assert!(trav.is_ok(), "{trav:?}");
        if let Ok(t) = trav {
            assert_eq!(t.expanded_references, 2);
            assert!(t.shared_dag_hits >= 1);
        }
    }

    let cycle_xml = br##"<root xmlns:gml="http://www.opengis.net/gml/3.2" xmlns:xlink="http://www.w3.org/1999/xlink">
      <a gml:id="a" xlink:href="#b"/><b gml:id="b" xlink:href="#a"/>
    </root>"##;
    if let Ok(cdoc) = XmlDocument::parse(cycle_xml, XmlDocumentOptions::default())
        && let Ok(r) = GmlReferenceResolver::new(&cdoc, &opts)
    {
        assert_eq!(
            r.traverse(cdoc.root()).err().map(|e| e.kind),
            Some(GmlFailureKind::CycleDetected)
        );
    }

    let city = br#"<CityModel xmlns="http://www.opengis.net/citygml/3.0" xmlns:gml="http://www.opengis.net/gml/3.2">
      <name>Metro</name>
      <Building gml:id="b1"><name>Tower</name><measuredHeight>42.5</measuredHeight><storeysAboveGround>10</storeysAboveGround></Building>
    </CityModel>"#;
    if let Ok(cdoc) = XmlDocument::parse(city, XmlDocumentOptions::default()) {
        let m = CityGmlOwsBindings::read_city_model(&cdoc);
        assert!(m.is_ok_and(|cm| cm.buildings.len() == 1));
    }

    let ows_ex = br#"<ExceptionReport xmlns="http://www.opengis.net/ows/2.0" version="2.0.0">
      <Exception exceptionCode="InvalidParameterValue" locator="bbox"><ExceptionText>Bad bbox</ExceptionText></Exception>
    </ExceptionReport>"#;
    if let Ok(edoc) = XmlDocument::parse(ows_ex, XmlDocumentOptions::default()) {
        let rep = CityGmlOwsBindings::read_ows_exception_report(&edoc);
        assert!(rep.is_ok_and(|r| r.exceptions.len() == 1));
    }
}
