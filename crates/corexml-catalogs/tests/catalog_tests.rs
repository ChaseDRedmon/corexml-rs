//! Tests for OASIS XML Catalogs 1.1 parsing, precedence, confinement, and DoS limits.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use corexml_catalogs::{
    CATALOG_NAMESPACE, CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog,
    XmlCatalogFailureKind, XmlCatalogOptions, normalize_public_id,
};
use corexml_core::ScrubbedBuf;

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("corexml-cat-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok());
    dir
}

#[test]
fn resolves_all_oasis_11_entries_precedence_and_prefer_modes() {
    let main_cat = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}" prefer="public">
            <group xml:base="schemas/" prefer="system">
                <system systemId="http://example.org/a.xsd" uri="a.xsd"/>
                <rewriteSystem systemIdStartString="http://example.org/v1/" rewritePrefix="v1/"/>
                <systemSuffix systemIdSuffix="/common.xsd" uri="common.xsd"/>
                <public publicId="-//Test//ENT  One//EN" uri="one.ent"/>
            </group>
            <public publicId="-//Test//PUB Prefer//EN" uri="pub.ent"/>
            <uri name="urn:test:schema" uri="u/schema.xsd"/>
            <rewriteURI uriStartString="urn:test:ns/" rewritePrefix="ns/"/>
            <uriSuffix uriSuffix="/types.xsd" uri="types.xsd"/>
            <delegateSystem systemIdStartString="http://del.example/" catalog="del.xml"/>
            <nextCatalog catalog="next.xml"/>
        </catalog>"#
    );
    let del_cat = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
            <system systemId="http://del.example/item.xsd" uri="del/item.xsd"/>
        </catalog>"#
    );
    let next_cat = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
            <uri name="urn:fallback:doc" uri="fallback.xsd"/>
        </catalog>"#
    );

    let loader = |target: &str| -> Option<ScrubbedBuf> {
        let bytes = match target {
            "del.xml" => del_cat.as_bytes(),
            "next.xml" => next_cat.as_bytes(),
            _ => return None,
        };
        let mut buf = ScrubbedBuf::with_capacity(bytes.len());
        buf.extend_from_slice(bytes);
        Some(buf)
    };

    let cat_res = XmlCatalog::parse_with_loader(
        main_cat.as_bytes(),
        &XmlCatalogOptions::default(),
        Some("catalog.xml"),
        &loader,
    );
    assert!(cat_res.is_ok(), "parse failed: {:?}", cat_res.err());
    let Ok(cat) = cat_res else {
        return;
    };

    assert_eq!(
        cat.resolve_system("http://example.org/a.xsd").as_deref(),
        Some("schemas/a.xsd")
    );
    assert_eq!(
        cat.resolve_system("http://example.org/v1/sub/x.xsd")
            .as_deref(),
        Some("schemas/v1/sub/x.xsd")
    );
    assert_eq!(
        cat.resolve_system("http://other.example/path/common.xsd")
            .as_deref(),
        Some("schemas/common.xsd")
    );
    assert_eq!(
        cat.resolve_public("-//Test//ENT One//EN").as_deref(),
        Some("schemas/one.ent")
    );
    // prefer="system" group entry is skipped when systemId is present; prefer="public" entry matches.
    assert_eq!(
        cat.resolve_external(
            Some("-//Test//ENT One//EN"),
            Some("http://unmapped.example/x.dtd")
        ),
        None
    );
    assert_eq!(
        cat.resolve_external(
            Some("-//Test//PUB Prefer//EN"),
            Some("http://unmapped.example/x.dtd")
        )
        .as_deref(),
        Some("pub.ent")
    );
    // URI lookups
    assert_eq!(
        cat.resolve_uri("urn:test:schema").as_deref(),
        Some("u/schema.xsd")
    );
    assert_eq!(
        cat.resolve_uri("urn:test:ns/foo.xsd").as_deref(),
        Some("ns/foo.xsd")
    );
    assert_eq!(
        cat.resolve_uri("http://any/path/types.xsd").as_deref(),
        Some("types.xsd")
    );
    // Delegate & nextCatalog
    assert_eq!(
        cat.resolve_system("http://del.example/item.xsd").as_deref(),
        Some("del/item.xsd")
    );
    assert_eq!(cat.resolve_system("http://del.example/missing.xsd"), None);
    assert_eq!(
        cat.resolve_uri("urn:fallback:doc").as_deref(),
        Some("fallback.xsd")
    );
    // RFC 3151 urn:publicid unwrapping
    assert_eq!(
        normalize_public_id("urn:publicid:-:OASIS:DTD+XML+Catalogs+V1.1:EN"),
        "-//OASIS//DTD XML Catalogs V1.1//EN"
    );
}

#[test]
fn rejects_dtd_traversal_network_schemes_cycles_and_symlink_escapes() {
    let opts = XmlCatalogOptions::default();

    // DTD rejected
    let dtd = format!(r#"<!DOCTYPE catalog><catalog xmlns="{CATALOG_NAMESPACE}"/>"#);
    assert_eq!(
        XmlCatalog::parse(dtd.as_bytes(), &opts, None)
            .err()
            .map(|e| e.kind),
        Some(XmlCatalogFailureKind::DtdProhibited)
    );

    // Traversal `..` rejected
    let trav = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}"><uri name="u" uri="../secret.xsd"/></catalog>"#
    );
    assert_eq!(
        XmlCatalog::parse(trav.as_bytes(), &opts, None)
            .err()
            .map(|e| e.kind),
        Some(XmlCatalogFailureKind::PathTraversal)
    );

    // Remote network scheme rejected
    let net = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}"><uri name="u" uri="https://evil.example/a.xsd"/></catalog>"#
    );
    assert_eq!(
        XmlCatalog::parse(net.as_bytes(), &opts, None)
            .err()
            .map(|e| e.kind),
        Some(XmlCatalogFailureKind::NetworkSchemeProhibited)
    );

    // UNC path rejected
    let unc = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}"><uri name="u" uri="\\server\share\a.xsd"/></catalog>"#
    );
    assert_eq!(
        XmlCatalog::parse(unc.as_bytes(), &opts, None)
            .err()
            .map(|e| e.kind),
        Some(XmlCatalogFailureKind::UncPathProhibited)
    );

    // Cycle detection
    let cyc_a =
        format!(r#"<catalog xmlns="{CATALOG_NAMESPACE}"><nextCatalog catalog="b.xml"/></catalog>"#);
    let cyc_b =
        format!(r#"<catalog xmlns="{CATALOG_NAMESPACE}"><nextCatalog catalog="a.xml"/></catalog>"#);
    let cyc_loader = |target: &str| -> Option<ScrubbedBuf> {
        let b = match target {
            "a.xml" => cyc_a.as_bytes(),
            "b.xml" => cyc_b.as_bytes(),
            _ => return None,
        };
        let mut buf = ScrubbedBuf::with_capacity(b.len());
        buf.extend_from_slice(b);
        Some(buf)
    };
    assert_eq!(
        XmlCatalog::parse_with_loader(cyc_a.as_bytes(), &opts, Some("a.xml"), &cyc_loader)
            .err()
            .map(|e| e.kind),
        Some(XmlCatalogFailureKind::CyclicReference)
    );

    // Directory jail + symlink escape rejection
    let jail = unique_temp_dir("jail");
    let outside = unique_temp_dir("outside");
    let secret = outside.join("secret.xsd");
    let ok_xsd = jail.join("ok.xsd");
    assert!(fs::write(&secret, b"<xs:schema/>").is_ok());
    assert!(fs::write(&ok_xsd, b"<xs:schema/>").is_ok());
    let link = jail.join("escape.xsd");
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(&secret, &link);

    let cat_xml = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
            <uri name="urn:ok" uri="ok.xsd"/>
            <uri name="urn:esc" uri="escape.xsd"/>
        </catalog>"#
    );
    assert!(fs::write(jail.join("catalog.xml"), cat_xml.as_bytes()).is_ok());
    let loaded = XmlCatalog::load_from_directory(&jail, "catalog.xml", &opts);
    assert!(loaded.is_ok(), "load failed: {:?}", loaded.err());
    if let Ok(cat) = loaded {
        let resolver = CatalogRestrictedResolver::from_directory(cat, &jail, opts);
        assert!(resolver.is_ok());
        if let Ok(resolver) = resolver {
            let ok = resolver.resolve_uri_bytes("urn:ok");
            assert_eq!(
                ok.ok().map(|(s, _, _)| s),
                Some(CatalogResolutionStatus::Resolved)
            );
            #[cfg(unix)]
            assert_eq!(
                resolver.resolve_uri_bytes("urn:esc").err().map(|e| e.kind),
                Some(XmlCatalogFailureKind::SymlinkEscape)
            );
        }
    }

    let _ = fs::remove_dir_all(&jail);
    let _ = fs::remove_dir_all(&outside);
}
