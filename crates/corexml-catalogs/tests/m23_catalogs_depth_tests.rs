//! M23 depth parity tests for `corexml-catalogs`: in-order `<group>` precedence, multi-delegate
//! fallback & exclusive delegation suppression (OASIS §7.1.2/§7.2.2), `urn:publicid:` in
//! `systemId`/`uri` + single-pass RFC 3151 percent-decoding, `CatalogIncludeResolver` wired to
//! `XmlIncludeProcessor`, and `CatalogExternalResourceResolver` with `MappedNotFound` stop.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_catalogs::{
    CATALOG_NAMESPACE, CatalogExternalResourceRequest, CatalogExternalResourceResolver,
    CatalogIncludeResolver, XmlCatalog, XmlCatalogOptions, normalize_public_id, resolve_base_uri,
};
use corexml_core::{ScrubbedBuf, XmlIncludeOptions, XmlIncludeProcessor};

fn to_buf(bytes: &[u8]) -> ScrubbedBuf {
    let mut b = ScrubbedBuf::with_capacity(bytes.len());
    b.extend_from_slice(bytes);
    b
}

#[test]
fn group_document_order_multi_delegate_fallback_and_exclusive_suppression() {
    // `<group>` BEFORE later sibling `<system>` must win first-entry-wins in document order!
    let main_cat = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}" prefer="public">
          <group xml:base="grouped/">
            <system systemId="http://example.org/order.xsd" uri="first-in-group.xsd"/>
          </group>
          <system systemId="http://example.org/order.xsd" uri="later-sibling.xsd"/>

          <delegateSystem systemIdStartString="http://del.example/a/b/" catalog="del_long.xml"/>
          <delegateSystem systemIdStartString="http://del.example/a/" catalog="del_short.xml"/>
          <delegatePublic publicIdStartString="-//Deleg//" catalog="del_pub.xml"/>
          <public publicId="-//Fallback//PUB//EN" uri="sibling-pub.dtd"/>
          <nextCatalog catalog="next.xml"/>
        </catalog>"#
    );
    let del_long = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
          <system systemId="http://del.example/a/b/only-long.xsd" uri="long.xsd"/>
        </catalog>"#
    );
    let del_short = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
          <system systemId="http://del.example/a/b/in-short.xsd" uri="short.xsd"/>
        </catalog>"#
    );
    let del_pub = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}" prefer="system">
          <public publicId="-//Deleg//SYS_ONLY//EN" uri="sys-only.dtd"/>
          <group prefer="public">
            <public publicId="-//Deleg//PREF_PUB//EN" uri="pref-pub.dtd"/>
          </group>
        </catalog>"#
    );
    let next_cat = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
          <system systemId="http://del.example/a/b/missing.xsd" uri="should-not-hit.xsd"/>
          <system systemId="http://other.example/next.xsd" uri="next-hit.xsd"/>
        </catalog>"#
    );

    let loader = |target: &str| -> Option<ScrubbedBuf> {
        match target {
            "del_long.xml" => Some(to_buf(del_long.as_bytes())),
            "del_short.xml" => Some(to_buf(del_short.as_bytes())),
            "del_pub.xml" => Some(to_buf(del_pub.as_bytes())),
            "next.xml" => Some(to_buf(next_cat.as_bytes())),
            _ => None,
        }
    };

    let cat = XmlCatalog::parse_with_loader(
        main_cat.as_bytes(),
        &XmlCatalogOptions::default(),
        Some("catalog.xml"),
        &loader,
    )
    .unwrap();

    // Document-order `<group>` entry wins over later sibling.
    assert_eq!(
        cat.resolve_system("http://example.org/order.xsd")
            .as_deref(),
        Some("grouped/first-in-group.xsd")
    );

    // Multi-delegate longest-prefix falls back to shorter matching delegate when longest misses!
    assert_eq!(
        cat.resolve_system("http://del.example/a/b/in-short.xsd")
            .as_deref(),
        Some("short.xsd")
    );

    // Exclusive delegation: when `delegateSystem` matched `http://del.example/a/b/missing.xsd`
    // and ALL matching delegates returned None, NEITHER sibling `public` NOR `nextCatalog` may match!
    assert_eq!(
        cat.resolve_system("http://del.example/a/b/missing.xsd"),
        None
    );
    assert_eq!(
        cat.resolve_external(
            Some("-//Fallback//PUB//EN"),
            Some("http://del.example/a/b/missing.xsd"),
        ),
        None
    );

    // Unmatched prefix falls through to `nextCatalog`.
    assert_eq!(
        cat.resolve_system("http://other.example/next.xsd")
            .as_deref(),
        Some("next-hit.xsd")
    );

    // `prefer="public"` is enforced through `delegatePublic` when `systemId` is provided!
    assert_eq!(
        cat.resolve_external(
            Some("-//Deleg//SYS_ONLY//EN"),
            Some("http://unmapped.example/x.dtd"),
        ),
        None
    );
    assert_eq!(
        cat.resolve_external(
            Some("-//Deleg//PREF_PUB//EN"),
            Some("http://unmapped.example/x.dtd"),
        )
        .as_deref(),
        Some("pref-pub.dtd")
    );
}

#[test]
fn urn_publicid_single_pass_decoding_and_system_uri_unwrapping() {
    // Lowercase hex, multi-byte UTF-8, and `%253A` MUST NOT double-decode into `:`!
    assert_eq!(
        normalize_public_id("URN:PUBLICID:-:Example:Caf%c3%a9+%253A:EN"),
        "-//Example//Café %3A//EN"
    );

    let cat_xml = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}" prefer="system">
          <public publicId="-//Test//Entity//EN" uri="entities/test.ent"/>
        </catalog>"#
    );
    let cat = XmlCatalog::parse_str(&cat_xml, &XmlCatalogOptions::default(), None).unwrap();

    // OASIS §7.1.2 step 1 & §7.2.2: `urn:publicid:` in systemId or uri resolves as publicId!
    assert_eq!(
        cat.resolve_system("urn:publicid:-:Test:Entity:EN")
            .as_deref(),
        Some("entities/test.ent")
    );
    assert_eq!(
        cat.resolve_uri("urn:publicid:-:Test:Entity:EN").as_deref(),
        Some("entities/test.ent")
    );
    assert_eq!(
        cat.resolve_external(None, Some("urn:publicid:-:Test:Entity:EN"))
            .as_deref(),
        Some("entities/test.ent")
    );
}

#[test]
fn restricted_include_and_external_resource_adapters_work_offline() {
    assert_eq!(
        resolve_base_uri(Some("https://example.org/a/b/doc.xml"), "../c.dtd"),
        "https://example.org/a/c.dtd"
    );

    let cat_xml = format!(
        r#"<catalog xmlns="{CATALOG_NAMESPACE}">
          <uri name="virtual/part.xml" uri="parts/snippet.xml"/>
          <system systemId="https://example.org/a/c.dtd" uri="dtd/c.dtd"/>
          <system systemId="https://example.org/a/missing.dtd" uri="dtd/missing.dtd"/>
        </catalog>"#
    );
    let cat = XmlCatalog::parse_str(&cat_xml, &XmlCatalogOptions::default(), None).unwrap();

    let inc_resolver = CatalogIncludeResolver::from_provider(
        cat.clone(),
        |path| match path {
            "parts/snippet.xml" => Some(to_buf(b"<Included>from-catalog</Included>")),
            _ => None,
        },
        XmlCatalogOptions::default(),
    );

    let host_xml = br#"<Doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="virtual/part.xml"/></Doc>"#;
    let inc_opts = XmlIncludeOptions {
        resolver: Some(&inc_resolver),
        ..XmlIncludeOptions::default()
    };
    let expanded = XmlIncludeProcessor::process_bytes(host_xml, &inc_opts).unwrap();
    let expanded_str = std::str::from_utf8(expanded.as_slice()).unwrap();
    assert!(
        expanded_str.contains("<Included") && expanded_str.contains(">from-catalog</Included>"),
        "unexpected expanded XInclude output: {expanded_str}"
    );

    let ext_resolver = CatalogExternalResourceResolver::from_provider(
        cat,
        |path| match path {
            "dtd/c.dtd" => Some(to_buf(b"<!ELEMENT doc EMPTY>")),
            _ => None,
        },
        XmlCatalogOptions::default(),
    );
    let resolved = ext_resolver
        .resolve(&CatalogExternalResourceRequest {
            public_id: None,
            system_id: Some("../c.dtd".to_owned()),
            base_uri: Some("https://example.org/a/b/doc.xml".to_owned()),
        })
        .unwrap()
        .unwrap();
    assert_eq!(resolved.bytes.as_slice(), b"<!ELEMENT doc EMPTY>");

    // MappedNotFound returns Ok(None) cleanly.
    let missing = ext_resolver
        .resolve(&CatalogExternalResourceRequest {
            public_id: None,
            system_id: Some("../missing.dtd".to_owned()),
            base_uri: Some("https://example.org/a/b/doc.xml".to_owned()),
        })
        .unwrap();
    assert!(missing.is_none());
}
