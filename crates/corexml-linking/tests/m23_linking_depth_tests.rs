//! M23 depth parity tests for `corexml-linking`: extended links (locators/resources/arcs/titles),
//! `xml:base` inheritance, scoped wildcard-`from` arcs, priority & `use="prohibited"` overrides,
//! iterative `traverse`, and `AllowlistedLinkResolverPolicy` SSRF / redirect-chain defenses.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use corexml_linking::{
    AllowlistedLinkResolverPolicy, ExternalLinkPolicy, LinkingFailureKind, XLinkGraph,
    XmlIpNetwork, XmlLinkOptions,
};

#[test]
fn parses_extended_links_xml_base_wildcard_from_and_arc_overrides() {
    let xml = br#"<Root xmlns:xlink="http://www.w3.org/1999/xlink" xml:base="https://docs.example.org/v1/index.xml">
      <Simple xlink:type="simple" xlink:href="../common/ref.xml#s1">
        <Title xlink:type="title" xml:lang="en">Main Ref</Title>
      </Simple>
      <LinkA xlink:type="extended" xml:base="sub/">
        <Loc xlink:type="locator" xlink:label="a" xlink:href="target-a.xml"/>
        <Res xlink:type="resource" xlink:label="b">Local Resource Body</Res>
        <Res xlink:type="resource" xlink:label="c">C</Res>
        <Arc xlink:type="arc" xlink:from="a" xlink:to="b" xlink:arcrole="urn:rel:next" priority="1"/>
        <Arc xlink:type="arc" xlink:from="a" xlink:to="b" xlink:arcrole="urn:rel:next" priority="5" use="prohibited"/>
        <Arc xlink:type="arc" xlink:to="ext_sink" xlink:arcrole="urn:rel:wild"/>
      </LinkA>
      <LinkB xlink:type="extended">
        <Res xlink:type="resource" xlink:label="x">X</Res>
        <Res xlink:type="resource" xlink:label="y">Y</Res>
        <Arc xlink:type="arc" xlink:from="x" xlink:to="y" xlink:arcrole="urn:rel:next"/>
      </LinkB>
    </Root>"#;

    let opts = XmlLinkOptions::default();
    let graph = XLinkGraph::parse_utf8(xml, &opts).unwrap();
    assert_eq!(graph.simple_links().len(), 1);
    assert_eq!(
        graph
            .simple_links()
            .first()
            .unwrap()
            .resolved_href
            .as_deref(),
        Some("https://docs.example.org/common/ref.xml#s1")
    );
    assert_eq!(
        graph
            .simple_links()
            .first()
            .unwrap()
            .titles
            .first()
            .unwrap()
            .language
            .as_deref(),
        Some("en")
    );

    assert_eq!(graph.extended_links().len(), 2);
    let link_a = graph.extended_links().first().unwrap();
    assert_eq!(
        link_a.locators.first().unwrap().resolved_href.as_deref(),
        Some("https://docs.example.org/v1/sub/target-a.xml")
    );
    assert_eq!(
        link_a.resources.first().unwrap().text_content,
        "Local Resource Body"
    );

    // Wildcard-`from` arc in LinkA attaches to LinkA labels (`a`, `b`, `c`) but NOT LinkB's `x`.
    assert!(
        graph
            .outgoing_arcs("a")
            .iter()
            .any(|a| a.arcrole.as_deref() == Some("urn:rel:wild"))
    );
    assert!(
        !graph
            .outgoing_arcs("x")
            .iter()
            .any(|a| a.arcrole.as_deref() == Some("urn:rel:wild"))
    );

    // Priority-5 `use="prohibited"` suppresses the priority-1 `a -> b` arc when overrides apply.
    let overrides = graph.resolve_arc_overrides(Some("urn:rel:next"));
    assert_eq!(overrides.len(), 1);
    assert_eq!(overrides.first().unwrap().from.as_deref(), Some("x"));

    let trav = graph
        .traverse("a", &opts, Some("urn:rel:next"), true)
        .unwrap();
    assert!(trav.steps.is_empty());

    let trav_wild = graph
        .traverse("a", &opts, Some("urn:rel:wild"), true)
        .unwrap();
    assert_eq!(trav_wild.steps.len(), 1);
    assert_eq!(trav_wild.steps.first().unwrap().to, "ext_sink");
}

#[test]
fn allowlisted_resolver_policy_blocks_ssrf_variants_and_validates_redirects() {
    let net = XmlIpNetwork::parse("93.184.216.0/24").unwrap();
    assert!(net.contains(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    assert!(net.contains(IpAddr::V6(Ipv6Addr::new(
        0, 0, 0, 0, 0, 0xffff, 0x5db8, 0xd822
    ))));

    let policy = AllowlistedLinkResolverPolicy::new()
        .allow_host("api.example.org.")
        .allow_host("cdn.example.org")
        .allow_network(net)
        .with_max_redirects(2);

    assert!(
        policy
            .evaluate_uri("https://api.example.org/schema.xsd")
            .is_allowed
    );
    assert!(
        !policy
            .evaluate_uri("https://user:pass@api.example.org/a")
            .is_allowed
    );
    assert!(!policy.evaluate_uri("https://localhost/x").is_allowed);
    assert!(!policy.evaluate_uri("https://sub.localhost./x").is_allowed);
    assert!(!policy.evaluate_uri("https://[fe80::1%eth0]/x").is_allowed);
    assert!(
        !policy
            .evaluate_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 1)))
            .is_allowed
    );
    assert!(
        !policy
            .evaluate_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)))
            .is_allowed
    );
    assert!(
        !policy
            .evaluate_ip(IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 1)))
            .is_allowed
    );

    // Valid redirect chain across allowlisted hosts.
    let public_ip = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
    let final_uri = policy
        .evaluate_redirect_chain(
            "https://api.example.org/v1/doc",
            public_ip,
            &[
                ("/v2/doc", public_ip),
                ("https://cdn.example.org/final.xml", public_ip),
            ],
        )
        .unwrap();
    assert_eq!(final_uri, "https://cdn.example.org/final.xml");

    // Redirect into SSRF metadata IP fails closed.
    let ssrf_err = policy
        .evaluate_redirect_chain(
            "https://api.example.org/v1/doc",
            public_ip,
            &[(
                "https://cdn.example.org/meta",
                Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            )],
        )
        .unwrap_err();
    assert_eq!(ssrf_err.kind, LinkingFailureKind::SsrfBlocked);

    // Exceeding max_redirects fails closed.
    let too_many = policy
        .evaluate_redirect_chain(
            "https://api.example.org/1",
            public_ip,
            &[("/2", public_ip), ("/3", public_ip), ("/4", public_ip)],
        )
        .unwrap_err();
    assert_eq!(too_many.kind, LinkingFailureKind::LimitExceeded);

    // Trait check_link works identically.
    assert!(
        policy
            .check_link("https://api.example.org/ok", public_ip)
            .is_ok()
    );
}
