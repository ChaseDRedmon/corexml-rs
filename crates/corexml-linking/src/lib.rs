//! Bounded, zero-`unsafe` W3C XLink 1.0/1.1 graph parsing and traversal, XPointer `element()`
//! fragment resolution, `xml:id`/custom ID indexing, and deny-by-default SSRF-safe external link
//! policies ported from `CoreXml.Linking`.

#![forbid(unsafe_code)]

pub mod error;
pub mod fragment;
pub mod policy;
pub mod xlink;

pub use error::{LinkingError, LinkingFailureKind};
pub use fragment::{XmlFragmentIndex, XmlIdAttrSpec};
pub use policy::{
    AllowlistedLinkPolicy, AllowlistedLinkResolverPolicy, DenyAllLinkPolicy, ExternalLinkPolicy,
    IpCidr, XmlIpNetwork, XmlLinkUriDecision,
};
pub use xlink::{
    XLINK_NS, XLinkArc, XLinkExtendedArc, XLinkExtendedLink, XLinkGraph, XLinkGraphOptions,
    XLinkKind, XLinkLocator, XLinkNode, XLinkResource, XLinkSimpleLink, XLinkTitle,
    XLinkTraversalResult, XLinkTraversalStep, XmlLinkOptions,
};
