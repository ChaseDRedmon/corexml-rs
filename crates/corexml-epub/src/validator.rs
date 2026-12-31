//! EPUB 3.3 structural, security, SMIL, SVG, XMLDSig, stylesheet PI, and Accessibility 1.1 /
//! EU EAA validator.

use std::collections::{BTreeMap, HashMap, HashSet};

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::{Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    AES_128_GCM_URI, AES_128_KW_URI, AES_256_GCM_URI, AES_256_KW_URI, ECDH_ES_URI, RSA_OAEP_11_URI,
    XMLENC11_NS_URI, XmlDigestAlgorithm, XmlSignatureAlgorithm, XmlSignatureProfile,
    c14n_algorithm_from_uri, verify_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDomNodeKind, XmlElementView, XmlIdAttributeRule, XmlNodeView};
use corexml_linking::{AllowlistedLinkPolicy, ExternalLinkPolicy};
use corexml_svg_sanitizer::{SvgSanitizationReport, SvgSanitizerOptions, sanitize_svg};

use crate::error::{EpubDiagnostic, EpubSeverity};
use crate::font_deobfuscator::{ADOBE_ALGORITHM_URI, IDPF_ALGORITHM_URI};
use crate::models::{
    CONTAINER_NS, CONTAINER_PATH, ENCRYPTION_PATH, EPUB_OPS_NS, EpubAccessibilityReport,
    EpubManifestItem, EpubPackageDocument, EpubValidationOptions, EpubValidationResult,
    SIGNATURES_PATH, SMIL_NS, XHTML_NS, XMLDSIG_NS, XMLENC_NS,
};
use crate::package::{
    EpubPackage, archive_dir, looks_like_external_uri, normalize_archive_path,
    resolve_relative_entry_path,
};

const SVG_NS: &str = "http://www.w3.org/2000/svg";
// corexml-lint: allow(CXML9009) -- EPUB 3.3 legacy encryption detection denylist constant
const RSA_OAEP_MGF1P_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";

const FORBIDDEN_ENCRYPTED_TARGETS: &[&str] = &[
    "mimetype",
    "META-INF/container.xml",
    "META-INF/encryption.xml",
    "META-INF/signatures.xml",
];

const FONT_MEDIA_TYPES: &[&str] = &[
    "font/ttf",
    "font/otf",
    "font/woff",
    "font/woff2",
    "application/vnd.ms-opentype",
    "application/font-woff",
    "application/font-sfnt",
    "application/x-font-ttf",
    "application/x-font-opentype",
];

const SPINE_CORE_MEDIA_TYPES: &[&str] = &["application/xhtml+xml", "image/svg+xml"];

/// Validates EPUB 3.3 containers across OCF, OPF, Nav, SMIL, encryption, signatures, SVG, and a11y.
#[derive(Debug, Clone, Copy, Default)]
pub struct EpubValidator;

impl EpubValidator {
    /// Default modern detached multi-reference XMLDSig profile for `META-INF/signatures.xml`.
    #[must_use]
    pub fn default_signature_profile() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-epub33-modern-detached/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha256,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: false,
            allow_detached_reference: true,
            allow_multiple_references: true,
            limits: corexml_crypto::XmlSecurityLimits::default(),
        }
    }

    /// Strict classical detached XMLDSig profile (RSA >= 3072, P-384/P-521, SHA-384/512).
    #[must_use]
    pub fn strict_classical_signature_profile() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-epub33-strict-classical-detached/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits: 3072,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: false,
            allow_detached_reference: true,
            allow_multiple_references: true,
            limits: corexml_crypto::XmlSecurityLimits::default(),
        }
    }

    /// Post-quantum detached XMLDSig profile (`ML-DSA-65/87`, `SHA-384/512`).
    #[must_use]
    pub fn post_quantum_signature_profile() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-epub33-post-quantum-detached/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
            ],
            ..Self::strict_classical_signature_profile()
        }
    }

    /// Directional transition detached XMLDSig profile accepting post-quantum (`ML-DSA-65/87`)
    /// and strict classical (`RSA >= 3072`, `P-384/P-521`, `SHA-384/512`).
    #[must_use]
    pub fn transition_pq_strict_classical_signature_profile() -> XmlSignatureProfile {
        XmlSignatureProfile {
            name: "cxml-epub33-transition-pq-strict-classical-detached/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
            ],
            ..Self::strict_classical_signature_profile()
        }
    }

    /// Runs full EPUB 3.3 validation against an opened [`EpubPackage`].
    #[must_use]
    pub fn validate(
        package: &mut EpubPackage<'_>,
        options: &EpubValidationOptions<'_>,
    ) -> EpubValidationResult {
        let mut diagnostics = Vec::new();
        diagnostics.extend(package.container_diagnostics().iter().cloned());
        diagnostics.extend(package.package_document().parse_diagnostics.iter().cloned());

        let opf_snapshot = package.package_document().clone();
        validate_entry_xml_stylesheet_instructions(
            package,
            CONTAINER_PATH,
            options.link_policy,
            &mut diagnostics,
        );
        validate_entry_xml_stylesheet_instructions(
            package,
            &opf_snapshot.path,
            options.link_policy,
            &mut diagnostics,
        );

        let (manifest_by_id, nav_item) =
            validate_opf(package, &opf_snapshot, options, &mut diagnostics);

        let (has_valid_nav_toc, has_nav_title) =
            validate_nav_document(package, nav_item.as_ref(), options, &mut diagnostics);

        validate_media_overlays(package, &manifest_by_id, options, &mut diagnostics);
        validate_encryption_xml(package, &manifest_by_id, options, &mut diagnostics);
        let verified_signatures = validate_signatures_xml(package, options, &mut diagnostics);

        let mut sanitized_svgs = BTreeMap::new();
        let mut requires_csp = false;
        if options.validate_content_documents {
            requires_csp = validate_and_sanitize_content(
                package,
                &manifest_by_id,
                options,
                &mut sanitized_svgs,
                &mut diagnostics,
            );
        } else {
            for item in manifest_by_id.values() {
                if is_active_markup(&item.media_type) {
                    requires_csp = true;
                    break;
                }
            }
        }
        if requires_csp {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Information,
                "EPUB_CONTENT_REQUIRES_DOWNSTREAM_CSP",
                "Package contains XHTML5, MathML, or SVG content; apply HTML/SVG sanitization and CSP downstream.",
                Some(opf_snapshot.path.clone()),
            ));
        }

        let a11y = build_accessibility_report(
            &opf_snapshot,
            has_valid_nav_toc,
            has_nav_title,
            options.require_accessibility_certification,
        );
        if options.require_accessibility_metadata && !a11y.is_conformant {
            for req in &a11y.missing_requirements {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_A11Y_MISSING_REQUIREMENT",
                    req.clone(),
                    Some(opf_snapshot.path.clone()),
                ));
            }
        }

        EpubValidationResult::new(
            diagnostics,
            a11y,
            sanitized_svgs,
            verified_signatures,
            requires_csp,
        )
    }
}

fn validate_opf(
    package: &EpubPackage<'_>,
    opf: &EpubPackageDocument,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> (HashMap<String, EpubManifestItem>, Option<EpubManifestItem>) {
    if !opf.version.starts_with("3.") {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_UNSUPPORTED_VERSION",
            format!("OPF package version '{}' is not EPUB 3.x.", opf.version),
            Some(opf.path.clone()),
        ));
    }

    match opf.unique_identifier_id.as_deref() {
        None | Some("") => diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MISSING_UNIQUE_ID",
            "OPF <package> is missing required unique-identifier attribute.",
            Some(opf.path.clone()),
        )),
        Some(_)
            if opf
                .unique_identifier_value
                .as_deref()
                .is_none_or(|v| v.trim().is_empty()) =>
        {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_OPF_UNRESOLVED_UNIQUE_ID",
                "OPF unique-identifier does not resolve to a non-empty <dc:identifier>.",
                Some(opf.path.clone()),
            ));
        }
        Some(_) => {}
    }

    // Check unrefined dcterms:modified timestamp format (YYYY-MM-DDThh:mm:ssZ).
    let mut modified_count = 0usize;
    for prop in &opf.metadata {
        if prop.refines.is_none() && prop.property.as_deref() == Some("dcterms:modified") {
            modified_count = modified_count.saturating_add(1);
            if modified_count > 1 {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_OPF_DUPLICATE_MODIFIED",
                    "OPF metadata must not declare multiple unrefined dcterms:modified entries.",
                    Some(opf.path.clone()),
                ));
            }
            if !is_valid_modified_timestamp(&prop.value) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_OPF_INVALID_MODIFIED",
                    "dcterms:modified must match strict UTC YYYY-MM-DDThh:mm:ssZ.",
                    Some(opf.path.clone()),
                ));
            }
        }
    }
    if modified_count == 0 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MISSING_MODIFIED",
            "OPF metadata must declare dcterms:modified.",
            Some(opf.path.clone()),
        ));
    }

    let mut by_id: HashMap<String, EpubManifestItem> = HashMap::new();
    let mut seen_hrefs: HashSet<String> = HashSet::new();
    let mut seen_href_ci: HashSet<String> = HashSet::new();
    let mut nav_items: Vec<EpubManifestItem> = Vec::new();

    for item in &opf.manifest {
        if item.id.is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_MANIFEST_MISSING_ID",
                "Manifest item is missing required id attribute.",
                Some(opf.path.clone()),
            ));
            continue;
        }
        if by_id.contains_key(&item.id) {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_MANIFEST_DUPLICATE_ID",
                format!("Duplicate manifest id '{}'.", item.id),
                Some(opf.path.clone()),
            ));
            continue;
        }
        if item.media_type.trim().is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_MANIFEST_MISSING_MEDIATYPE",
                format!(
                    "Manifest item '{}' is missing required media-type.",
                    item.id
                ),
                Some(opf.path.clone()),
            ));
        }
        if item.has_property("nav") {
            nav_items.push(item.clone());
        }
        if !item.resolved_path.is_empty() {
            if looks_like_external_uri(&item.href) {
                check_external_uri(
                    "manifest item",
                    &item.href,
                    options.link_policy,
                    &opf.path,
                    diagnostics,
                );
            } else {
                if !seen_hrefs.insert(item.resolved_path.clone()) {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_MANIFEST_DUPLICATE_HREF",
                        format!("Duplicate manifest href '{}'.", item.resolved_path),
                        Some(opf.path.clone()),
                    ));
                } else if !seen_href_ci.insert(item.resolved_path.to_ascii_lowercase()) {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_MANIFEST_CASE_COLLISION",
                        format!("Case-colliding manifest href '{}'.", item.resolved_path),
                        Some(opf.path.clone()),
                    ));
                }
                if !package.entry_exists(&item.resolved_path) {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_MANIFEST_MISSING_ENTRY",
                        format!(
                            "Manifest entry '{}' does not exist in archive.",
                            item.resolved_path
                        ),
                        Some(opf.path.clone()),
                    ));
                }
            }
        }
        by_id.insert(item.id.clone(), item.clone());
    }

    let nav_item = if nav_items.len() > 1 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_OPF_MULTIPLE_NAV",
            "EPUB 3.3 manifest must declare at most one navigation document (properties=\"nav\").",
            Some(opf.path.clone()),
        ));
        nav_items.first().cloned()
    } else if let Some(nav) = nav_items.first() {
        if !nav.media_type.eq_ignore_ascii_case("application/xhtml+xml") {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_NAV_INVALID_MEDIATYPE",
                "Navigation document must have media-type 'application/xhtml+xml'.",
                Some(nav.resolved_path.clone()),
            ));
        }
        Some(nav.clone())
    } else {
        None
    };

    // Fallback chain cycle/depth validation and media-overlay target validation.
    let max_depth = package.limits().max_fallback_depth;
    for item in by_id.values() {
        if item.fallback_id.is_some() {
            let _ = walk_fallback_chain(item, &by_id, max_depth, &opf.path, diagnostics);
        }
        if let Some(mo_id) = item.media_overlay_id.as_deref()
            && !mo_id.is_empty()
        {
            match by_id.get(mo_id) {
                None => diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_MANIFEST_MISSING_MEDIA_OVERLAY",
                    format!(
                        "Manifest item '{}' references unknown media-overlay '{mo_id}'.",
                        item.id
                    ),
                    Some(opf.path.clone()),
                )),
                Some(mo) if !mo.media_type.eq_ignore_ascii_case("application/smil+xml") => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_MANIFEST_INVALID_MEDIA_OVERLAY_TYPE",
                        format!(
                            "Media-overlay '{mo_id}' must have media-type 'application/smil+xml'."
                        ),
                        Some(opf.path.clone()),
                    ));
                }
                Some(_) => {}
            }
        }
    }

    if opf.spine.is_empty() {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_SPINE_EMPTY",
            "OPF <spine> must contain at least one <itemref>.",
            Some(opf.path.clone()),
        ));
    }

    let mut seen_spine_ids: HashSet<&str> = HashSet::new();
    for s in &opf.spine {
        if s.id_ref.trim().is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SPINE_MISSING_IDREF",
                "Spine <itemref> is missing required idref attribute.",
                Some(opf.path.clone()),
            ));
            continue;
        }
        if !seen_spine_ids.insert(s.id_ref.as_str()) {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SPINE_DUPLICATE_IDREF",
                format!("Duplicate spine idref '{}'.", s.id_ref),
                Some(opf.path.clone()),
            ));
            continue;
        }
        let Some(target) = by_id.get(&s.id_ref) else {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SPINE_MISSING_REF",
                format!(
                    "Spine idref '{}' does not match any manifest item.",
                    s.id_ref
                ),
                Some(opf.path.clone()),
            ));
            continue;
        };
        if !is_spine_core_media_type(&target.media_type) {
            let terminal = walk_fallback_chain_terminal(target, &by_id, max_depth);
            if !terminal.is_some_and(|t| is_spine_core_media_type(&t.media_type)) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_SPINE_NON_CORE_MEDIATYPE",
                    format!(
                        "Spine item '{}' (media-type '{}') must fall back to a spine core media type.",
                        target.id, target.media_type
                    ),
                    Some(opf.path.clone()),
                ));
            }
        }
    }

    (by_id, nav_item)
}

fn is_spine_core_media_type(mt: &str) -> bool {
    SPINE_CORE_MEDIA_TYPES
        .iter()
        .any(|c| c.eq_ignore_ascii_case(mt))
}

fn walk_fallback_chain<'a>(
    start: &'a EpubManifestItem,
    by_id: &'a HashMap<String, EpubManifestItem>,
    max_depth: usize,
    opf_path: &str,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> Option<&'a EpubManifestItem> {
    let mut visited = HashSet::new();
    visited.insert(start.id.as_str());
    let mut current = start;
    let mut depth = 0usize;
    while let Some(fb_id) = current.fallback_id.as_deref() {
        depth = depth.saturating_add(1);
        if depth > max_depth {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_FALLBACK_DEPTH",
                format!(
                    "Fallback chain from '{}' exceeded max_fallback_depth.",
                    start.id
                ),
                Some(opf_path.to_owned()),
            ));
            return None;
        }
        if !visited.insert(fb_id) {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_FALLBACK_CYCLE",
                format!(
                    "Cycle detected in fallback chain starting at '{}'.",
                    start.id
                ),
                Some(opf_path.to_owned()),
            ));
            return None;
        }
        let Some(next) = by_id.get(fb_id) else {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_FALLBACK_MISSING",
                format!("Fallback target '{fb_id}' was not found in manifest."),
                Some(opf_path.to_owned()),
            ));
            return None;
        };
        current = next;
    }
    Some(current)
}

fn walk_fallback_chain_terminal<'a>(
    start: &'a EpubManifestItem,
    by_id: &'a HashMap<String, EpubManifestItem>,
    max_depth: usize,
) -> Option<&'a EpubManifestItem> {
    let mut visited = HashSet::new();
    visited.insert(start.id.as_str());
    let mut current = start;
    let mut depth = 0usize;
    while let Some(fb_id) = current.fallback_id.as_deref() {
        depth = depth.saturating_add(1);
        if depth > max_depth || !visited.insert(fb_id) {
            return None;
        }
        current = by_id.get(fb_id)?;
    }
    Some(current)
}

fn validate_nav_document(
    package: &mut EpubPackage<'_>,
    nav_item: Option<&EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> (bool, bool) {
    let Some(nav) = nav_item else {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_NAV_MISSING",
            "EPUB 3.3 package manifest must declare a navigation document (properties=\"nav\").",
            Some(package.rootfile_path().to_owned()),
        ));
        return (false, false);
    };
    if nav.resolved_path.is_empty() || !package.entry_exists(&nav.resolved_path) {
        return (false, false);
    }

    let doc = match package.read_xml_document(&nav.resolved_path) {
        Ok(d) => d,
        Err(err) => {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_NAV_INVALID_XML",
                err.message,
                Some(nav.resolved_path.clone()),
            ));
            return (false, false);
        }
    };

    validate_xml_stylesheet_instructions(
        &doc,
        &nav.resolved_path,
        package,
        options.link_policy,
        diagnostics,
    );

    let root = doc.root();
    if root.local_name() != "html" || root.namespace_uri() != XHTML_NS {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_NAV_INVALID_ROOT",
            "Navigation document root must be <html xmlns='http://www.w3.org/1999/xhtml'>.",
            Some(nav.resolved_path.clone()),
        ));
        return (false, false);
    }

    let nav_dir = archive_dir(&nav.resolved_path);
    let max_nav_items = package.limits().max_nav_items;
    let mut has_title = false;
    let mut has_toc = false;
    let mut links_seen = 0usize;

    for el in root.descendants(true) {
        if el.namespace_uri() == XHTML_NS
            && el.local_name() == "title"
            && !el.inner_text().as_str().trim().is_empty()
        {
            has_title = true;
        }
        if el.namespace_uri() == XHTML_NS && el.local_name() == "nav" {
            let epub_type = el.attribute("type", EPUB_OPS_NS).unwrap_or("");
            if epub_type.split_whitespace().any(|t| t == "toc") {
                let mut has_ol = false;
                for desc in el.descendants(false) {
                    if desc.namespace_uri() == XHTML_NS && desc.local_name() == "ol" {
                        has_ol = true;
                    }
                    if desc.namespace_uri() == XHTML_NS
                        && desc.local_name() == "a"
                        && let Some(href) = desc.attribute("href", "")
                    {
                        links_seen = links_seen.saturating_add(1);
                        if links_seen > max_nav_items {
                            diagnostics.push(EpubDiagnostic::new(
                                EpubSeverity::Error,
                                "EPUB_NAV_LIMIT",
                                "Navigation document link count exceeded max_nav_items.",
                                Some(nav.resolved_path.clone()),
                            ));
                            return (has_ol, has_title);
                        }
                        check_link_reference(
                            package,
                            "nav link",
                            href,
                            nav_dir,
                            true,
                            options.link_policy,
                            &nav.resolved_path,
                            diagnostics,
                        );
                    }
                }
                if has_ol {
                    has_toc = true;
                } else {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_NAV_MISSING_OL",
                        "Navigation <nav epub:type=\"toc\"> must contain an <ol> list.",
                        Some(nav.resolved_path.clone()),
                    ));
                }
            }
        }
    }

    if !has_toc {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_NAV_MISSING_TOC",
            "Navigation document is missing <nav epub:type=\"toc\"> with an <ol> list.",
            Some(nav.resolved_path.clone()),
        ));
    }

    (has_toc, has_title)
}

fn validate_media_overlays(
    package: &mut EpubPackage<'_>,
    manifest_by_id: &HashMap<String, EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    let smil_items: Vec<EpubManifestItem> = manifest_by_id
        .values()
        .filter(|i| i.media_type.eq_ignore_ascii_case("application/smil+xml"))
        .cloned()
        .collect();
    let max_nodes = package.limits().max_smil_nodes;

    for item in smil_items {
        if item.resolved_path.is_empty() || !package.entry_exists(&item.resolved_path) {
            continue;
        }
        let doc = match package.read_xml_document(&item.resolved_path) {
            Ok(d) => d,
            Err(err) => {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_SMIL_INVALID_XML",
                    err.message,
                    Some(item.resolved_path.clone()),
                ));
                continue;
            }
        };
        validate_xml_stylesheet_instructions(
            &doc,
            &item.resolved_path,
            package,
            options.link_policy,
            diagnostics,
        );
        let root = doc.root();
        if root.local_name() != "smil" || root.namespace_uri() != SMIL_NS {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SMIL_INVALID_ROOT",
                "SMIL root element must be <smil> in the SMIL 3.0 namespace.",
                Some(item.resolved_path.clone()),
            ));
            continue;
        }
        if root.attribute("version", "") != Some("3.0") {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SMIL_INVALID_VERSION",
                "SMIL version attribute must be '3.0'.",
                Some(item.resolved_path.clone()),
            ));
        }
        let smil_dir = archive_dir(&item.resolved_path);
        let mut node_count = 0usize;
        for el in root.descendants(false) {
            node_count = node_count.saturating_add(1);
            if node_count > max_nodes {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_SMIL_LIMIT",
                    "SMIL element count exceeded max_smil_nodes.",
                    Some(item.resolved_path.clone()),
                ));
                break;
            }
            if let Some(tr) = el.attribute("textref", EPUB_OPS_NS)
                && !tr.is_empty()
            {
                check_link_reference(
                    package,
                    "SMIL epub:textref",
                    tr,
                    smil_dir,
                    false,
                    options.link_policy,
                    &item.resolved_path,
                    diagnostics,
                );
            }
            if el.namespace_uri() == SMIL_NS
                && (el.local_name() == "text" || el.local_name() == "audio")
            {
                if el.local_name() == "audio" {
                    let begin = el
                        .attribute("clipBegin", "")
                        .and_then(SmilClockValue::parse);
                    let end = el.attribute("clipEnd", "").and_then(SmilClockValue::parse);
                    if el.attribute("clipBegin", "").is_some() && begin.is_none() {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SMIL_INVALID_CLIP_TIME",
                            "Invalid SMIL audio clipBegin value.",
                            Some(item.resolved_path.clone()),
                        ));
                    }
                    if el.attribute("clipEnd", "").is_some() && end.is_none() {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SMIL_INVALID_CLIP_TIME",
                            "Invalid SMIL audio clipEnd value.",
                            Some(item.resolved_path.clone()),
                        ));
                    }
                    if let (Some(b), Some(e)) = (begin, end)
                        && e.cmp_exact(b) != std::cmp::Ordering::Greater
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SMIL_INVALID_CLIP_TIME",
                            "SMIL audio clipEnd must be strictly greater than clipBegin.",
                            Some(item.resolved_path.clone()),
                        ));
                    }
                }
                match el.attribute("src", "").filter(|s| !s.trim().is_empty()) {
                    Some(src) => check_link_reference(
                        package,
                        "SMIL src",
                        src,
                        smil_dir,
                        false,
                        options.link_policy,
                        &item.resolved_path,
                        diagnostics,
                    ),
                    None => diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_SMIL_MISSING_SRC",
                        "SMIL media element is missing required src attribute.",
                        Some(item.resolved_path.clone()),
                    )),
                }
            }
        }
    }
}

fn validate_encryption_xml(
    package: &mut EpubPackage<'_>,
    manifest_by_id: &HashMap<String, EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    if !package.entry_exists(ENCRYPTION_PATH) {
        return;
    }
    let doc = match package.read_xml_document(ENCRYPTION_PATH) {
        Ok(d) => d,
        Err(err) => {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENCRYPTION_INVALID_XML",
                err.message,
                Some(ENCRYPTION_PATH.to_owned()),
            ));
            return;
        }
    };
    validate_xml_stylesheet_instructions(
        &doc,
        ENCRYPTION_PATH,
        package,
        options.link_policy,
        diagnostics,
    );

    let root = doc.root();
    if root.local_name() != "encryption" || root.namespace_uri() != CONTAINER_NS {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_ENC_INVALID_ROOT",
            "META-INF/encryption.xml root must be <encryption> in the OCF container namespace.",
            Some(ENCRYPTION_PATH.to_owned()),
        ));
        return;
    }

    let media_by_path: HashMap<String, &str> = manifest_by_id
        .values()
        .map(|i| (i.resolved_path.to_ascii_lowercase(), i.media_type.as_str()))
        .collect();
    let max_entries = package.limits().max_encrypted_data_entries;
    let max_path_len = package.limits().zip_limits.max_path_length;
    let mut seen_targets: HashSet<String> = HashSet::new();
    let mut seen = 0usize;

    for el in root.descendants(false) {
        if el.namespace_uri() != XMLENC_NS || el.local_name() != "EncryptedData" {
            continue;
        }
        seen = seen.saturating_add(1);
        if seen > max_entries {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENCRYPTION_LIMIT",
                "META-INF/encryption.xml EncryptedData count exceeded limit.",
                Some(ENCRYPTION_PATH.to_owned()),
            ));
            break;
        }

        let mut direct_methods: Vec<String> = Vec::new();
        let mut cipher_refs: Vec<String> = Vec::new();

        for sub in el.descendants(false) {
            if sub.local_name() == "EncryptionMethod"
                && (sub.namespace_uri() == XMLENC_NS || sub.namespace_uri() == XMLENC11_NS_URI)
            {
                let alg = sub.attribute("Algorithm", "").unwrap_or("");
                let is_direct = sub.parent().is_some_and(|p| {
                    p.namespace_uri() == XMLENC_NS && p.local_name() == "EncryptedData"
                });
                if is_direct {
                    direct_methods.push(alg.to_owned());
                } else if !alg.is_empty() {
                    if is_legacy_or_weak_uri(alg) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_ENCRYPTION_LEGACY_DRM_REJECTED",
                            format!("Legacy key encryption algorithm '{alg}' is rejected."),
                            Some(ENCRYPTION_PATH.to_owned()),
                        ));
                    } else if !is_supported_key_encryption_uri(alg) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_ENC_UNSUPPORTED_ALGORITHM",
                            format!("Unsupported key encryption algorithm '{alg}'."),
                            Some(ENCRYPTION_PATH.to_owned()),
                        ));
                    }
                }
            } else if sub.local_name() == "DigestMethod"
                && (sub.namespace_uri() == XMLDSIG_NS || sub.namespace_uri() == XMLENC_NS)
                && let Some(alg) = sub.attribute("Algorithm", "")
            {
                if is_legacy_or_weak_uri(alg) {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_ENCRYPTION_LEGACY_DRM_REJECTED",
                        format!("Legacy encryption digest algorithm '{alg}' is rejected."),
                        Some(ENCRYPTION_PATH.to_owned()),
                    ));
                } else if XmlDigestAlgorithm::from_uri(alg).is_err() {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_ENC_UNSUPPORTED_ALGORITHM",
                        format!("Unsupported encryption digest algorithm '{alg}'."),
                        Some(ENCRYPTION_PATH.to_owned()),
                    ));
                }
            } else if sub.namespace_uri() == XMLENC_NS && sub.local_name() == "CipherReference" {
                cipher_refs.push(sub.attribute("URI", "").unwrap_or("").to_owned());
            }
        }

        if cipher_refs.is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENC_MISSING_CIPHER_REF",
                "EncryptedData is missing required CipherReference/@URI.",
                Some(ENCRYPTION_PATH.to_owned()),
            ));
        } else if cipher_refs.len() > 1 {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENC_DUPLICATE_CIPHER_REF",
                "EncryptedData contains multiple CipherReference elements.",
                Some(ENCRYPTION_PATH.to_owned()),
            ));
        }

        let mut primary_target: Option<String> = None;
        for raw_uri in &cipher_refs {
            if raw_uri.trim().is_empty() {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENC_MISSING_CIPHER_REF",
                    "EncryptedData CipherReference/@URI is empty.",
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
                continue;
            }
            let target_path = match normalize_archive_path(raw_uri, max_path_len) {
                Ok(p) => p,
                Err(e) => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_ENC_INVALID_TARGET",
                        e.message,
                        Some(ENCRYPTION_PATH.to_owned()),
                    ));
                    continue;
                }
            };
            if !seen_targets.insert(target_path.to_ascii_lowercase()) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENC_DUPLICATE_TARGET",
                    format!("Duplicate EncryptedData target '{target_path}'."),
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
            }
            if FORBIDDEN_ENCRYPTED_TARGETS
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&target_path))
            {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENCRYPTION_FORBIDDEN_TARGET",
                    format!("Encryption descriptor targets forbidden OCF entry '{target_path}'."),
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
                continue;
            }
            if primary_target.is_none() {
                primary_target = Some(target_path);
            }
        }

        if direct_methods.is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENC_MISSING_ALGORITHM",
                "EncryptedData is missing direct EncryptionMethod/@Algorithm.",
                Some(ENCRYPTION_PATH.to_owned()),
            ));
            continue;
        }
        if direct_methods.len() > 1 {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENC_DUPLICATE_ALGORITHM",
                "EncryptedData contains multiple direct EncryptionMethod elements.",
                Some(ENCRYPTION_PATH.to_owned()),
            ));
        }

        for alg in &direct_methods {
            if alg.is_empty() {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENC_MISSING_ALGORITHM",
                    "EncryptedData EncryptionMethod/@Algorithm is empty.",
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
            } else if is_legacy_or_weak_uri(alg) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENCRYPTION_LEGACY_DRM_REJECTED",
                    format!(
                        "Legacy or weak encryption/DRM algorithm '{alg}' is rejected fail-closed."
                    ),
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
            } else if alg == IDPF_ALGORITHM_URI || alg == ADOBE_ALGORITHM_URI {
                if let Some(target_uri) = primary_target.as_deref() {
                    let media = media_by_path
                        .get(&target_uri.to_ascii_lowercase())
                        .copied()
                        .unwrap_or("");
                    if !media.is_empty()
                        && !FONT_MEDIA_TYPES
                            .iter()
                            .any(|mt| mt.eq_ignore_ascii_case(media))
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_FONT_OBFUSCATION_NON_FONT",
                            "Font obfuscation algorithm URI may only be applied to font resources.",
                            Some(ENCRYPTION_PATH.to_owned()),
                        ));
                    }
                }
            } else if alg != AES_128_GCM_URI && alg != AES_256_GCM_URI {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_ENC_UNSUPPORTED_ALGORITHM",
                    format!(
                        "Unsupported content encryption algorithm '{alg}'; only AES-GCM or font obfuscation is permitted."
                    ),
                    Some(ENCRYPTION_PATH.to_owned()),
                ));
            }
        }
    }
}

fn is_supported_key_encryption_uri(alg: &str) -> bool {
    matches!(
        alg,
        RSA_OAEP_11_URI | RSA_OAEP_MGF1P_URI | ECDH_ES_URI | AES_128_KW_URI | AES_256_KW_URI
    )
}

fn validate_signatures_xml(
    package: &mut EpubPackage<'_>,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> usize {
    if !package.entry_exists(SIGNATURES_PATH) {
        return 0;
    }
    let doc = match package.read_xml_document(SIGNATURES_PATH) {
        Ok(d) => d,
        Err(err) => {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIGNATURES_INVALID_XML",
                err.message,
                Some(SIGNATURES_PATH.to_owned()),
            ));
            return 0;
        }
    };
    validate_xml_stylesheet_instructions(
        &doc,
        SIGNATURES_PATH,
        package,
        options.link_policy,
        diagnostics,
    );

    let root = doc.root();
    if root.local_name() != "signatures" || root.namespace_uri() != CONTAINER_NS {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_SIG_INVALID_ROOT",
            "META-INF/signatures.xml root must be <signatures> in the OCF container namespace.",
            Some(SIGNATURES_PATH.to_owned()),
        ));
        return 0;
    }

    let profile = options
        .signature_profile
        .clone()
        .unwrap_or_else(EpubValidator::default_signature_profile);
    let max_sigs = package.limits().max_signatures;
    let max_path_len = package.limits().zip_limits.max_path_length;
    let max_xml_bytes = package.limits().max_xml_bytes;

    let mut sig_count = 0usize;
    let mut verified_count = 0usize;

    for sig in root.child_elements() {
        if sig.namespace_uri() != XMLDSIG_NS || sig.local_name() != "Signature" {
            continue;
        }
        sig_count = sig_count.saturating_add(1);
        if sig_count > max_sigs {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIGNATURES_LIMIT",
                "META-INF/signatures.xml signature count exceeded max_signatures.",
                Some(SIGNATURES_PATH.to_owned()),
            ));
            return verified_count;
        }

        let mut alg_ok = true;
        let mut ref_pairs: Vec<(String, String)> = Vec::new();
        let mut seen_refs: HashSet<String> = HashSet::new();

        for sub in sig.descendants(false) {
            if sub.namespace_uri() != XMLDSIG_NS {
                continue;
            }
            match sub.local_name() {
                "SignatureMethod" => {
                    let alg = sub.attribute("Algorithm", "").unwrap_or("");
                    if is_legacy_or_weak_uri(alg) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIGNATURE_LEGACY_ALGORITHM",
                            format!("Legacy XMLDSig signature algorithm '{alg}' is rejected."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    } else if !XmlSignatureAlgorithm::from_uri(alg)
                        .is_ok_and(|a| profile.allowed_signature_algorithms.contains(&a))
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_UNSUPPORTED_ALGORITHM",
                            format!("Signature algorithm '{alg}' is not permitted by profile."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    }
                }
                "DigestMethod" => {
                    let alg = sub.attribute("Algorithm", "").unwrap_or("");
                    if is_legacy_or_weak_uri(alg) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIGNATURE_LEGACY_ALGORITHM",
                            format!("Legacy XMLDSig digest algorithm '{alg}' is rejected."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    } else if !XmlDigestAlgorithm::from_uri(alg)
                        .is_ok_and(|a| profile.allowed_digest_algorithms.contains(&a))
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_UNSUPPORTED_ALGORITHM",
                            format!("Digest algorithm '{alg}' is not permitted by profile."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    }
                }
                "CanonicalizationMethod" => {
                    let alg = sub.attribute("Algorithm", "").unwrap_or("");
                    if !c14n_algorithm_from_uri(alg)
                        .is_ok_and(|a| profile.allowed_c14n_algorithms.contains(&a))
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_UNSUPPORTED_ALGORITHM",
                            format!(
                                "Canonicalization algorithm '{alg}' is not permitted by profile."
                            ),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    }
                }
                "Transform" => {
                    if let Some(alg) = sub.attribute("Algorithm", "")
                        && is_legacy_or_weak_uri(alg)
                    {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIGNATURE_LEGACY_ALGORITHM",
                            format!("Legacy XMLDSig transform '{alg}' is rejected."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                    }
                }
                "Reference" => {
                    let raw_uri = sub.attribute("URI", "").unwrap_or("");
                    if raw_uri.is_empty() {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_EMPTY_REFERENCE",
                            "XMLDSig <Reference> is missing a non-empty URI.",
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                        continue;
                    }
                    let norm = match normalize_archive_path(raw_uri, max_path_len) {
                        Ok(p) => p,
                        Err(e) => {
                            diagnostics.push(EpubDiagnostic::new(
                                EpubSeverity::Error,
                                "EPUB_SIG_INVALID_REFERENCE",
                                e.message,
                                Some(SIGNATURES_PATH.to_owned()),
                            ));
                            alg_ok = false;
                            continue;
                        }
                    };
                    if norm.eq_ignore_ascii_case(SIGNATURES_PATH) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_SELF_REFERENCE",
                            "XMLDSig reference must not target META-INF/signatures.xml.",
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                        continue;
                    }
                    if !seen_refs.insert(norm.to_ascii_lowercase()) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_DUPLICATE_REFERENCE",
                            format!("Duplicate XMLDSig reference '{norm}' in signature."),
                            Some(SIGNATURES_PATH.to_owned()),
                        ));
                        alg_ok = false;
                        continue;
                    }
                    if !package.entry_exists(&norm) {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SIG_MISSING_TARGET",
                            format!("XMLDSig reference '{norm}' does not exist in archive."),
                            Some(norm),
                        ));
                        alg_ok = false;
                        continue;
                    }
                    ref_pairs.push((raw_uri.to_owned(), norm));
                }
                _ => {}
            }
        }

        if ref_pairs.is_empty() {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIG_NO_REFERENCES",
                "XMLDSig signature contains zero valid references.",
                Some(SIGNATURES_PATH.to_owned()),
            ));
            continue;
        }
        if !alg_ok {
            continue;
        }

        let Some(trust) = options.signer_trust_policy else {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIG_TRUST_POLICY_MISSING",
                "META-INF/signatures.xml contains a signature, but no signer_trust_policy was configured; failing closed.",
                Some(SIGNATURES_PATH.to_owned()),
            ));
            continue;
        };

        let mut detached = HashMap::new();
        let mut load_ok = true;
        for (raw_uri, norm) in &ref_pairs {
            match package.read_entry_bytes(norm) {
                Ok(bytes) => {
                    let vec = bytes.to_vec();
                    detached.insert(raw_uri.clone(), vec.clone());
                    detached.insert(norm.clone(), vec);
                }
                Err(e) => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_SIGNATURES_READ_ERROR",
                        e.message,
                        Some(norm.clone()),
                    ));
                    load_ok = false;
                    break;
                }
            }
        }
        if !load_ok {
            continue;
        }

        let sig_bytes = match serialize_element_with_namespaces(sig, max_xml_bytes) {
            Ok(b) => b,
            Err(e) => {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_SIGNATURES_INVALID_XML",
                    e,
                    Some(SIGNATURES_PATH.to_owned()),
                ));
                continue;
            }
        };

        if verify_xml_signature(&sig_bytes, &profile, trust, Some(&detached), None).is_ok() {
            verified_count = verified_count.saturating_add(1);
        } else {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIGNATURE_VERIFICATION_FAILED",
                "EPUB detached XMLDSig signature verification failed.",
                Some(SIGNATURES_PATH.to_owned()),
            ));
        }
    }

    if sig_count == 0 {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_SIG_EMPTY_CONTAINER",
            "META-INF/signatures.xml contains zero <ds:Signature> elements.",
            Some(SIGNATURES_PATH.to_owned()),
        ));
    }

    verified_count
}

fn validate_and_sanitize_content(
    package: &mut EpubPackage<'_>,
    manifest_by_id: &HashMap<String, EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    sanitized_svgs: &mut BTreeMap<String, SvgSanitizationReport>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> bool {
    let mut requires_csp = false;
    let max_svg_bytes = package.limits().max_svg_bytes;
    let svg_opts = options.svg_options.unwrap_or(SvgSanitizerOptions {
        max_input_bytes: max_svg_bytes,
        ..SvgSanitizerOptions::default()
    });
    let items: Vec<EpubManifestItem> = manifest_by_id.values().cloned().collect();

    for item in items {
        if is_active_markup(&item.media_type) {
            requires_csp = true;
        }
        if item.resolved_path.is_empty() || !package.entry_exists(&item.resolved_path) {
            continue;
        }
        if item.media_type.eq_ignore_ascii_case("image/svg+xml") {
            match package.read_entry_bytes_bounded(&item.resolved_path, max_svg_bytes) {
                Ok(raw) => {
                    if options.sanitize_embedded_svg {
                        sanitize_and_record_svg(
                            raw.as_slice(),
                            &item.resolved_path,
                            svg_opts,
                            sanitized_svgs,
                            diagnostics,
                        );
                    }
                    validate_entry_xml_stylesheet_instructions(
                        package,
                        &item.resolved_path,
                        options.link_policy,
                        diagnostics,
                    );
                }
                Err(err) => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_SVG_READ_ERROR",
                        err.message,
                        Some(item.resolved_path.clone()),
                    ));
                }
            }
        } else if item
            .media_type
            .eq_ignore_ascii_case("application/mathml+xml")
        {
            match package.read_xml_document(&item.resolved_path) {
                Ok(doc) => validate_xml_stylesheet_instructions(
                    &doc,
                    &item.resolved_path,
                    package,
                    options.link_policy,
                    diagnostics,
                ),
                Err(err) => diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_MATHML_INVALID_XML",
                    err.message,
                    Some(item.resolved_path.clone()),
                )),
            }
        } else if item
            .media_type
            .eq_ignore_ascii_case("application/xhtml+xml")
        {
            let doc = match package.read_xml_document(&item.resolved_path) {
                Ok(d) => d,
                Err(err) => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_XHTML_INVALID_XML",
                        err.message,
                        Some(item.resolved_path.clone()),
                    ));
                    continue;
                }
            };
            if !item.has_property("nav") {
                validate_xml_stylesheet_instructions(
                    &doc,
                    &item.resolved_path,
                    package,
                    options.link_policy,
                    diagnostics,
                );
            }
            if options.sanitize_embedded_svg {
                let mut inline_idx = 0usize;
                for el in doc.root().descendants(true) {
                    if el.local_name() == "svg" && el.namespace_uri() == SVG_NS {
                        inline_idx = inline_idx.saturating_add(1);
                        let key = format!("{}#svg{inline_idx}", item.resolved_path);
                        match serialize_element_with_namespaces(el, max_svg_bytes) {
                            Ok(inline_bytes) => {
                                sanitize_and_record_svg(
                                    &inline_bytes,
                                    &key,
                                    svg_opts,
                                    sanitized_svgs,
                                    diagnostics,
                                );
                            }
                            Err(msg) => {
                                diagnostics.push(EpubDiagnostic::new(
                                    EpubSeverity::Error,
                                    "EPUB_SVG_LIMIT",
                                    msg,
                                    Some(key),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    requires_csp
}

fn sanitize_and_record_svg(
    raw_svg: &[u8],
    key: &str,
    svg_opts: SvgSanitizerOptions,
    sanitized_svgs: &mut BTreeMap<String, SvgSanitizationReport>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    match sanitize_svg(raw_svg, svg_opts) {
        Ok((_clean, report)) => {
            if report.removed_elements > 0
                || report.removed_attributes > 0
                || report.blocked_uris > 0
                || report.removed_css_declarations > 0
            {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Warning,
                    "EPUB_SVG_UNSAFE_CONTENT_STRIPPED",
                    format!(
                        "SVG sanitization stripped unsafe constructs (elements={}, attrs={}, uris={}, css={}).",
                        report.removed_elements,
                        report.removed_attributes,
                        report.blocked_uris,
                        report.removed_css_declarations
                    ),
                    Some(key.to_owned()),
                ));
            }
            sanitized_svgs.insert(key.to_owned(), report);
        }
        Err(err) => {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SVG_INVALID",
                err.to_string(),
                Some(key.to_owned()),
            ));
        }
    }
}

fn serialize_element_with_namespaces(
    el: XmlElementView<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: 128,
        ..Utf8XmlWriterOptions::default()
    });
    el.write_to(&mut writer).map_err(|e| e.to_string())?;
    let buf = writer.finish().map_err(|e| e.to_string())?;
    if buf.len() > max_bytes {
        return Err(format!(
            "Serialized element exceeds maximum allowed byte cap ({max_bytes})."
        ));
    }
    Ok(buf.to_vec())
}

fn validate_entry_xml_stylesheet_instructions(
    package: &mut EpubPackage<'_>,
    entry_path: &str,
    link_policy: Option<&AllowlistedLinkPolicy>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    if entry_path.is_empty() || !package.entry_exists(entry_path) {
        return;
    }
    if let Ok(doc) = package.read_xml_document(entry_path) {
        validate_xml_stylesheet_instructions(&doc, entry_path, package, link_policy, diagnostics);
    }
}

fn validate_xml_stylesheet_instructions(
    doc: &XmlDocument,
    source_path: &str,
    package: &EpubPackage<'_>,
    link_policy: Option<&AllowlistedLinkPolicy>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    let base_dir = archive_dir(source_path);
    for node in doc.document_nodes() {
        if node.kind() == XmlDomNodeKind::ProcessingInstruction {
            inspect_stylesheet_pi(
                node,
                base_dir,
                source_path,
                package,
                link_policy,
                diagnostics,
            );
        }
    }
    for el in doc.root().descendants(true) {
        for child in el.child_nodes() {
            if child.kind() == XmlDomNodeKind::ProcessingInstruction {
                inspect_stylesheet_pi(
                    child,
                    base_dir,
                    source_path,
                    package,
                    link_policy,
                    diagnostics,
                );
            }
        }
    }
}

fn inspect_stylesheet_pi(
    node: XmlNodeView<'_>,
    base_dir: &str,
    source_path: &str,
    package: &EpubPackage<'_>,
    link_policy: Option<&AllowlistedLinkPolicy>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    if !node.pi_target().eq_ignore_ascii_case("xml-stylesheet") {
        return;
    }
    let Some((type_attr, href_attr)) = parse_stylesheet_pi_pseudo_attrs(node.text()) else {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_PROHIBITED_XML_STYLESHEET",
            "Malformed or incomplete '<?xml-stylesheet?>' processing instruction is rejected fail-closed.",
            Some(source_path.to_owned()),
        ));
        return;
    };
    if href_attr.trim().is_empty() {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_PROHIBITED_XML_STYLESHEET",
            "Empty href in '<?xml-stylesheet?>' processing instruction is rejected.",
            Some(source_path.to_owned()),
        ));
        return;
    }

    let prohibited = match type_attr.as_deref() {
        Some(t) => {
            let media = t.split(';').next().unwrap_or(t).trim();
            !media.eq_ignore_ascii_case("text/css")
        }
        None => {
            let path_only = href_attr
                .trim()
                .split(['?', '#'])
                .next()
                .unwrap_or(&href_attr);
            let lower = path_only.to_ascii_lowercase();
            lower.ends_with(".xsl")
                || lower.ends_with(".xslt")
                || lower.ends_with(".xml")
                || lower.ends_with("+xml")
        }
    };
    if prohibited {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_PROHIBITED_XML_STYLESHEET",
            "Prohibited non-CSS '<?xml-stylesheet?>' processing instruction is rejected fail-closed.",
            Some(source_path.to_owned()),
        ));
    }

    check_link_reference(
        package,
        "xml-stylesheet href",
        &href_attr,
        base_dir,
        false,
        link_policy,
        source_path,
        diagnostics,
    );
}

fn parse_stylesheet_pi_pseudo_attrs(data: &str) -> Option<(Option<String>, String)> {
    let bytes = data.as_bytes();
    let mut i = 0usize;
    let mut seen_mask = 0u8;
    let mut first = true;
    let mut type_val = None;
    let mut href_val = None;

    while i < bytes.len() {
        let ws_start = i;
        while bytes
            .get(i)
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            i = i.saturating_add(1);
        }
        if i >= bytes.len() {
            break;
        }
        if !first && i == ws_start {
            return None;
        }
        first = false;

        let name_start = i;
        while bytes.get(i).is_some_and(u8::is_ascii_lowercase) {
            i = i.saturating_add(1);
        }
        let name = data.get(name_start..i)?;
        let bit: u8 = match name {
            "href" => 1,
            "type" => 2,
            "title" => 4,
            "media" => 8,
            "charset" => 16,
            "alternate" => 32,
            _ => return None,
        };
        if (seen_mask & bit) != 0 {
            return None;
        }
        seen_mask |= bit;

        while bytes
            .get(i)
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            i = i.saturating_add(1);
        }
        if bytes.get(i) != Some(&b'=') {
            return None;
        }
        i = i.saturating_add(1);
        while bytes
            .get(i)
            .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            i = i.saturating_add(1);
        }
        let quote = match bytes.get(i).copied() {
            Some(q @ (b'"' | b'\'')) => q,
            _ => return None,
        };
        i = i.saturating_add(1);
        let val_start = i;
        while bytes.get(i).is_some_and(|&b| b != quote) {
            i = i.saturating_add(1);
        }
        if bytes.get(i) != Some(&quote) {
            return None;
        }
        let raw_val = data.get(val_start..i)?;
        i = i.saturating_add(1);
        let unescaped = unescape_pi_pseudo_attr(raw_val)?;
        if bit == 1 {
            href_val = Some(unescaped);
        } else if bit == 2 {
            type_val = Some(unescaped);
        }
    }

    href_val.map(|h| (type_val, h))
}

fn unescape_pi_pseudo_attr(raw: &str) -> Option<String> {
    if raw.contains('<') {
        return None;
    }
    if !raw.contains('&') {
        return Some(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(rest.get(..amp)?);
        let after_amp = rest.get(amp + 1..)?;
        let semi = after_amp.find(';')?;
        if semi == 0 {
            return None;
        }
        let ent = after_amp.get(..semi)?;
        rest = after_amp.get(semi + 1..)?;
        if let Some(num) = ent.strip_prefix('#') {
            let cp = if let Some(hex) = num.strip_prefix('x') {
                if hex.is_empty() {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()?
            } else {
                if num.is_empty() {
                    return None;
                }
                num.parse::<u32>().ok()?
            };
            let valid = matches!(cp, 0x9 | 0xA | 0xD | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF);
            if !valid {
                return None;
            }
            out.push(char::from_u32(cp)?);
        } else {
            match ent {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                _ => return None,
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn check_link_reference(
    package: &EpubPackage<'_>,
    label: &str,
    href: &str,
    base_dir: &str,
    allow_fragment_only: bool,
    link_policy: Option<&AllowlistedLinkPolicy>,
    entry_path: &str,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.starts_with('#') {
        if !allow_fragment_only {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_LINK_INVALID_FRAGMENT",
                format!("{label} must reference a package entry path, not a bare fragment."),
                Some(entry_path.to_owned()),
            ));
        }
        return;
    }
    if looks_like_external_uri(trimmed) {
        check_external_uri(label, trimmed, link_policy, entry_path, diagnostics);
        return;
    }
    match resolve_relative_entry_path(
        base_dir,
        trimmed,
        package.limits().zip_limits.max_path_length,
        true,
    ) {
        Ok(resolved) => {
            if !package.entry_exists(&resolved) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_LINK_TARGET_MISSING",
                    format!("{label} target '{resolved}' does not exist in archive."),
                    Some(entry_path.to_owned()),
                ));
            }
        }
        Err(err) => diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_LINK_INVALID_PATH",
            err.message,
            Some(entry_path.to_owned()),
        )),
    }
}

fn check_external_uri(
    label: &str,
    href: &str,
    link_policy: Option<&AllowlistedLinkPolicy>,
    entry_path: &str,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    let normalized_for_check = if href.starts_with("//") {
        format!("https:{href}")
    } else {
        href.to_owned()
    };
    let allowed = match link_policy {
        Some(p) => p.check_link(&normalized_for_check, None).is_ok(),
        None => AllowlistedLinkPolicy::default()
            .check_link(&normalized_for_check, None)
            .is_ok(),
    };
    if !allowed {
        diagnostics.push(EpubDiagnostic::new(
            EpubSeverity::Error,
            "EPUB_EXTERNAL_LINK_BLOCKED",
            format!("External {label} target blocked by SSRF policy."),
            Some(entry_path.to_owned()),
        ));
    }
}

fn build_accessibility_report(
    opf: &EpubPackageDocument,
    has_nav_toc: bool,
    has_nav_title: bool,
    require_certification: bool,
) -> EpubAccessibilityReport {
    let mut languages = Vec::new();
    let mut access_modes = Vec::new();
    let mut features = Vec::new();
    let mut hazards = Vec::new();
    let mut summary = None;
    let mut sufficient = Vec::new();
    let mut conforms_to = Vec::new();
    let mut certified_by = Vec::new();
    let mut credentials = Vec::new();

    for p in &opf.metadata {
        if p.name == "dc:language" && !p.value.is_empty() {
            languages.push(p.value.clone());
        }
        match p.property.as_deref() {
            Some("schema:accessMode") if !p.value.is_empty() => access_modes.push(p.value.clone()),
            Some("schema:accessibilityFeature") if !p.value.is_empty() => {
                features.push(p.value.clone())
            }
            Some("schema:accessibilityHazard") if !p.value.is_empty() => {
                hazards.push(p.value.clone())
            }
            Some("schema:accessibilitySummary") if summary.is_none() && !p.value.is_empty() => {
                summary = Some(p.value.clone())
            }
            Some("schema:accessModeSufficient") if !p.value.is_empty() => {
                sufficient.push(p.value.clone())
            }
            Some("dcterms:conformsTo") if !p.value.is_empty() => conforms_to.push(p.value.clone()),
            Some("a11y:certifiedBy") if !p.value.is_empty() => certified_by.push(p.value.clone()),
            Some("a11y:certifierCredential") if !p.value.is_empty() => {
                credentials.push(p.value.clone())
            }
            _ => {}
        }
    }

    let mut missing = Vec::new();
    let mut warnings = Vec::new();
    let has_lang = !languages.is_empty();
    let has_title = opf.title.as_deref().is_some_and(|t| !t.is_empty());

    if !has_lang {
        missing.push("Missing dc:language metadata.".to_owned());
    }
    if !has_title {
        missing.push("Missing dc:title metadata.".to_owned());
    }
    if !has_nav_toc {
        missing.push("Missing Navigation Document toc.".to_owned());
    }
    if !has_nav_title {
        missing.push("Navigation Document is missing a non-empty <title> element.".to_owned());
    }
    if access_modes.is_empty() {
        missing.push("Missing schema:accessMode metadata.".to_owned());
    }
    if features.is_empty() {
        missing.push("Missing schema:accessibilityFeature metadata.".to_owned());
    }
    if hazards.is_empty() {
        missing.push("Missing schema:accessibilityHazard metadata.".to_owned());
    }
    if summary.is_none() {
        missing.push("Missing schema:accessibilitySummary metadata.".to_owned());
    }
    if certified_by.is_empty() {
        if require_certification {
            missing.push("Missing a11y:certifiedBy certification metadata.".to_owned());
        } else {
            warnings.push(
                "No a11y:certifiedBy metadata declared (recommended for EU EAA compliance)."
                    .to_owned(),
            );
        }
    }
    if sufficient.is_empty() {
        warnings.push("Missing schema:accessModeSufficient metadata.".to_owned());
    }
    if conforms_to.is_empty() {
        warnings.push("No dcterms:conformsTo conformance claim declared.".to_owned());
    }

    EpubAccessibilityReport {
        is_conformant: missing.is_empty(),
        has_language: has_lang,
        languages,
        has_title,
        title: opf.title.clone(),
        has_navigation_document: has_nav_toc,
        has_nav_title,
        access_modes,
        accessibility_features: features,
        accessibility_hazards: hazards,
        accessibility_summary: summary,
        access_modes_sufficient: sufficient,
        conforms_to,
        certified_by,
        certifier_credentials: credentials,
        missing_requirements: missing,
        warnings,
    }
}

fn is_active_markup(media_type: &str) -> bool {
    media_type.eq_ignore_ascii_case("application/xhtml+xml")
        || media_type.eq_ignore_ascii_case("image/svg+xml")
        || media_type.eq_ignore_ascii_case("application/mathml+xml")
}

fn is_legacy_or_weak_uri(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.contains("sha1")
        || lower.contains("md5")
        || lower.contains("tripledes")
        || lower.contains("3des")
        || lower.contains("cbc")
        || lower.contains("rsa-1_5")
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_valid_modified_timestamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 20 {
        return false;
    }
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
        || b.get(19) != Some(&b'Z')
    {
        return false;
    }
    let Some(year) = value.get(..4).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(month) = value.get(5..7).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(day) = value.get(8..10).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(hour) = value.get(11..13).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(minute) = value.get(14..16).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(second) = value.get(17..19).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    year >= 1
        && (1..=12).contains(&month)
        && day >= 1
        && day <= days_in_month(year, month)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

#[derive(Debug, Clone, Copy)]
struct SmilClockValue {
    scaled: u128,
    scale: u32,
}

impl SmilClockValue {
    fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 128 || raw.trim() != raw {
            return None;
        }
        if let Some(first_colon) = raw.find(':') {
            let after_first = raw.get(first_colon + 1..)?;
            if let Some(second_colon) = after_first.find(':') {
                let h_part = raw.get(..first_colon)?;
                let m_part = after_first.get(..second_colon)?;
                let s_part = after_first.get(second_colon + 1..)?;
                if h_part.is_empty()
                    || !h_part.bytes().all(|b| b.is_ascii_digit())
                    || m_part.len() != 2
                    || !m_part.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                let h: u128 = h_part.parse().ok()?;
                let m: u128 = m_part.parse().ok()?;
                if m >= 60 {
                    return None;
                }
                let (sec, frac) = parse_clock_seconds(s_part)?;
                let total_whole = h
                    .checked_mul(3600)?
                    .checked_add(m.checked_mul(60)?)?
                    .checked_add(u128::from(sec))?;
                return Self::from_whole_and_frac(total_whole, frac, 1, 0);
            }
            let m_part = raw.get(..first_colon)?;
            if m_part.len() != 2 || !m_part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let m: u128 = m_part.parse().ok()?;
            if m >= 60 {
                return None;
            }
            let (sec, frac) = parse_clock_seconds(after_first)?;
            let total_whole = m.checked_mul(60)?.checked_add(u128::from(sec))?;
            return Self::from_whole_and_frac(total_whole, frac, 1, 0);
        }

        let (num_part, multiplier, extra_scale) = if let Some(r) = raw.strip_suffix("min") {
            (r, 60u128, 0u32)
        } else if let Some(r) = raw.strip_suffix("ms") {
            (r, 1u128, 3u32)
        } else if let Some(r) = raw.strip_suffix('h') {
            (r, 3600u128, 0u32)
        } else {
            let r = raw.strip_suffix('s')?;
            (r, 1u128, 0u32)
        };
        if num_part.is_empty() {
            return None;
        }
        let (int_part, frac_part) = match num_part.split_once('.') {
            Some((a, b)) => {
                if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
                    return None;
                }
                (a, b)
            }
            None => (num_part, ""),
        };
        if int_part.is_empty() || !int_part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let whole: u128 = int_part.parse().ok()?;
        Self::from_whole_and_frac(whole, frac_part, multiplier, extra_scale)
    }

    fn from_whole_and_frac(
        whole: u128,
        frac: &str,
        multiplier: u128,
        extra_scale: u32,
    ) -> Option<Self> {
        let mut scaled = whole;
        let mut scale = extra_scale;
        let trimmed_frac = frac.trim_end_matches('0');
        if !trimmed_frac.is_empty() {
            let flen = u32::try_from(trimmed_frac.len()).ok()?;
            let pow = 10u128.checked_pow(flen)?;
            let frac_val: u128 = trimmed_frac.parse().ok()?;
            scaled = scaled.checked_mul(pow)?.checked_add(frac_val)?;
            scale = scale.checked_add(flen)?;
        }
        scaled = scaled.checked_mul(multiplier)?;
        Some(Self { scaled, scale })
    }

    fn cmp_exact(self, other: Self) -> std::cmp::Ordering {
        let target = self.scale.max(other.scale);
        let a = 10u128
            .checked_pow(target.saturating_sub(self.scale))
            .and_then(|f| self.scaled.checked_mul(f));
        let b = 10u128
            .checked_pow(target.saturating_sub(other.scale))
            .and_then(|f| other.scaled.checked_mul(f));
        match (a, b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => self.scaled.cmp(&other.scaled),
        }
    }
}

fn parse_clock_seconds(sec_part: &str) -> Option<(u32, &str)> {
    if sec_part.len() < 2 {
        return None;
    }
    let whole_str = sec_part.get(..2)?;
    if !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let sec: u32 = whole_str.parse().ok()?;
    if sec >= 60 {
        return None;
    }
    if sec_part.len() == 2 {
        return Some((sec, ""));
    }
    if sec_part.as_bytes().get(2) != Some(&b'.') || sec_part.len() == 3 {
        return None;
    }
    let frac = sec_part.get(3..)?;
    if !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((sec, frac))
}
