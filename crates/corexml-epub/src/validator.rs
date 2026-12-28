//! EPUB 3.3 structural, security, SMIL, SVG, XMLDSig, and Accessibility 1.1 / EU EAA validator.

use std::collections::{BTreeMap, HashMap, HashSet};

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    XmlDigestAlgorithm, XmlSignatureAlgorithm, XmlSignatureProfile, verify_xml_signature,
};
use corexml_dom::XmlIdAttributeRule;
use corexml_linking::{AllowlistedLinkPolicy, ExternalLinkPolicy};
use corexml_svg_sanitizer::{SvgSanitizationReport, SvgSanitizerOptions, sanitize_svg};

use crate::error::{EpubDiagnostic, EpubSeverity};
use crate::font_deobfuscator::{ADOBE_ALGORITHM_URI, IDPF_ALGORITHM_URI};
use crate::models::{
    ENCRYPTION_PATH, EPUB_OPS_NS, EpubAccessibilityReport, EpubManifestItem, EpubPackageDocument,
    EpubValidationOptions, EpubValidationResult, SIGNATURES_PATH, SMIL_NS, XHTML_NS, XMLDSIG_NS,
    XMLENC_NS,
};
use crate::package::{EpubPackage, archive_dir, resolve_relative_entry_path};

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
        let (manifest_by_id, nav_item) = validate_opf(package, &opf_snapshot, &mut diagnostics);

        let (has_valid_nav_toc, has_nav_title) =
            validate_nav_document(package, nav_item.as_ref(), options, &mut diagnostics);

        validate_media_overlays(package, &manifest_by_id, options, &mut diagnostics);
        validate_encryption_xml(package, &manifest_by_id, &mut diagnostics);
        let verified_signatures =
            validate_signatures_xml(package, &manifest_by_id, options, &mut diagnostics);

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

    // Check dcterms:modified timestamp format (YYYY-MM-DDThh:mm:ssZ).
    let mut modified_count = 0usize;
    for prop in &opf.metadata {
        if prop.property.as_deref() == Some("dcterms:modified") {
            modified_count = modified_count.saturating_add(1);
            if !is_valid_modified_timestamp(&prop.value) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_OPF_INVALID_MODIFIED",
                    "dcterms:modified must match YYYY-MM-DDThh:mm:ssZ.",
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
    let mut nav_item: Option<EpubManifestItem> = None;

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
        if !item.resolved_path.is_empty() {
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
        if item.has_property("nav") && nav_item.is_none() {
            nav_item = Some(item.clone());
        }
        by_id.insert(item.id.clone(), item.clone());
    }

    // Fallback chain cycle and depth validation.
    let max_depth = package.limits().max_fallback_depth;
    for item in by_id.values() {
        let mut visited = HashSet::new();
        visited.insert(item.id.as_str());
        let mut cur_fb = item.fallback_id.as_deref();
        let mut depth = 0usize;
        while let Some(fb_id) = cur_fb {
            depth = depth.saturating_add(1);
            if depth > max_depth {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_FALLBACK_DEPTH",
                    format!(
                        "Fallback chain from '{}' exceeded max_fallback_depth.",
                        item.id
                    ),
                    Some(opf.path.clone()),
                ));
                break;
            }
            if !visited.insert(fb_id) {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_FALLBACK_CYCLE",
                    format!(
                        "Cycle detected in fallback chain starting at '{}'.",
                        item.id
                    ),
                    Some(opf.path.clone()),
                ));
                break;
            }
            let Some(next) = by_id.get(fb_id) else {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_FALLBACK_MISSING",
                    format!("Fallback target '{fb_id}' was not found in manifest."),
                    Some(opf.path.clone()),
                ));
                break;
            };
            cur_fb = next.fallback_id.as_deref();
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
    for s in &opf.spine {
        if !by_id.contains_key(&s.id_ref) {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SPINE_MISSING_REF",
                format!(
                    "Spine idref '{}' does not match any manifest item.",
                    s.id_ref
                ),
                Some(opf.path.clone()),
            ));
        }
    }

    (by_id, nav_item)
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

    let nav_dir = archive_dir(&nav.resolved_path);
    let max_nav_items = package.limits().max_nav_items;
    let mut has_title = false;
    let mut has_toc = false;
    let mut links_seen = 0usize;

    for el in doc.root().descendants(true) {
        if el.namespace_uri() == XHTML_NS
            && el.local_name() == "title"
            && !el.inner_text().as_str().trim().is_empty()
        {
            has_title = true;
        }
        if el.namespace_uri() == XHTML_NS && el.local_name() == "nav" {
            let epub_type = el.attribute("type", EPUB_OPS_NS).unwrap_or("");
            if epub_type.split_whitespace().any(|t| t == "toc") {
                if el.first_child_element("ol", XHTML_NS).is_some() {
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
        if el.namespace_uri() == XHTML_NS
            && el.local_name() == "a"
            && let Some(href) = el.attribute("href", "")
        {
            links_seen = links_seen.saturating_add(1);
            if links_seen > max_nav_items {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_NAV_LIMIT",
                    "Navigation document link count exceeded max_nav_items.",
                    Some(nav.resolved_path.clone()),
                ));
                break;
            }
            if !href.starts_with('#') {
                check_link_reference(
                    package,
                    "nav link",
                    href,
                    nav_dir,
                    options.link_policy,
                    &nav.resolved_path,
                    diagnostics,
                );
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
                    options.link_policy,
                    &item.resolved_path,
                    diagnostics,
                );
            }
            if el.namespace_uri() == SMIL_NS
                && (el.local_name() == "text" || el.local_name() == "audio")
            {
                if el.local_name() == "audio" {
                    let begin = el.attribute("clipBegin", "").and_then(parse_smil_clock_ms);
                    let end = el.attribute("clipEnd", "").and_then(parse_smil_clock_ms);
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
                        && e <= b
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

    let media_by_path: HashMap<&str, &str> = manifest_by_id
        .values()
        .map(|i| (i.resolved_path.as_str(), i.media_type.as_str()))
        .collect();
    let max_entries = package.limits().max_encrypted_data_entries;
    let mut seen = 0usize;

    for el in doc.root().descendants(false) {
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
        let alg = el
            .first_child_element("EncryptionMethod", XMLENC_NS)
            .and_then(|m| m.attribute("Algorithm", ""))
            .unwrap_or("");
        let target_uri = el
            .first_child_element("CipherData", XMLENC_NS)
            .and_then(|cd| cd.first_child_element("CipherReference", XMLENC_NS))
            .and_then(|cr| cr.attribute("URI", ""))
            .unwrap_or("");

        if FORBIDDEN_ENCRYPTED_TARGETS
            .iter()
            .any(|t| t.eq_ignore_ascii_case(target_uri))
        {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENCRYPTION_FORBIDDEN_TARGET",
                format!("Encryption descriptor targets forbidden OCF entry '{target_uri}'."),
                Some(ENCRYPTION_PATH.to_owned()),
            ));
        }

        if is_legacy_or_weak_uri(alg) {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_ENCRYPTION_LEGACY_DRM_REJECTED",
                format!("Legacy or weak encryption/DRM algorithm '{alg}' is rejected fail-closed."),
                Some(ENCRYPTION_PATH.to_owned()),
            ));
        } else if alg == IDPF_ALGORITHM_URI || alg == ADOBE_ALGORITHM_URI {
            let media = media_by_path.get(target_uri).copied().unwrap_or("");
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
    }
}

fn validate_signatures_xml(
    package: &mut EpubPackage<'_>,
    manifest_by_id: &HashMap<String, EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> usize {
    if !package.entry_exists(SIGNATURES_PATH) {
        return 0;
    }
    let sig_bytes = match package.read_entry_bytes(SIGNATURES_PATH) {
        Ok(b) => b,
        Err(err) => {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIGNATURES_READ_ERROR",
                err.message,
                Some(SIGNATURES_PATH.to_owned()),
            ));
            return 0;
        }
    };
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

    let mut sig_count = 0usize;
    for el in doc.root().descendants(false) {
        if el.namespace_uri() == XMLDSIG_NS && el.local_name() == "Signature" {
            sig_count = sig_count.saturating_add(1);
            if sig_count > package.limits().max_signatures {
                diagnostics.push(EpubDiagnostic::new(
                    EpubSeverity::Error,
                    "EPUB_SIGNATURES_LIMIT",
                    "META-INF/signatures.xml signature count exceeded max_signatures.",
                    Some(SIGNATURES_PATH.to_owned()),
                ));
                return 0;
            }
        }
        if let Some(alg) = el.attribute("Algorithm", "")
            && is_legacy_or_weak_uri(alg)
        {
            diagnostics.push(EpubDiagnostic::new(
                EpubSeverity::Error,
                "EPUB_SIGNATURE_LEGACY_ALGORITHM",
                format!("Legacy or weak XMLDSig algorithm '{alg}' is rejected fail-closed."),
                Some(SIGNATURES_PATH.to_owned()),
            ));
        }
    }

    let Some(trust) = options.signer_trust_policy else {
        return 0;
    };
    let profile = options
        .signature_profile
        .clone()
        .unwrap_or_else(EpubValidator::strict_classical_signature_profile);

    // Preload manifest entries as detached resources map for verification.
    let mut detached = HashMap::new();
    for item in manifest_by_id.values() {
        if !item.resolved_path.is_empty()
            && let Ok(bytes) = package.read_entry_bytes(&item.resolved_path)
        {
            detached.insert(item.resolved_path.clone(), bytes.to_vec());
        }
    }
    if let Ok(ver) =
        verify_xml_signature(sig_bytes.as_slice(), &profile, trust, Some(&detached), None)
    {
        return ver.references.len().max(1);
    }
    diagnostics.push(EpubDiagnostic::new(
        EpubSeverity::Error,
        "EPUB_SIGNATURE_VERIFICATION_FAILED",
        "EPUB detached XMLDSig signature verification failed.",
        Some(SIGNATURES_PATH.to_owned()),
    ));
    0
}

fn validate_and_sanitize_content(
    package: &mut EpubPackage<'_>,
    manifest_by_id: &HashMap<String, EpubManifestItem>,
    options: &EpubValidationOptions<'_>,
    sanitized_svgs: &mut BTreeMap<String, SvgSanitizationReport>,
    diagnostics: &mut Vec<EpubDiagnostic>,
) -> bool {
    let mut requires_csp = false;
    let svg_opts = options.svg_options.unwrap_or(SvgSanitizerOptions {
        max_input_bytes: package.limits().max_svg_bytes,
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
        if options.sanitize_embedded_svg && item.media_type.eq_ignore_ascii_case("image/svg+xml") {
            match package.read_entry_bytes(&item.resolved_path) {
                Ok(raw) => match sanitize_svg(raw.as_slice(), svg_opts) {
                    Ok((_clean, report)) => {
                        sanitized_svgs.insert(item.resolved_path.clone(), report);
                    }
                    Err(err) => {
                        diagnostics.push(EpubDiagnostic::new(
                            EpubSeverity::Error,
                            "EPUB_SVG_INVALID",
                            err.to_string(),
                            Some(item.resolved_path.clone()),
                        ));
                    }
                },
                Err(err) => {
                    diagnostics.push(EpubDiagnostic::new(
                        EpubSeverity::Error,
                        "EPUB_SVG_READ_ERROR",
                        err.message,
                        Some(item.resolved_path.clone()),
                    ));
                }
            }
        } else if options.sanitize_embedded_svg
            && item
                .media_type
                .eq_ignore_ascii_case("application/xhtml+xml")
            && let Ok(doc) = package.read_xml_document(&item.resolved_path)
        {
            for el in doc.root().descendants(false) {
                if el.local_name() == "svg" && el.namespace_uri() == "http://www.w3.org/2000/svg" {
                    let raw_svg = el.raw_utf8_slice();
                    match sanitize_svg(raw_svg, svg_opts) {
                        Ok((_clean, report)) => {
                            sanitized_svgs.insert(item.resolved_path.clone(), report);
                        }
                        Err(err) => {
                            diagnostics.push(EpubDiagnostic::new(
                                EpubSeverity::Error,
                                "EPUB_EMBEDDED_SVG_INVALID",
                                err.to_string(),
                                Some(item.resolved_path.clone()),
                            ));
                        }
                    }
                }
            }
        }
    }
    requires_csp
}

fn check_link_reference(
    package: &EpubPackage<'_>,
    label: &str,
    href: &str,
    base_dir: &str,
    link_policy: Option<&AllowlistedLinkPolicy>,
    entry_path: &str,
    diagnostics: &mut Vec<EpubDiagnostic>,
) {
    if href.contains("://") {
        let allowed = match link_policy {
            Some(p) => p.check_link(href, None).is_ok(),
            None => AllowlistedLinkPolicy::default()
                .check_link(href, None)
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
        return;
    }
    match resolve_relative_entry_path(base_dir, href) {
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
        warnings.push("Missing schema:accessibilitySummary metadata.".to_owned());
    }
    if sufficient.is_empty() {
        warnings.push("Missing schema:accessModeSufficient metadata.".to_owned());
    }
    if require_certification && certified_by.is_empty() {
        missing.push("Missing a11y:certifiedBy certification metadata.".to_owned());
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

fn is_valid_modified_timestamp(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 20 {
        return false;
    }
    b.get(4) == Some(&b'-')
        && b.get(7) == Some(&b'-')
        && b.get(10) == Some(&b'T')
        && b.get(13) == Some(&b':')
        && b.get(16) == Some(&b':')
        && b.get(19) == Some(&b'Z')
        && value
            .get(..4)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|y| y >= 1)
        && value
            .get(5..7)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|m| (1..=12).contains(&m))
        && value
            .get(8..10)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|d| (1..=31).contains(&d))
        && value
            .get(11..13)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|h| h <= 23)
        && value
            .get(14..16)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|m| m <= 59)
        && value
            .get(17..19)
            .and_then(|s| s.parse::<u32>().ok())
            .is_some_and(|s| s <= 59)
}

fn parse_smil_clock_ms(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_suffix("ms") {
        let val: f64 = rest.parse().ok()?;
        return (val.is_finite() && val >= 0.0).then_some(val as u64);
    }
    if let Some(rest) = s.strip_suffix('s') {
        let val: f64 = rest.parse().ok()?;
        return (val.is_finite() && val >= 0.0).then_some((val * 1000.0) as u64);
    }
    let parts: Vec<&str> = s.split(':').collect();
    match parts.as_slice() {
        [mm, ss] => {
            let m: u64 = mm.parse().ok()?;
            let sec: f64 = ss.parse().ok()?;
            (m < 60 && sec.is_finite() && (0.0..60.0).contains(&sec))
                .then_some(m * 60_000 + (sec * 1000.0) as u64)
        }
        [hh, mm, ss] => {
            let h: u64 = hh.parse().ok()?;
            let m: u64 = mm.parse().ok()?;
            let sec: f64 = ss.parse().ok()?;
            (m < 60 && sec.is_finite() && (0.0..60.0).contains(&sec))
                .then_some(h * 3_600_000 + m * 60_000 + (sec * 1000.0) as u64)
        }
        _ => None,
    }
}
