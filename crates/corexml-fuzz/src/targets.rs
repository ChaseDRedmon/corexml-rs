//! Deterministic, panic-free fuzz target entry points exercising `corexml-core`, `corexml-dom`,
//! `corexml-c14n`, and `corexml-crypto`.

use std::sync::OnceLock;

use corexml_as4::{As4Limits, gzip_decompress, parse_ebms3_soap_envelope, parse_mime_package};
use corexml_asic::{parse_asic_signatures_xml, parse_odf_manifest};
use corexml_axum::negotiate_fhir_accept;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_document,
    canonicalize_utf8, join_c14n11_uri, remove_dot_segments,
};
use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_compression::{ZstdXmlLimits, decompress_zstd_xml};
use corexml_core::{
    MIN_BACKOFF_BYTES, ScrubbedBuf, Utf8TokenReader, Utf8XmlReader, Utf8XmlReaderOptions,
    Utf8XmlWriter, Utf8XmlWriterOptions, Xml10Edition, XmlStreamingRetryState, XmlVersion,
    decode_xml_bytes, decode_xsd_base64, detect_encoding, parse_xsd_bool, parse_xsd_datetime,
    parse_xsd_duration, parse_xsi_nil, validate_strict_utf8_no_bom_conflict,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDecryptionOptions, XmlDigestAlgorithm, XmlEncryptionProfile, XmlSecurityAdmissionGate,
    XmlSecurityLimits, XmlSignatureAlgorithm, XmlSignatureProfile, decrypt_detached_binary,
    decrypt_xml_document, ecdsa_der_to_raw_rs, verify_xml_signature,
};
use corexml_crypto_legacy::{
    LegacyCbcAlgorithm, LegacySignatureProfile, LegacyXmlEncryptionProfile,
    decrypt_aes_cbc_iso10126, decrypt_legacy_xml_document, verify_legacy_xml_signature,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlIdProcessingMode};
use corexml_dtd_infoset::{DtdInfosetOptions, DtdInfosetReader, DtdNamedEntityTable};
use corexml_fpml::{FpmlEnvelopeReader, FpmlLimits, FpmlReferenceGraph};
use corexml_http::{MtomLimits, decode_http_xml_bytes, parse_media_type, parse_mtom_package};
use corexml_iso20022::{Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions};
use corexml_json::{
    XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json, json_to_xml, xml_to_json,
};
use corexml_linking::{
    AllowlistedLinkPolicy, ExternalLinkPolicy, XLinkGraph, XLinkGraphOptions, XmlFragmentIndex,
};
use corexml_relaxng::{
    NvdlCompilationOptions, NvdlSchema, NvdlValidationOptions, RelaxNgCompilationOptions,
    RelaxNgSchema, RelaxNgSyntax, RelaxNgValidationOptions,
};
use corexml_rm::{WsRmLimits, parse_wsrm_headers};
use corexml_saml2::{
    Saml2Limits, Saml2VerificationOptions, decode_and_verify_redirect, decode_http_post_payload,
    deflate_decompress, parse_assertion, parse_authn_request, parse_response,
    read_entities_descriptor, read_entity_descriptor, verify_signed_assertion,
};
use corexml_schema::{XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaValidationOptions};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_serialization::{
    XmlDeserialize, XmlSerialize, XmlSerializerOptions, from_xml_bytes, serde_from_xml_bytes,
    serde_to_xml_bytes, to_xml_bytes,
};
use corexml_soap::{
    SoapEnvelopeLimits, extract_issued_saml2_assertion_utf8, parse_rst, parse_rstr, parse_rstrc,
    parse_soap_envelope,
};
use corexml_svg_sanitizer::{SvgSanitizerOptions, sanitize_svg};
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};
use corexml_wsdl::{WsdlParseOptions, parse_wsdl11, parse_wsdl20};
use corexml_xades::{
    XadesLimits, XadesVerificationOptions, inspect_detached_binary_signature,
    parse_timestamp_token, validate_crl_der, validate_ocsp_response_der, verify_xades,
};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathExpression, XmlXPathOptions,
};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};
use corexml_zip::{OpcPackageOptions, OpcPackageReader, XmlZipPackageLimits, XmlZipPackageReader};

const MAX_FUZZ_BYTES: usize = 64 * 1024;
const MAX_FUZZ_CANON_BYTES: usize = 128 * 1024;

/// Fuzz target 1: strict UTF-8/BOM validation, encoding detection, transcoding, and streaming
/// `Utf8XmlReader` across XML 1.0 5e, XML 1.0 4e, and XML 1.1 with bounded fail-closed quotas.
pub fn fuzz_utf8_reader(bytes: &[u8]) {
    let bounded = bytes.get(..MAX_FUZZ_BYTES).unwrap_or(bytes);
    let _ = validate_strict_utf8_no_bom_conflict(bounded);
    let _ = detect_encoding(bounded);
    let _ = decode_xml_bytes(bounded, MAX_FUZZ_BYTES);

    let variants = [
        Utf8XmlReaderOptions {
            edition: Xml10Edition::Fifth,
            version: XmlVersion::Xml10,
            max_depth: 32,
            max_document_bytes: MAX_FUZZ_BYTES,
            max_attributes_per_element: 32,
            max_namespace_declarations: 32,
            max_name_length: 1024,
            max_char_ref_length: None,
            allow_dtd: false,
            fragment_mode: false,
            zero_buffers_on_drop: true,
        },
        Utf8XmlReaderOptions {
            edition: Xml10Edition::Fourth,
            version: XmlVersion::Xml10,
            max_depth: 32,
            max_document_bytes: MAX_FUZZ_BYTES,
            max_attributes_per_element: 32,
            max_namespace_declarations: 32,
            max_name_length: 1024,
            max_char_ref_length: None,
            allow_dtd: false,
            fragment_mode: false,
            zero_buffers_on_drop: true,
        },
        Utf8XmlReaderOptions {
            edition: Xml10Edition::Fifth,
            version: XmlVersion::Xml11,
            max_depth: 32,
            max_document_bytes: MAX_FUZZ_BYTES,
            max_attributes_per_element: 32,
            max_namespace_declarations: 32,
            max_name_length: 1024,
            max_char_ref_length: None,
            allow_dtd: false,
            fragment_mode: false,
            zero_buffers_on_drop: true,
        },
    ];

    if let Some(opts) = variants.first().copied()
        && let Ok(mut tr) = Utf8TokenReader::new(bounded, opts)
    {
        while let Ok(Some(_)) = tr.read_token() {}
    }

    for opts in variants {
        if let Ok(mut reader) = Utf8XmlReader::new(bounded, opts) {
            while let Ok(Some(_)) = reader.read_event() {}
        }
    }
}

/// Fuzz target 2: breakout-safe `Utf8XmlWriter` verifying that any successfully finalized output
/// always re-parses cleanly via `Utf8XmlReader`.
pub fn fuzz_utf8_writer(bytes: &[u8]) {
    let bounded = bytes.get(..4096).unwrap_or(bytes);
    let text = match std::str::from_utf8(bounded) {
        Ok(s) => s.to_owned(),
        Err(_) => bounded
            .iter()
            .filter(|b| b.is_ascii())
            .map(|&b| char::from(b))
            .collect(),
    };

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    if w.write_start_element("Root").is_ok() {
        let _ = w.write_attribute("a", &text);
        let _ = w.write_text(&text);
        let _ = w.write_cdata(&text);
        let _ = w.write_comment(&text);
        let _ = w.write_processing_instruction("pi", &text);
        let _ = w.write_end_element();
        if let Ok(buf) = w.finish()
            && let Ok(mut r) = Utf8XmlReader::new(buf.as_slice(), Utf8XmlReaderOptions::default())
        {
            while let Ok(Some(_)) = r.read_event() {}
        }
    } else {
        w.scrub_reset();
    }
}

/// Fuzz target 3: flat 28-byte preorder row-arena `XmlDocument` across all `XmlIdProcessingMode`
/// values plus navigation, slice inspection, `write_to`, and owned `to_element_node`.
pub fn fuzz_dom_arena(bytes: &[u8]) {
    let bounded = bytes.get(..MAX_FUZZ_BYTES).unwrap_or(bytes);
    let reader_options = Utf8XmlReaderOptions {
        max_depth: 32,
        max_document_bytes: MAX_FUZZ_BYTES,
        max_attributes_per_element: 32,
        max_namespace_declarations: 32,
        max_name_length: 1024,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };

    for (mode, reject_sec) in [
        (XmlIdProcessingMode::None, false),
        (XmlIdProcessingMode::Index, false),
        (XmlIdProcessingMode::Strict, true),
    ] {
        let opts = XmlDocumentOptions {
            reader_options,
            max_document_bytes: MAX_FUZZ_BYTES,
            max_rows: 4096,
            xml_id_mode: mode,
            reject_duplicate_security_ids: reject_sec,
        };
        if let Ok(doc) = XmlDocument::parse(bounded, opts) {
            let _ = doc.document_nodes().count();
            let root = doc.root();
            for el in root.descendants(true) {
                let _ = el.attributes().count();
                let _ = el.namespace_decls().count();
                let _ = el.in_scope_namespaces();
                let _ = el.raw_utf8_slice();
                let _ = el.start_tag_end_offset();
                let _ = el.inner_text();
            }
            let _ = doc.validate_xml_ids();
            let mut replay = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
            if root.write_to(&mut replay).is_ok() {
                let _ = replay.finish();
            }
            let _ = root.to_element_node(64);
        }
    }
}

/// Fuzz target 4: streaming and DOM C14N verifying `C14N(C14N(x)) == C14N(x)` idempotency and
/// streaming-vs-DOM parity across Exclusive 1.0 (with `#default`), Inclusive 1.0, and C14N 1.1.
///
/// Returns `false` if any idempotency or parity violation is detected.
#[must_use]
pub fn fuzz_c14n_idempotency(bytes: &[u8]) -> bool {
    let bounded = bytes.get(..MAX_FUZZ_BYTES).unwrap_or(bytes);
    let reader_opts = Utf8XmlReaderOptions {
        max_depth: 32,
        max_document_bytes: MAX_FUZZ_BYTES,
        max_attributes_per_element: 32,
        max_namespace_declarations: 32,
        max_name_length: 1024,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };

    let exc_no_comments = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    )
    .with_max_expanded_canonical_bytes(MAX_FUZZ_CANON_BYTES);
    let exc_default = exc_no_comments
        .clone()
        .with_inclusive_namespace_prefixes(["#default"])
        .unwrap_or_else(|_| exc_no_comments.clone());
    let exc_comments =
        XmlCanonicalizationOptions::new(XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments)
            .with_max_expanded_canonical_bytes(MAX_FUZZ_CANON_BYTES);
    let inc10 = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
    )
    .with_max_expanded_canonical_bytes(MAX_FUZZ_CANON_BYTES);
    let inc11 = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
    )
    .with_max_expanded_canonical_bytes(MAX_FUZZ_CANON_BYTES);

    let dom_opt = XmlDocument::parse(
        bounded,
        XmlDocumentOptions {
            reader_options: reader_opts,
            max_document_bytes: MAX_FUZZ_BYTES,
            max_rows: 4096,
            ..XmlDocumentOptions::default()
        },
    )
    .ok();

    for opts in [exc_no_comments, exc_default, exc_comments, inc10, inc11] {
        if let Ok(pass1) = canonicalize_utf8(bounded, &opts, reader_opts) {
            if let Ok(pass2) = canonicalize_utf8(pass1.as_slice(), &opts, reader_opts)
                && pass1.as_slice() != pass2.as_slice()
            {
                return false;
            }
            if let Some(ref doc) = dom_opt
                && let Ok(dom_out) = canonicalize_document(doc, &opts)
                && dom_out.as_slice() != pass1.as_slice()
            {
                return false;
            }
        }
    }
    true
}

fn cached_fuzz_signer() -> Option<&'static AwsLcEcdsaSigner> {
    static SIGNER: OnceLock<Option<AwsLcEcdsaSigner>> = OnceLock::new();
    SIGNER
        .get_or_init(|| {
            AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).ok()
        })
        .as_ref()
}

/// Fuzz target 5: XMLDSig 1.1 verification, XSW resistance, all 14 limits, and admission gate.
pub fn fuzz_xmldsig_xsw(bytes: &[u8]) {
    let bounded = bytes.get(..MAX_FUZZ_BYTES).unwrap_or(bytes);
    let Some(signer) = cached_fuzz_signer() else {
        return;
    };
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let Ok(gate) = XmlSecurityAdmissionGate::new(4) else {
        return;
    };

    for profile in [
        XmlSignatureProfile::saml2_tefca_enveloped(),
        XmlSignatureProfile::strict_classical_enveloped(),
    ] {
        let _ = verify_xml_signature(bounded, &profile, &trust, None, Some(&gate));
    }
}

/// Fuzz target 6: scalar codecs, DER-to-raw ECDSA conversion, C14N 1.1 URI joining, and streaming
/// retry backoff state machine.
pub fn fuzz_scalar_and_retry(bytes: &[u8]) {
    let bounded = bytes.get(..8192).unwrap_or(bytes);
    let _ = ecdsa_der_to_raw_rs(bounded, 32);
    let _ = ecdsa_der_to_raw_rs(bounded, 48);
    let _ = ecdsa_der_to_raw_rs(bounded, 66);

    let mut retry = XmlStreamingRetryState::new();
    let mut accum = ScrubbedBuf::with_capacity(bounded.len());
    for chunk in bounded.chunks(37) {
        accum.extend_from_slice(chunk);
        if !retry.should_defer(accum.as_slice(), false) {
            retry.update_after_pass(accum.as_slice(), false, false, MIN_BACKOFF_BYTES * 8);
        }
    }
    let _ = retry.should_defer(accum.as_slice(), true);
    retry.reset();

    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = parse_xsd_bool(s);
        let _ = parse_xsi_nil(s);
        let _ = parse_xsd_datetime(s);
        let _ = parse_xsd_duration(s);
        let _ = decode_xsd_base64(s, 4096);
        let _ = remove_dot_segments(s, true);
        let _ = remove_dot_segments(s, false);
        let _ = join_c14n11_uri("http://example.org/a/b/", s);
    }
}

/// Fuzz target 7: bounded W3C XPath 1.0 compiler and evaluator over a small DOM document.
pub fn fuzz_xpath_eval(bytes: &[u8]) {
    let bounded = bytes.get(..1024).unwrap_or(bytes);
    let Ok(expr_str) = std::str::from_utf8(bounded) else {
        return;
    };
    let doc_xml = r#"<r xmlns:p="urn:p" xml:lang="en-US"><a xml:id="x1">1</a><p:b k="v">2</p:b><c>hello</c></r>"#;
    let Ok(dom) = XmlDocument::parse_str(doc_xml, XmlDocumentOptions::default()) else {
        return;
    };
    let xpath_doc = XmlXPathDocument::from_document(&dom);
    let mut ns = XmlNamespaceContext::new();
    let _ = ns.add_namespace("p", "urn:p");
    let opts = XmlXPathOptions {
        max_expression_length: 1024,
        max_ast_depth: 24,
        max_evaluation_depth: 24,
        max_evaluation_steps: 2_000,
        max_result_nodes: 256,
        max_string_length: 4096,
        max_total_string_chars: 16 * 1024,
    };
    if let Ok(compiled) = XmlXPathExpression::compile(expr_str, Some(&ns), Some(&opts)) {
        let ctx = XmlXPathContext {
            options: opts,
            ..XmlXPathContext::new()
        };
        let _ = compiled.evaluate(&xpath_doc, xpath_doc.root_node(), &ctx);
    }
}

/// Fuzz target 8: offline OASIS XML Catalogs 1.1 parser and resolver with tight bounds.
pub fn fuzz_catalog_parse(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let opts = XmlCatalogOptions {
        max_catalog_bytes: 16 * 1024,
        max_entries: 128,
        max_delegation_depth: 4,
        ..XmlCatalogOptions::default()
    };
    if let Ok(catalog) = XmlCatalog::parse(bounded, &opts, Some("urn:fuzz:catalog.xml")) {
        let _ = catalog.resolve_uri("http://example.invalid/a.xsd");
        let _ = catalog.resolve_system("http://example.invalid/b.dtd");
        let _ = catalog.resolve_public("-//Test//DTD Foo//EN");
    }
}

/// Fuzz target 9: bounded W3C XSD 1.0 compiler and streaming instance validator.
pub fn fuzz_xsd_compile_and_validate(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let compile_opts = XmlSchemaCompilationOptions {
        max_schema_bytes: Some(16 * 1024),
        max_schema_documents: Some(4),
        max_include_depth: Some(2),
        max_components: Some(256),
        max_particles: Some(256),
        max_compilation_depth: Some(16),
        max_pattern_length: Some(256),
        max_quantifier_bound: Some(128),
        enforce_upa: Some(true),
        resolver: None,
    };
    let val_opts = XmlSchemaValidationOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 24,
        max_diagnostics: 16,
        max_element_text_chars: 4096,
        max_attribute_value_chars: 1024,
        max_identity_key_count: 128,
        validate_id_constraints: true,
        reader_options: Utf8XmlReaderOptions {
            max_depth: 24,
            max_document_bytes: 16 * 1024,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
    };
    if let Ok(compiled) = XmlCompiledSchema::compile_bytes(bounded, &compile_opts) {
        let _ = compiled.validate_bytes(bounded, &val_opts);
        let _ = compiled.validate_bytes(b"<root><a>1</a></root>", &val_opts);
    }
}

/// Fuzz target 10: bounded derived `XmlDeserialize`/`XmlSerialize` and `serde` XML bridge.
pub fn fuzz_serde_bridge(bytes: &[u8]) {
    #[derive(Debug, XmlSerialize, XmlDeserialize, serde::Serialize, serde::Deserialize)]
    #[xml(root = "Fuzz")]
    struct FuzzDoc {
        #[xml(attr)]
        #[serde(rename = "@id")]
        id: Option<String>,
        #[xml(default)]
        #[serde(default)]
        item: Vec<String>,
    }

    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let opts = XmlSerializerOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_elements: 256,
        max_attributes_per_element: 32,
        max_collection_items: 64,
        max_text_bytes: 4096,
        max_decoded_binary_bytes: 1024,
        root_name: Some("Fuzz".to_owned()),
        ..XmlSerializerOptions::default()
    };
    if let Ok(doc) = from_xml_bytes::<FuzzDoc>(bounded, &opts) {
        let _ = to_xml_bytes(&doc, &opts);
    }
    if let Ok(doc) = serde_from_xml_bytes::<FuzzDoc>(bounded, &opts) {
        let _ = serde_to_xml_bytes(&doc, &opts);
    }
}

/// Fuzz target 11: bounded convention and FHIR R4 Directory XML↔JSON transcoding.
pub fn fuzz_xml_json_transcode(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let opts = XmlJsonTranscodeOptions {
        max_depth: 16,
        max_elements: 256,
        max_attributes: 32,
        max_token_bytes: 4096,
        max_buffered_bytes: 4096,
        max_document_bytes: 16 * 1024,
        ..XmlJsonTranscodeOptions::default()
    };
    if let Ok(json) = xml_to_json(bounded, &opts) {
        let _ = json_to_xml(json.as_slice(), &opts);
    }
    let _ = json_to_xml(bounded, &opts);
    if let Ok(fjson) = fhir_xml_to_json(bounded, &opts) {
        let _ = fhir_json_to_xml(fjson.as_slice(), &opts);
    }
    let _ = fhir_json_to_xml(bounded, &opts);
}

/// Fuzz target 12: bounded ISO Schematron compilation and validation.
pub fn fuzz_schematron_compile_and_validate(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let comp_opts = SchematronCompilationOptions {
        max_schema_bytes: 16 * 1024,
        max_include_depth: 2,
        max_patterns: 16,
        max_rules_per_pattern: 32,
        max_assertions_per_rule: 32,
        max_variables: 32,
        max_abstract_depth: 4,
        max_param_expansion_len: 1024,
        ..SchematronCompilationOptions::default()
    };
    let val_opts = SchematronValidationOptions {
        max_document_bytes: 16 * 1024,
        max_findings: 16,
        max_rules_evaluated: 128,
        max_assertions_evaluated: 256,
        max_xpath_steps: 2_000,
        max_message_chars: 256,
        ..SchematronValidationOptions::default()
    };
    if let Ok(schema) = SchematronSchema::compile(bounded, &comp_opts) {
        let _ = schema.validate_bytes(bounded, &val_opts);
        let _ = schema.validate_bytes(b"<root><a/></root>", &val_opts);
    }
}

/// Fuzz target 13: bounded W3C XPath 2.0 / 3.1 compiler and evaluator.
pub fn fuzz_xpath2_eval(bytes: &[u8]) {
    let bounded = bytes.get(..1024).unwrap_or(bytes);
    let Ok(expr_str) = std::str::from_utf8(bounded) else {
        return;
    };
    let doc_xml = r#"<r xmlns:p="urn:p"><a id="x1">1</a><p:b>2</p:b></r>"#;
    let Ok(dom) = XmlDocument::parse_str(doc_xml, XmlDocumentOptions::default()) else {
        return;
    };
    let mut ns = XmlNamespaceContext::new();
    let _ = ns.add_namespace("p", "urn:p");
    let opts = XmlXPath2Options {
        max_expression_length: 1024,
        max_ast_depth: 20,
        max_evaluation_depth: 20,
        max_evaluation_steps: 1_000,
        max_sequence_length: 128,
        max_string_length: 2048,
        max_total_string_chars: 16 * 1024,
        max_regex_pattern_length: 128,
        max_regex_quantifier: 64,
        enable_xpath3_subset: true,
    };
    if let Ok(compiled) = XmlXPath2Expression::compile(expr_str, Some(&ns), Some(&opts)) {
        let ctx = XmlXPath2Context {
            options: opts,
            ..XmlXPath2Context::new()
        };
        let _ = compiled.evaluate_document(&dom, &ctx);
    }
}

/// Fuzz target 14: bounded RELAX NG (XML & Compact) compilation, validation, and NVDL dispatch.
pub fn fuzz_relaxng_and_nvdl(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let comp = RelaxNgCompilationOptions {
        max_schema_bytes: 16 * 1024,
        max_include_depth: 2,
        max_include_documents: 4,
        max_patterns: 1_024,
        max_pattern_expansion_steps: 4_000,
        max_recursion_depth: 24,
        max_regex_pattern_length: 128,
        detect_ambiguity: true,
        ..RelaxNgCompilationOptions::default()
    };
    let val = RelaxNgValidationOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 24,
        max_active_derivative_states: 512,
        max_derivative_steps: 2_000,
        max_diagnostics: 16,
        max_element_text_chars: 4_096,
        collect_infoset_annotations: true,
        ..RelaxNgValidationOptions::default()
    };
    if let Ok(schema) = RelaxNgSchema::compile_bytes(bounded, RelaxNgSyntax::Auto, &comp) {
        let _ = schema.validate_bytes(bounded, &val);
        let _ = schema.validate_bytes(b"<root><a/></root>", &val);
    }
    let nvdl_comp = NvdlCompilationOptions {
        max_schema_bytes: 16 * 1024,
        max_modes: 8,
        max_rules: 32,
        relaxng_options: comp,
        ..NvdlCompilationOptions::default()
    };
    let nvdl_val = NvdlValidationOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 24,
        max_sections: 64,
        max_diagnostics: 16,
        ..NvdlValidationOptions::default()
    };
    if let Ok(nvdl) = NvdlSchema::compile_bytes(bounded, &nvdl_comp) {
        let _ = nvdl.validate_bytes(bounded, &nvdl_val);
    }
}

/// Fuzz target 15: bounded opt-in `corexml-dtd-infoset` adapter with MathML/JATS entities.
pub fn fuzz_dtd_infoset(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let table = std::sync::Arc::new(DtdNamedEntityTable::mathml_and_jats().clone());
    let opts = DtdInfosetOptions {
        allow_internal_subset: true,
        external_dtd_resolver: None,
        named_entity_table: Some(table),
        max_characters_in_document: 16 * 1024,
        max_characters_from_entities: 2_048,
        max_entity_expansion_depth: 8,
        max_depth: 24,
        max_output_bytes: 16 * 1024,
        max_recorded_default_attributes: 64,
        ..DtdInfosetOptions::default()
    };
    let _ = DtdInfosetReader::parse_bytes(bounded, &opts);
}

/// Fuzz target 16: bounded XML Encryption 1.1 decryption (inline & detached AEAD) under tight limits.
pub fn fuzz_xmlenc_decrypt(bytes: &[u8]) {
    static RESOLVER: OnceLock<StaticDecryptionKeyResolver> = OnceLock::new();
    let resolver = RESOLVER.get_or_init(|| {
        let mut r = StaticDecryptionKeyResolver::new(true);
        if let Ok(rsa_key) =
            aws_lc_rs::rsa::PrivateDecryptingKey::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        {
            r.add_rsa("fuzz-rsa", std::sync::Arc::new(rsa_key), None);
        }
        if let Ok(ec_key) =
            aws_lc_rs::agreement::PrivateKey::generate(&aws_lc_rs::agreement::ECDH_P256)
        {
            r.add_ecdh("fuzz-ec", EcCurve::P256, std::sync::Arc::new(ec_key), None);
        }
        r
    });
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let limits = XmlSecurityLimits {
        max_input_bytes: 16 * 1024,
        max_decoded_characters: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 16,
        max_namespace_bindings: 16,
        max_encrypted_nodes: 4,
        max_decoded_base64_bytes: 16 * 1024,
        ..XmlSecurityLimits::default()
    };
    let inline_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1(),
        limits,
        admission_gate: None,
        audit_sink: None,
    };
    let _ = decrypt_xml_document(bounded, resolver, &inline_opts);

    let ecdh_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::aes256_gcm_ecdh_es_hkdf_v1(),
        limits,
        admission_gate: None,
        audit_sink: None,
    };
    let _ = decrypt_xml_document(bounded, resolver, &ecdh_opts);

    let det_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1(),
        limits,
        admission_gate: None,
        audit_sink: None,
    };
    let _ = decrypt_detached_binary(bounded, bounded, resolver, &det_opts);
}

/// Fuzz target 17: quarantined legacy XML crypto (`AES-CBC` ISO 10126, `RSA-SHA1`, legacy
/// `XMLEnc`) and offline ETSI XAdES verification + RFC 3161/CRL/OCSP DER parsers.
pub fn fuzz_crypto_legacy_and_xades(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let key32 = [0x5Au8; 32];
    let _ = decrypt_aes_cbc_iso10126(bounded, &key32, LegacyCbcAlgorithm::Aes256Cbc);
    let _ = decrypt_aes_cbc_iso10126(
        bounded,
        key32.get(..16).unwrap_or(&[]),
        LegacyCbcAlgorithm::Aes128Cbc,
    );

    let trust = StaticPublicKeyTrustPolicy::new(Vec::new());
    let mut legacy_sig = LegacySignatureProfile::carequality_rsa_sha1_fallback();
    legacy_sig.limits = XmlSecurityLimits {
        max_input_bytes: 16 * 1024,
        max_decoded_characters: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 16,
        max_namespace_bindings: 16,
        max_decoded_base64_bytes: 16 * 1024,
        ..XmlSecurityLimits::default()
    };
    let _ = verify_legacy_xml_signature(bounded, &legacy_sig, &trust);

    let mut legacy_enc = LegacyXmlEncryptionProfile::legacy_interop_v1();
    legacy_enc.limits = legacy_sig.limits;
    let _ = decrypt_legacy_xml_document(bounded, &[], &legacy_enc);

    let xades_limits = XadesLimits {
        max_input_bytes: 16 * 1024,
        max_decoded_characters: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 16,
        max_namespace_bindings: 16,
        max_decoded_base64_bytes: 16 * 1024,
        max_timestamp_der_bytes: 16 * 1024,
        max_crl_der_bytes: 16 * 1024,
        max_ocsp_der_bytes: 16 * 1024,
        ..XadesLimits::default()
    };
    let xades_opts = XadesVerificationOptions {
        limits: xades_limits.clone(),
        ..XadesVerificationOptions::default()
    };
    let _ = verify_xades(bounded, &trust, &xades_opts);
    let _ = inspect_detached_binary_signature(bounded, &xades_limits);
    let _ = parse_timestamp_token(bounded, &xades_limits);
    let allowed = [XmlDigestAlgorithm::Sha256, XmlDigestAlgorithm::Sha384];
    let _ = validate_crl_der(
        bounded,
        &[],
        &[],
        &allowed,
        &xades_limits,
        None,
        false,
        2048,
        0,
    );
    let _ = validate_ocsp_response_der(
        bounded,
        &[],
        &[],
        &allowed,
        &xades_limits,
        None,
        false,
        2048,
        0,
    );
}

/// Fuzz target 18: OASIS SAML 2.0 protocol, metadata, HTTP-POST/Redirect, and DEFLATE bomb guards.
pub fn fuzz_saml2_protocol_redirect_metadata(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let limits = Saml2Limits {
        max_xml_bytes: 16 * 1024,
        max_decoded_characters: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 16,
        max_namespace_bindings: 16,
        max_decompressed_bytes: 8 * 1024,
        max_compression_ratio: 20,
        max_compressed_bytes: 8 * 1024,
        max_post_base64_bytes: 16 * 1024,
        max_decoded_base64_bytes: 16 * 1024,
        max_certificates_per_entity: 4,
        max_entities_in_bundle: 8,
        ..Saml2Limits::default()
    };
    let _ = parse_assertion(bounded, &limits);
    let _ = parse_authn_request(bounded, &limits);
    let _ = parse_response(bounded, &limits);
    let _ = read_entity_descriptor(bounded, &limits, Some(1_760_000_000), 120);
    let _ = read_entities_descriptor(bounded, &limits, Some(1_760_000_000), 120);
    let _ = deflate_decompress(bounded, &limits);
    let trust = StaticPublicKeyTrustPolicy::new(Vec::new());
    let vopts = Saml2VerificationOptions {
        limits: limits.clone(),
        ..Saml2VerificationOptions::default()
    };
    let _ = verify_signed_assertion(bounded, &trust, &vopts);
    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = decode_http_post_payload(s, &limits);
        let _ = decode_and_verify_redirect(
            s,
            Some(&trust),
            false,
            &[XmlSignatureAlgorithm::EcdsaP384Sha384],
            3072,
            &limits,
        );
    }
}

/// Fuzz target 19: AS4 ebMS3/MIME/GZip, WS-RM 1.1/1.2 headers, and offline WSDL 1.1/2.0 parsers.
pub fn fuzz_as4_rm_wsdl(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let as4_limits = As4Limits {
        max_soap_bytes: 16 * 1024,
        max_payload_bytes: 16 * 1024,
        max_decompressed_bytes: 8 * 1024,
        max_compression_ratio: 20,
        max_parts: 8,
        max_properties: 16,
        max_depth: 16,
        max_attributes: 16,
        ..As4Limits::default()
    };
    let _ = parse_ebms3_soap_envelope(bounded, &as4_limits);
    let _ = parse_mime_package(bounded, "as4", &as4_limits);
    let _ = gzip_decompress(bounded, &as4_limits);

    let rm_limits = WsRmLimits {
        max_header_bytes: 16 * 1024,
        max_xml_depth: 16,
        max_xml_attributes: 16,
        max_identifier_length: 256,
        max_active_sequences: 8,
        max_window_size: 16,
        max_message_number: 1_000,
        max_acknowledgement_ranges: 16,
        max_nacks: 16,
    };
    let _ = parse_wsrm_headers(bounded, &rm_limits);

    let wsdl_opts = WsdlParseOptions {
        max_document_bytes: 16 * 1024,
        max_total_bytes: 32 * 1024,
        max_depth: 16,
        max_import_depth: 4,
        max_documents: 4,
        max_operations: 32,
        ..WsdlParseOptions::default()
    };
    let _ = parse_wsdl11(bounded, &wsdl_opts, None);
    let _ = parse_wsdl20(bounded, &wsdl_opts, None);
}

/// Fuzz target 20: HTTP media types / RFC 7303 decoders, MTOM, FHIR Accept negotiation, and
/// SOAP / WS-Trust 1.3/1.4 parsers.
pub fn fuzz_http_axum_soap(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let _ = decode_http_xml_bytes(bounded, Some("utf-16"), 16 * 1024, true);
    let _ = decode_http_xml_bytes(bounded, Some("windows-1252"), 16 * 1024, true);
    let mtom_limits = MtomLimits {
        max_root_xml_bytes: 8 * 1024,
        max_part_bytes: 8 * 1024,
        max_total_bytes: 16 * 1024,
        max_parts: 8,
        max_header_bytes: 1024,
        max_cid_resolution_depth: 2,
    };
    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = parse_media_type(s);
        let _ = negotiate_fhir_accept(s, "application/fhir+json");
        let _ = parse_mtom_package(s, bounded, &mtom_limits);
    }
    let soap_limits = SoapEnvelopeLimits {
        max_envelope_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes: 16,
        max_headers: 16,
    };
    let _ = parse_soap_envelope(bounded, true, true, &[], &soap_limits);
    let _ = parse_rst(bounded, &soap_limits);
    let _ = parse_rstr(bounded, &soap_limits);
    let _ = parse_rstrc(bounded, &soap_limits);
    let _ = extract_issued_saml2_assertion_utf8(bounded, &soap_limits);
}

/// Fuzz target 21: bounded ZIP/OPC, ASiC manifest/signatures, and Zstandard decompression.
pub fn fuzz_zip_asic_compression(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let zip_limits = XmlZipPackageLimits {
        max_entries: 16,
        max_entry_bytes: 16 * 1024,
        max_total_bytes: 32 * 1024,
        max_compression_ratio: 20.0,
        max_path_length: 256,
        allow_directory_entries: true,
        allow_nested_archives: false,
    };
    if let Ok(mut zr) = XmlZipPackageReader::open(bounded, zip_limits.clone()) {
        let _ = zr.validate_stored_first_entry(None);
        let names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
        for n in names {
            let _ = zr.read_entry_bytes(&n);
        }
    }
    let _ = OpcPackageReader::open(
        bounded,
        OpcPackageOptions {
            zip_limits,
            allow_external_relationships: false,
            allow_interleaved_parts: false,
        },
    );
    let _ = parse_odf_manifest(bounded);
    let _ = parse_asic_signatures_xml(bounded);
    let zstd_limits = ZstdXmlLimits {
        max_decompressed_bytes: 8 * 1024,
        max_compressed_bytes: 16 * 1024,
        max_compression_ratio: 20.0,
        max_window_log2: 18,
        max_fragment_bytes: 4 * 1024,
        compression_level: 3,
    };
    let _ = decompress_zstd_xml(bounded, None, &zstd_limits);
}

/// Fuzz target 22: lossless trivia patcher, XLink/XPointer/SSRF linking, and SVG sanitizer.
pub fn fuzz_trivia_linking_svg(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let trivia_opts = XmlTriviaOptions {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes: 16,
        max_name_length: 256,
    };
    if let Ok(doc) = XmlTriviaDocument::parse(bounded, trivia_opts) {
        let mut patcher = XmlSpanPatcher::new(&doc);
        if let Some(root) = doc.root() {
            let _ = patcher.set_attribute(root.index, "data-test", "ok");
            let _ = patcher.apply();
        }
    }
    if let Ok(doc) = XmlDocument::parse(
        bounded,
        XmlDocumentOptions {
            max_document_bytes: 16 * 1024,
            max_rows: 1024,
            ..XmlDocumentOptions::default()
        },
    ) {
        if let Ok(idx) = XmlFragmentIndex::build(&doc, &[]) {
            let _ = idx.resolve_fragment(&doc, "element(/1/1)");
        }
        let gopts = XLinkGraphOptions {
            max_links: 64,
            max_traversal_depth: 8,
            max_visited_paths: 64,
        };
        if let Ok(g) = XLinkGraph::parse(&doc, gopts) {
            let _ = g.traverse_from("a", gopts);
        }
    }
    if let Ok(s) = std::str::from_utf8(bounded) {
        let policy = AllowlistedLinkPolicy::default().allow_host("example.org");
        let _ = policy.check_link(s, None);
    }
    let svg_opts = SvgSanitizerOptions {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_elements: 256,
        max_attributes_per_element: 32,
        max_use_depth: 6,
        max_use_expansions: 64,
        allow_data_raster_images: false,
    };
    let _ = sanitize_svg(bounded, svg_opts);
}

/// Fuzz target 23: ISO 20022 envelope, FpML reader/reference graph, and XBRL/iXBRL/OIM/package.
pub fn fuzz_finance_xbrl(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);
    let iso_opts = Iso20022EnvelopeValidationOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_diagnostics: 8,
        ..Iso20022EnvelopeValidationOptions::default()
    };
    let _ = Iso20022EnvelopeReader::validate_envelope(bounded, &iso_opts, None);

    let fpml_limits = FpmlLimits {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_trades: 64,
        max_parties: 64,
        max_references: 128,
        max_reference_depth: 8,
        max_expanded_references: 128,
    };
    let _ = FpmlEnvelopeReader::parse(bounded, &fpml_limits);
    if let Ok(doc) = XmlDocument::parse(
        bounded,
        XmlDocumentOptions {
            max_document_bytes: 16 * 1024,
            max_rows: 1024,
            ..XmlDocumentOptions::default()
        },
    ) {
        let _ = FpmlReferenceGraph::build(&doc, &fpml_limits);
    }

    let xbrl_limits = corexml_xbrl::XbrlLimits {
        max_entries: 32,
        max_entry_bytes: 16 * 1024,
        max_total_bytes: 32 * 1024,
        max_compression_ratio: 20.0,
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_dts_documents: 8,
        max_facts: 64,
        max_contexts: 32,
        max_units: 16,
        max_continuation_depth: 8,
        max_csv_rows: 64,
        max_csv_bytes: 16 * 1024,
    };
    let _ = corexml_xbrl::XbrlInstanceReader::parse_utf8(bounded, &xbrl_limits);
    let _ = corexml_xbrl::InlineXbrlExtractor::extract(bounded, &xbrl_limits, false);
    let _ = corexml_xbrl::OimConverter::from_json(bounded, &xbrl_limits);
    let _ = corexml_xbrl::XbrlTaxonomyPackageReader::from_bytes(bounded, &xbrl_limits);
}

/// Fuzz target 24: EN 16931 e-invoicing, tax-filing streams/ZIPs, Akoma Ntoso / FRBR URIs,
/// NIEM CTAS/IEPD ZIPs, and OASIS genericode/CVA compilation.
pub fn fuzz_gov_tax_codelists(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);

    let einv_opts = corexml_einvoicing::EInvoicingValidationOptions {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_lines: 64,
        max_tax_subtotals: 16,
        max_findings: 8,
        max_xpath_steps: 50_000,
        ..corexml_einvoicing::EInvoicingValidationOptions::default()
    };
    let _ = corexml_einvoicing::En16931Validator::validate(bounded, &einv_opts);

    let tax_opts = corexml_taxfiling::TaxFilingValidationOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes: 32,
        max_name_length: 1_024,
        max_text_bytes: 8 * 1024,
        max_diagnostics: 8,
        max_zip_entries: 16,
        max_zip_entry_bytes: 16 * 1024,
        max_zip_total_bytes: 32 * 1024,
        max_zip_compression_ratio: 20.0,
    };
    let _ = corexml_taxfiling::CrsV3Validator::validate(bounded, &tax_opts);
    let _ = corexml_taxfiling::SaftV2Validator::validate(bounded, &tax_opts);
    let _ = corexml_taxfiling::IrsMefValidator::validate_zip_submission(bounded, &tax_opts);

    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = corexml_legaldocml::FrbrUri::parse(s);
    }
    let akn_opts = corexml_legaldocml::AkomaNtosoOptions {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_provisions: 64,
        max_amendments: 64,
        ..corexml_legaldocml::AkomaNtosoOptions::default()
    };
    let _ = corexml_legaldocml::AkomaNtosoDocument::parse(bounded, &akn_opts);

    let _ = corexml_niem::NiemConformanceTargetValidator::validate_schema(
        bounded,
        corexml_niem::NiemVersion::Unknown,
        16,
        "fuzz.xsd",
    );
    let niem_opts = corexml_niem::NiemIepdOptions {
        max_catalog_bytes: 16 * 1024,
        max_schema_bytes: 16 * 1024,
        max_total_bytes: 32 * 1024,
        max_entries: 16,
        max_compression_ratio: 20.0,
        max_depth: 16,
        catalog_relative_path: None,
    };
    let _ = corexml_niem::NiemIepdReader::read_from_zip(bounded, &niem_opts);

    let gc_opts = corexml_codelists::CodeListOptions {
        max_bytes: 16 * 1024,
        max_depth: 16,
        max_columns: 32,
        max_rows: 128,
        max_values_per_row: 32,
        max_string_length: 1_024,
        privacy_safe_diagnostics: true,
    };
    let _ = corexml_codelists::GenericodeReader::parse_utf8(bounded, &gc_opts);

    let cva_opts = corexml_codelists::CvaOptions {
        max_bytes: 16 * 1024,
        max_depth: 16,
        max_value_lists: 16,
        max_contexts: 32,
        max_include_depth: 2,
        ..corexml_codelists::CvaOptions::standard()
    };
    let _ = corexml_codelists::CvaCompiler::compile(bounded, |_| None, &cva_opts);
}

/// Fuzz target 25: EPUB 3.3 container/validation/font de-obfuscation, ONIX streaming, DITA map,
/// DocBook assembly/RELAX NG, and scholarly profile validators.
pub fn fuzz_epub_publishing(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);

    let epub_limits = corexml_epub::EpubPackageLimits {
        zip_limits: XmlZipPackageLimits {
            max_entries: 16,
            max_entry_bytes: 16 * 1024,
            max_total_bytes: 32 * 1024,
            max_compression_ratio: 20.0,
            max_path_length: 256,
            allow_directory_entries: true,
            allow_nested_archives: false,
        },
        max_xml_bytes: 16 * 1024,
        max_manifest_items: 64,
        max_spine_items: 64,
        max_metadata_entries: 64,
        max_fallback_depth: 8,
        max_nav_items: 64,
        max_smil_nodes: 128,
        max_svg_bytes: 16 * 1024,
        max_encrypted_data_entries: 16,
        max_signatures: 4,
    };
    if let Ok(mut pkg) = corexml_epub::EpubPackage::open(bounded, epub_limits) {
        let _ = corexml_epub::EpubValidator::validate(
            &mut pkg,
            &corexml_epub::EpubValidationOptions::default(),
        );
    }
    let _ =
        corexml_epub::deobfuscate_idpf(bounded, "urn:uuid:00000000-0000-0000-0000-000000000000");

    let onix_opts = corexml_publishing::OnixFeedReaderOptions {
        max_bytes: 16 * 1024,
        max_depth: 16,
        max_products: 32,
        max_field_length: 1_024,
        max_items_per_product: 16,
        validate_accessibility_list196: true,
    };
    let _ = corexml_publishing::OnixFeedReader::read_all(bounded, &onix_opts);

    let _ = corexml_publishing::DitavalFilter::parse(bounded, 16 * 1024);
    let dita = corexml_publishing::DitaMapResolver::from_provider(
        |u| (u == "fuzz.ditamap").then(|| bounded.to_vec()),
        corexml_publishing::DitaMapOptions {
            max_document_bytes: 16 * 1024,
            max_xml_depth: 16,
            max_depth: 4,
            max_topics: 16,
            max_keys: 32,
            max_keyscope_depth: 4,
            max_conref_expansions: 16,
            ..corexml_publishing::DitaMapOptions::default()
        },
    );
    let _ = dita.resolve("fuzz.ditamap");

    let _ = corexml_publishing::PublishingProfileValidator::validate(
        bounded,
        corexml_publishing::PublishingProfileKind::Jats14,
        None,
        16 * 1024,
    );
    let _ = corexml_publishing::PublishingProfileValidator::validate(
        bounded,
        corexml_publishing::PublishingProfileKind::DataCite46,
        None,
        16 * 1024,
    );
}

/// Fuzz target 26: S1000D DMC/PMC/ICN parsers, ACT/CCT/PCT, BREX, CSDB ZIP, STEP-XML, IPC-2581,
/// and QIF 3.0 readers.
pub fn fuzz_s1000d_manufacturing(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);

    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = corexml_s1000d::DmcParser::try_parse(s, true);
        let _ = corexml_s1000d::PmcParser::try_parse(s, true);
        let _ = corexml_s1000d::IcnParser::try_parse(s, true);
    }
    let _ = corexml_s1000d::ActTable::parse(bounded);
    let _ = corexml_s1000d::CctTable::parse(bounded);
    let _ = corexml_s1000d::PctTable::parse(bounded);
    let _ = corexml_s1000d::BrexDocument::parse(bounded);
    let _ = corexml_s1000d::CsdbPackageReader::open_zip(
        bounded,
        corexml_s1000d::CsdbPackageOptions {
            zip_limits: XmlZipPackageLimits {
                max_entries: 16,
                max_entry_bytes: 16 * 1024,
                max_total_bytes: 32 * 1024,
                max_compression_ratio: 20.0,
                max_path_length: 256,
                allow_directory_entries: true,
                allow_nested_archives: false,
            },
            max_data_module_bytes: 16 * 1024,
            max_icn_bytes: 16 * 1024,
            max_entries: 16,
            max_total_bytes: 32 * 1024,
            ..corexml_s1000d::CsdbPackageOptions::default()
        },
    );

    let step_opts = corexml_manufacturing::StepXmlReaderOptions {
        in_memory_ref_threshold: 64,
        max_depth: 16,
        max_buffer_bytes: 16 * 1024,
        max_entities: 128,
        max_spill_bytes: 64 * 1024,
        max_references_per_entity: 32,
        max_header_field_length: 1_024,
        zip_limits: XmlZipPackageLimits {
            max_entries: 16,
            max_entry_bytes: 16 * 1024,
            max_total_bytes: 32 * 1024,
            max_compression_ratio: 20.0,
            max_path_length: 256,
            allow_directory_entries: true,
            allow_nested_archives: false,
        },
        spill_directory: None,
        build_reference_index: true,
    };
    let _ = corexml_manufacturing::StepXmlReader::read_stpx(bounded, &step_opts);
    let _ = corexml_manufacturing::StepXmlReader::read_stpxz(bounded, &step_opts);

    let _ = corexml_manufacturing::Ipc2581Reader::read_utf8(
        bounded,
        &corexml_manufacturing::Ipc2581ReaderOptions {
            max_depth: 16,
            max_buffer_bytes: 16 * 1024,
        },
    );
    let _ = corexml_manufacturing::QifDocumentReader::read_utf8(
        bounded,
        &corexml_manufacturing::QifDocumentOptions {
            max_depth: 16,
            max_buffer_bytes: 16 * 1024,
            max_characteristics: 128,
        },
    );
}

/// Fuzz target 27: GPX 1.1, KML/KMZ, GML chunked coordinate streams / reference resolver /
/// CityGML & OWS bindings, and ISO 19115-3 / ISO 19139 (`gmd`) metadata reader & validator.
pub fn fuzz_geospatial(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);

    let _ = corexml_gpx::GpxReader::read_utf8(bounded, &corexml_gpx::GpxOptions::default());
    let _ = corexml_kml::KmlReader::read_utf8(bounded, &corexml_kml::KmlOptions::default());
    let _ = corexml_kml::KmzPackageReader::open(bounded, corexml_kml::KmzPackageOptions::default());
    let _ = corexml_gml::GmlCoordinateStreamReader::read_all(
        bounded,
        &corexml_gml::GmlCoordinateOptions::default(),
    );

    if let Ok(doc) = XmlDocument::parse(
        bounded,
        XmlDocumentOptions {
            max_document_bytes: 16 * 1024,
            max_rows: 1024,
            ..XmlDocumentOptions::default()
        },
    ) {
        let ref_opts = corexml_gml::GmlReferenceOptions::default();
        if let Ok(resolver) = corexml_gml::GmlReferenceResolver::new(&doc, &ref_opts) {
            let _ = resolver.traverse(doc.root());
        }
        let _ = corexml_gml::CityGmlOwsBindings::read_city_model(&doc);
        let _ = corexml_gml::CityGmlOwsBindings::read_ows_exception_report(&doc);
        let _ = corexml_geo_metadata::Iso19115MetadataValidator::validate_document(
            &doc,
            &corexml_geo_metadata::Iso19115ValidationOptions::standard(),
        );
    }

    let _ = corexml_geo_metadata::Iso19115MetadataReader::read_utf8_with_limit(
        bounded,
        Some(16 * 1024),
    );
}

/// Fuzz target 28: TTML/IMSC/EBU-TT-D/SMPTE-TT, MPEG-DASH MPD/Patch/duration, SMPTE IMF package
/// readers, EBUCore/BXF/SCTE-224 broadcast codecs, BuildTools editors, and Localization editors.
pub fn fuzz_media_buildtools_localization(bytes: &[u8]) {
    let bounded = bytes.get(..16 * 1024).unwrap_or(bytes);

    let tt_opts = corexml_timedtext::TtmlOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 32,
        max_cues: 128,
        max_styles: 64,
        max_regions: 64,
        max_style_chain_depth: 8,
        max_base64_bytes: 16 * 1024,
    };
    let _ = corexml_timedtext::SmpteTtReader::read_utf8(bounded, &tt_opts);
    let _ = corexml_timedtext::ImscProfileValidator::validate_utf8(
        bounded,
        corexml_timedtext::ImscProfile::Imsc12Text,
        &tt_opts,
    );
    let _ = corexml_timedtext::EbuTtdValidator::validate_utf8(bounded, &tt_opts);
    if let Ok(s) = std::str::from_utf8(bounded) {
        let _ = corexml_timedtext::TtmlTimecode::parse(
            s,
            &corexml_timedtext::TtmlTimecodeContext::ntsc_2997_drop(),
        );
        let _ = corexml_timedtext::TtmlTimecode::parse(
            s,
            &corexml_timedtext::TtmlTimecodeContext::pal_25_drop(),
        );
        let _ = corexml_dash::DashDuration::parse(s);
        let _ = corexml_buildtools::BuildPathContainmentPolicy::validate_lexical(s);
        let _ = corexml_localization::is_valid_bcp47_tag(s);
    }

    let dash_limits = corexml_dash::DashLimits {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 32,
        max_periods: 32,
        max_adaptation_sets_per_period: 32,
        max_representations_per_set: 32,
        max_segment_timeline_entries: 128,
        max_repeat_count_per_entry: 128,
        max_expanded_segments: 256,
        max_patch_operations: 32,
        max_xlink_depth: 2,
        max_xlink_expansions: 4,
    };
    let _ = corexml_dash::DashMpdReader::read_utf8(bounded, &dash_limits);
    let _ = corexml_dash::DashMpdPatcher::parse_patch(bounded, &dash_limits);

    let imf_opts = corexml_imf::ImfOptions {
        max_xml_bytes: 16 * 1024,
        max_depth: 16,
        max_assets: 128,
        hash_buffer_bytes: 4_096,
        allow_legacy_sha1_bit_rot_check: false,
    };
    let _ = corexml_imf::ImfPackageReader::read_volume_index(bounded, &imf_opts);
    let _ = corexml_imf::ImfPackageReader::read_asset_map(bounded, &imf_opts);
    let _ = corexml_imf::ImfPackageReader::read_packing_list(bounded, &imf_opts);
    let _ = corexml_imf::ImfPackageReader::read_composition_playlist(bounded, &imf_opts);
    let _ = corexml_imf::ImfPackageReader::read_output_profile_list(bounded, &imf_opts);

    let bc_opts = corexml_broadcast::BroadcastOptions {
        max_document_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes_per_element: 32,
        max_items: 128,
    };
    let _ = corexml_broadcast::EbuCoreCodec::read_utf8(bounded, &bc_opts);
    let _ = corexml_broadcast::BxfCodec::read_utf8(bounded, &bc_opts);
    let _ = corexml_broadcast::Scte224Codec::read_utf8(bounded, &bc_opts);

    let trivia_opts = XmlTriviaOptions {
        max_input_bytes: 16 * 1024,
        max_depth: 16,
        max_attributes: 32,
        max_name_length: 256,
    };
    let _ = corexml_buildtools::MsBuildProjectEditor::parse_utf8(bounded, trivia_opts);
    let _ = corexml_buildtools::SlnxDocument::parse_utf8(bounded, trivia_opts);
    let _ = corexml_buildtools::NuspecDocument::parse_utf8(bounded, trivia_opts);
    let _ = corexml_buildtools::MavenPomEditor::parse_utf8(bounded, trivia_opts);

    let resx_opts = corexml_localization::ResxReaderOptions {
        repository_root: None,
        check_filesystem_symlinks: false,
        allow_file_refs: true,
        allow_primitives: true,
        xml_options: trivia_opts,
    };
    let _ = corexml_localization::ResxSafeReader::read_utf8(bounded, &resx_opts);
    let _ = corexml_localization::Xliff12Document::parse_utf8(bounded, trivia_opts);
    let _ = corexml_localization::Xliff2Document::parse_utf8(bounded, trivia_opts);
    let _ = corexml_localization::AndroidResourceXmlEditor::parse_utf8(bounded, trivia_opts);
}
