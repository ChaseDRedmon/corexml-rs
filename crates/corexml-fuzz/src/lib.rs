//! Fuzzing and property-based verification harness for `corexml-rs`.

#![forbid(unsafe_code)]

use corexml_core::validate_strict_utf8_no_bom_conflict;

#[cfg(any(kani, test))]
mod kani_proofs;
pub mod targets;

pub use targets::{
    fuzz_as4_rm_wsdl, fuzz_c14n_idempotency, fuzz_catalog_parse, fuzz_crypto_legacy_and_xades,
    fuzz_dom_arena, fuzz_dtd_infoset, fuzz_epub_publishing, fuzz_finance_xbrl, fuzz_geospatial,
    fuzz_gov_tax_codelists, fuzz_http_axum_soap, fuzz_media_buildtools_localization,
    fuzz_relaxng_and_nvdl, fuzz_s1000d_manufacturing, fuzz_saml2_protocol_redirect_metadata,
    fuzz_scalar_and_retry, fuzz_schematron_compile_and_validate, fuzz_serde_bridge,
    fuzz_trivia_linking_svg, fuzz_utf8_reader, fuzz_utf8_writer, fuzz_xml_json_transcode,
    fuzz_xmldsig_xsw, fuzz_xmlenc_decrypt, fuzz_xpath_eval, fuzz_xpath2_eval,
    fuzz_xsd_compile_and_validate, fuzz_zip_asic_compression,
};

/// Deterministic smoke entry point exercising UTF-8 / BOM / XML 1.0 character validation.
#[must_use]
pub fn fuzz_strict_utf8_validation(bytes: &[u8]) -> bool {
    validate_strict_utf8_no_bom_conflict(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #[test]
        fn strict_utf8_validator_never_panics(data in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = fuzz_strict_utf8_validation(&data);
        }
    }
}
