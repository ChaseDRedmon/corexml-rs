//! ETSI EN 319 162-1 ASiC-S and ASiC-E signed container writer and verifier.

use std::collections::HashSet;

use corexml_core::ScrubbedBuf;
use corexml_crypto::XmlDigestSigner;
use corexml_xades::{
    XadesDetachedContentKind, XadesDetachedResource, XadesPackaging, XadesSigningOptions,
    inspect_detached_binary_signature, sign_xades_detached, verify_xades_detached,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter};

use crate::constants::{
    ASIC_E_MEDIA_TYPE, ASIC_S_MEDIA_TYPE, DEFAULT_SIGNATURES_ENTRY_PATH, MANIFEST_ENTRY_PATH,
    META_INF_PREFIX, MIMETYPE_ENTRY_PATH,
};
use crate::manifest::{parse_odf_manifest, write_odf_manifest};
use crate::models::{
    AsicContainerProfile, AsicDataObject, AsicError, AsicFailureKind, AsicManifestEntry,
    AsicVerificationOptions, AsicVerificationResult,
};
use crate::signatures::{parse_asic_signatures_xml, write_asic_signatures_xml};

/// Creates a signed ETSI `ASiC-S` container with exactly one root-level payload file.
pub fn create_asic_s(
    data_object: &AsicDataObject,
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    xades_opts: &XadesSigningOptions,
    zip_limits: XmlZipPackageLimits,
) -> Result<ScrubbedBuf, AsicError> {
    if data_object.entry_path.is_empty()
        || data_object.entry_path.contains('/')
        || data_object.entry_path == MIMETYPE_ENTRY_PATH
    {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_S_INVALID_PATH",
        ));
    }
    let detached = vec![XadesDetachedResource {
        reference_uri: data_object.entry_path.clone(),
        content: data_object.content.clone(),
        content_kind: XadesDetachedContentKind::BinaryOctets,
    }];
    let sig_opts = detached_signing_opts(xades_opts);
    let sig_xml = sign_xades_detached(&detached, signer, signer_cert_der, &sig_opts)?;
    let sigs_wrapper = write_asic_signatures_xml(&[sig_xml.as_slice()])?;

    let mut zw = XmlZipPackageWriter::new(zip_limits)?;
    zw.write_stored_first_entry(MIMETYPE_ENTRY_PATH, ASIC_S_MEDIA_TYPE.as_bytes())?;
    zw.write_entry(&data_object.entry_path, &data_object.content, true)?;
    zw.write_xml_entry(DEFAULT_SIGNATURES_ENTRY_PATH, sigs_wrapper.as_slice(), true)?;
    zw.finish().map_err(AsicError::from)
}

/// Creates a signed ETSI `ASiC-E` container with one or more payload entries, ODF 1.2
/// `META-INF/manifest.xml`, and detached XAdES signature covering all payloads and the manifest.
pub fn create_asic_e(
    data_objects: &[AsicDataObject],
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    xades_opts: &XadesSigningOptions,
    zip_limits: XmlZipPackageLimits,
) -> Result<ScrubbedBuf, AsicError> {
    if data_objects.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_E_EMPTY",
        ));
    }
    let mut manifest_entries = Vec::with_capacity(data_objects.len());
    let mut detached = Vec::with_capacity(data_objects.len().saturating_add(1));
    for obj in data_objects {
        if obj.entry_path.starts_with(META_INF_PREFIX) || obj.entry_path == MIMETYPE_ENTRY_PATH {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_E_RESERVED_PATH",
            ));
        }
        manifest_entries.push(AsicManifestEntry {
            full_path: obj.entry_path.clone(),
            media_type: obj.media_type.clone(),
        });
        detached.push(XadesDetachedResource {
            reference_uri: obj.entry_path.clone(),
            content: obj.content.clone(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        });
    }
    let manifest_xml = write_odf_manifest(ASIC_E_MEDIA_TYPE, &manifest_entries)?;
    detached.push(XadesDetachedResource {
        reference_uri: MANIFEST_ENTRY_PATH.to_owned(),
        content: manifest_xml.as_slice().to_vec(),
        content_kind: XadesDetachedContentKind::BinaryOctets,
    });
    let sig_opts = detached_signing_opts(xades_opts);
    let sig_xml = sign_xades_detached(&detached, signer, signer_cert_der, &sig_opts)?;
    let sigs_wrapper = write_asic_signatures_xml(&[sig_xml.as_slice()])?;

    let mut zw = XmlZipPackageWriter::new(zip_limits)?;
    zw.write_stored_first_entry(MIMETYPE_ENTRY_PATH, ASIC_E_MEDIA_TYPE.as_bytes())?;
    for obj in data_objects {
        zw.write_entry(&obj.entry_path, &obj.content, true)?;
    }
    zw.write_xml_entry(MANIFEST_ENTRY_PATH, manifest_xml.as_slice(), true)?;
    zw.write_xml_entry(DEFAULT_SIGNATURES_ENTRY_PATH, sigs_wrapper.as_slice(), true)?;
    zw.finish().map_err(AsicError::from)
}

/// Verifies an ETSI `ASiC-S` or `ASiC-E` container completely offline.
pub fn verify_asic_container(
    archive_bytes: &[u8],
    options: &AsicVerificationOptions<'_>,
) -> Result<AsicVerificationResult, AsicError> {
    let mut zr = XmlZipPackageReader::open(archive_bytes, options.zip_limits.clone())?;
    let media_type = zr.validate_stored_first_entry(None)?;
    let profile = match media_type.as_str() {
        ASIC_S_MEDIA_TYPE => AsicContainerProfile::AsicS,
        ASIC_E_MEDIA_TYPE => AsicContainerProfile::AsicE,
        _ => {
            return Err(AsicError::new(
                AsicFailureKind::InvalidMimetype,
                "CXML_ASIC_UNKNOWN_MIMETYPE",
            ));
        }
    };
    if let Some(expected) = options.expected_profile
        && expected != profile
    {
        return Err(AsicError::new(
            AsicFailureKind::InvalidMimetype,
            "CXML_ASIC_PROFILE_MISMATCH",
        ));
    }

    let mut payload_paths = Vec::new();
    let mut sig_paths = Vec::new();
    let mut has_manifest = false;
    for e in zr.entries() {
        if e.is_directory || e.name == MIMETYPE_ENTRY_PATH {
            continue;
        }
        if e.name == MANIFEST_ENTRY_PATH {
            has_manifest = true;
        } else if e.name.starts_with(META_INF_PREFIX)
            && e.name.ends_with(".xml")
            && e.name.contains("signatures")
        {
            sig_paths.push(e.name.clone());
        } else if !e.name.starts_with(META_INF_PREFIX) {
            payload_paths.push(e.name.clone());
        }
    }
    if sig_paths.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidSignaturesWrapper,
            "CXML_ASIC_NO_SIGNATURES",
        ));
    }

    let mut required_uris: HashSet<String> = payload_paths.iter().cloned().collect();
    let manifest_entries = match profile {
        AsicContainerProfile::AsicS => {
            if payload_paths.len() != 1 || payload_paths.first().is_some_and(|p| p.contains('/')) {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidContainer,
                    "CXML_ASIC_S_PAYLOAD_COUNT",
                ));
            }
            Vec::new()
        }
        AsicContainerProfile::AsicE => {
            if !has_manifest {
                return Err(AsicError::new(
                    AsicFailureKind::ManifestMismatch,
                    "CXML_ASIC_E_MISSING_MANIFEST",
                ));
            }
            let mf_bytes = zr.read_entry_bytes(MANIFEST_ENTRY_PATH)?;
            let parsed = parse_odf_manifest(mf_bytes.as_slice())?;
            let mf_set: HashSet<&str> = parsed.iter().map(|e| e.full_path.as_str()).collect();
            let pay_set: HashSet<&str> = payload_paths.iter().map(String::as_str).collect();
            if mf_set.len() != parsed.len() || mf_set != pay_set {
                return Err(AsicError::new(
                    AsicFailureKind::ManifestMismatch,
                    "CXML_ASIC_MANIFEST_BIJECTION",
                ));
            }
            required_uris.insert(MANIFEST_ENTRY_PATH.to_owned());
            parsed
        }
    };

    let mut all_resources = Vec::with_capacity(required_uris.len());
    let mut uri_list: Vec<String> = required_uris.iter().cloned().collect();
    uri_list.sort();
    for uri in &uri_list {
        let content = zr.read_entry_bytes(uri)?;
        all_resources.push(XadesDetachedResource {
            reference_uri: uri.clone(),
            content: content.as_slice().to_vec(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        });
    }

    let mut results = Vec::new();
    for sp in &sig_paths {
        let wrapper_bytes = zr.read_entry_bytes(sp)?;
        let sig_slices = parse_asic_signatures_xml(wrapper_bytes.as_slice())?;
        for sig_xml in &sig_slices {
            let info = inspect_detached_binary_signature(
                sig_xml.as_slice(),
                &options.xades_options.limits,
            )?;
            let covered: HashSet<&str> = info
                .target_references
                .iter()
                .map(|r| r.uri.as_str())
                .collect();
            if required_uris.iter().any(|u| !covered.contains(u.as_str())) {
                return Err(AsicError::new(
                    AsicFailureKind::IncompleteSignatureCoverage,
                    "CXML_ASIC_INCOMPLETE_COVERAGE",
                ));
            }
            let res = verify_xades_detached(
                sig_xml.as_slice(),
                &all_resources,
                options.signer_trust_policy,
                options.xades_options,
            )?;
            results.push(res);
        }
    }

    Ok(AsicVerificationResult {
        profile,
        media_type,
        payload_paths,
        manifest_entries,
        signatures: results,
    })
}

fn detached_signing_opts(src: &XadesSigningOptions) -> XadesSigningOptions {
    XadesSigningOptions {
        level: src.level,
        packaging: XadesPackaging::Detached,
        canonicalization_algorithm: src.canonicalization_algorithm,
        digest_algorithm: src.digest_algorithm,
        timestamp_digest_algorithm: src.timestamp_digest_algorithm,
        signing_time_unix: src.signing_time_unix,
        signature_id: src.signature_id.clone(),
        signature_value_id: src.signature_value_id.clone(),
        signed_properties_id: src.signed_properties_id.clone(),
        data_object_format: src.data_object_format.clone(),
        include_key_info_certificate: src.include_key_info_certificate,
        minimum_rsa_key_size_bits: src.minimum_rsa_key_size_bits,
        limits: src.limits.clone(),
        timestamp_provider: None,
        revocation_provider: None,
    }
}
