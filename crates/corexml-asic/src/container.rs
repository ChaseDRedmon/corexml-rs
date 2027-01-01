//! ETSI EN 319 162-1 V1.1.1 ASiC-S and ASiC-E signed container writer and stateful
//! single-pass streaming pre-hashed verifier ported from `CoreXml.Packaging.Asic/AsicContainerReader.cs`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use corexml_c14n::CanonicalSink;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{DigestSink, XmlDigestAlgorithm, XmlDigestSigner};
use corexml_xades::{
    XadesDetachedContentKind, XadesDetachedReferenceDigest, XadesDetachedResource, XadesPackaging,
    XadesSigningOptions, inspect_detached_binary_signature, sign_xades_detached,
    verify_xades_detached, verify_xades_detached_binary_prehashed,
};
use corexml_zip::{
    XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter, validate_zip_entry_path,
    zip_collision_key,
};

use crate::constants::{
    ASIC_E_MEDIA_TYPE, ASIC_S_MEDIA_TYPE, DEFAULT_SIGNATURES_ENTRY_PATH, MANIFEST_ENTRY_PATH,
    META_INF_PREFIX, MIMETYPE_ENTRY_PATH,
};
use crate::manifest::{parse_odf_manifest_with_limits, write_odf_manifest};
use crate::models::{
    AsicContainerProfile, AsicDataObject, AsicError, AsicFailureKind, AsicLimits,
    AsicManifestEntry, AsicVerificationOptions, AsicVerificationResult, AsicVerifiedEntry,
};
use crate::signatures::{parse_asic_signatures_xml_with_limit, write_asic_signatures_xml};
use crate::uri_codec::{
    encode_entry_path_to_reference_uri, is_allowed_signature_entry_path, is_meta_inf_path,
    validate_entry_path, validate_media_type,
};

const STREAM_CHUNK_LEN: usize = 16 * 1024;

/// Stateful, offline-only ETSI EN 319 162-1 V1.1.1 ASiC-S and ASiC-E container verifier and
/// payload reader. Refuses all payload access until [`AsicContainerReader::verify`] succeeds.
pub struct AsicContainerReader<'a> {
    zip: XmlZipPackageReader<'a>,
    options: &'a AsicVerificationOptions<'a>,
    limits: AsicLimits,
    verified_result: Option<AsicVerificationResult>,
    verified_entries: Option<Vec<AsicVerifiedEntry>>,
    verified_path_set: HashSet<String>,
}

impl fmt::Debug for AsicContainerReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsicContainerReader")
            .field("verified", &self.verified_result.is_some())
            .field("entry_count", &self.zip.entries().len())
            .finish()
    }
}

impl<'a> AsicContainerReader<'a> {
    /// Opens an ASiC archive via [`XmlZipPackageReader`] using default [`AsicLimits`] synced
    /// with `options.zip_limits`.
    pub fn open(
        archive_bytes: &'a [u8],
        options: &'a AsicVerificationOptions<'a>,
    ) -> Result<Self, AsicError> {
        let limits = AsicLimits {
            max_path_length: options.zip_limits.max_path_length,
            zip_limits: options.zip_limits.clone(),
            ..AsicLimits::default()
        };
        Self::open_with_limits(archive_bytes, options, limits)
    }

    /// Opens an ASiC archive with explicit [`AsicLimits`].
    pub fn open_with_limits(
        archive_bytes: &'a [u8],
        options: &'a AsicVerificationOptions<'a>,
        limits: AsicLimits,
    ) -> Result<Self, AsicError> {
        let zip = XmlZipPackageReader::open(archive_bytes, limits.zip_limits.clone())?;
        Ok(Self {
            zip,
            options,
            limits,
            verified_result: None,
            verified_entries: None,
            verified_path_set: HashSet::new(),
        })
    }

    /// Verifies the stored-first `mimetype`, strict `META-INF/` and directory layout, ODF 1.2
    /// manifest bijection (ASiC-E), `<asic:XAdESSignatures>` wrappers, cross-file unique
    /// `ds:Signature/@Id`, and every detached XAdES signature offline using single-pass streaming
    /// pre-hashing.
    pub fn verify(&mut self) -> Result<&AsicVerificationResult, AsicError> {
        if self.verified_result.is_some() {
            return self.verified_result.as_ref().ok_or_else(|| {
                AsicError::new(AsicFailureKind::InvalidContainer, "CXML_ASIC_INTERNAL")
            });
        }

        // 1. Validate stored-first `mimetype` entry.
        let expected_mt = self.options.expected_profile.map(|p| match p {
            AsicContainerProfile::AsicS => ASIC_S_MEDIA_TYPE,
            AsicContainerProfile::AsicE => ASIC_E_MEDIA_TYPE,
        });
        let media_type = self.zip.validate_stored_first_entry(expected_mt)?;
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

        // 2. Partition all remaining entries strictly per ETSI EN 319 162-1.
        let mut payload_paths: Vec<String> = Vec::new();
        let mut sig_paths: Vec<String> = Vec::new();
        let mut has_manifest = false;
        let dir_entries: Vec<String> = self
            .zip
            .directory_entries()
            .into_iter()
            .map(str::to_owned)
            .collect();

        for (idx, e) in self.zip.entries().iter().enumerate() {
            if idx == 0 {
                continue; // already validated stored-first `mimetype`
            }
            if e.is_directory {
                continue;
            }
            let path = e.name.as_str();
            if path.eq_ignore_ascii_case(MIMETYPE_ENTRY_PATH) {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidMimetype,
                    "CXML_ASIC_DUPLICATE_MIMETYPE",
                ));
            }
            if is_meta_inf_path(path) {
                if !path.starts_with(META_INF_PREFIX) {
                    return Err(AsicError::new(
                        AsicFailureKind::InvalidContainer,
                        "CXML_ASIC_METAINF_CASE",
                    ));
                }
                if path == MANIFEST_ENTRY_PATH {
                    if profile == AsicContainerProfile::AsicS {
                        return Err(AsicError::new(
                            AsicFailureKind::InvalidContainer,
                            "CXML_ASIC_ASICS_MANIFEST_FORBIDDEN",
                        ));
                    }
                    has_manifest = true;
                } else if path.eq_ignore_ascii_case(MANIFEST_ENTRY_PATH) {
                    return Err(AsicError::new(
                        AsicFailureKind::InvalidContainer,
                        "CXML_ASIC_MANIFEST_CASE",
                    ));
                } else if is_allowed_signature_entry_path(path, profile) {
                    sig_paths.push(path.to_owned());
                } else {
                    return Err(AsicError::new(
                        AsicFailureKind::InvalidContainer,
                        "CXML_ASIC_UNEXPECTED_METAINF",
                    ));
                }
            } else {
                let _ = validate_entry_path(
                    path,
                    self.limits.max_path_length,
                    profile == AsicContainerProfile::AsicE,
                )?;
                payload_paths.push(path.to_owned());
            }
        }

        if payload_paths.is_empty() {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_NO_PAYLOAD",
            ));
        }
        if profile == AsicContainerProfile::AsicS && payload_paths.len() != 1 {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_S_PAYLOAD_COUNT",
            ));
        }
        if sig_paths.is_empty() {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_NO_SIGNATURES",
            ));
        }
        if sig_paths.len() > self.limits.max_signature_files {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_LIMIT_SIG_FILES",
            ));
        }
        sig_paths.sort();

        // 3. For ASiC-E, validate META-INF/manifest.xml and 1-to-1 bijection with payload entries.
        let mut manifest_bytes: Option<ScrubbedBuf> = None;
        let mut media_type_by_path: HashMap<String, String> = HashMap::new();
        let manifest_entries = match profile {
            AsicContainerProfile::AsicS => Vec::new(),
            AsicContainerProfile::AsicE => {
                if !has_manifest {
                    return Err(AsicError::new(
                        AsicFailureKind::ManifestMismatch,
                        "CXML_ASIC_E_MISSING_MANIFEST",
                    ));
                }
                let mf_buf = self.zip.read_entry_bytes(MANIFEST_ENTRY_PATH)?;
                if mf_buf.len() > self.limits.max_manifest_bytes {
                    return Err(AsicError::new(
                        AsicFailureKind::ManifestMismatch,
                        "CXML_ASIC_MANIFEST_TOO_LARGE",
                    ));
                }
                let parsed = parse_odf_manifest_with_limits(
                    mf_buf.as_slice(),
                    self.limits.max_path_length,
                    self.limits.zip_limits.max_entries,
                )?;
                let mf_set: HashSet<&str> = parsed.iter().map(|e| e.full_path.as_str()).collect();
                let pay_set: HashSet<&str> = payload_paths.iter().map(String::as_str).collect();
                if mf_set.len() != parsed.len() || mf_set != pay_set {
                    return Err(AsicError::new(
                        AsicFailureKind::ManifestMismatch,
                        "CXML_ASIC_MANIFEST_BIJECTION",
                    ));
                }
                for e in &parsed {
                    media_type_by_path.insert(e.full_path.clone(), e.media_type.clone());
                }
                manifest_bytes = Some(mf_buf);
                parsed
            }
        };

        // 4. Enforce strict directory entry allowlist.
        if !dir_entries.is_empty() {
            let mut allowed_dirs: HashSet<String> = HashSet::new();
            allowed_dirs.insert(META_INF_PREFIX.to_owned());
            if profile == AsicContainerProfile::AsicE {
                for p in &payload_paths {
                    let mut search_from = 0usize;
                    while let Some(rel) = p.get(search_from..).and_then(|s| s.find('/')) {
                        let slash_end = search_from.saturating_add(rel).saturating_add(1);
                        if let Some(dir) = p.get(..slash_end) {
                            allowed_dirs.insert(dir.to_owned());
                        }
                        search_from = slash_end;
                    }
                }
            }
            for d in &dir_entries {
                if !allowed_dirs.contains(d) {
                    return Err(AsicError::new(
                        AsicFailureKind::InvalidContainer,
                        "CXML_ASIC_UNEXPECTED_DIR",
                    ));
                }
            }
        }

        // 5. Build canonical RFC 3986 encoded expected reference URIs.
        let mut entry_uris: Vec<String> = Vec::with_capacity(payload_paths.len());
        let mut expected_uris: Vec<String> =
            Vec::with_capacity(payload_paths.len().saturating_add(1));
        for p in &payload_paths {
            let uri = encode_entry_path_to_reference_uri(p, self.limits.max_path_length)?;
            entry_uris.push(uri.clone());
            expected_uris.push(uri);
        }
        let manifest_uri = if profile == AsicContainerProfile::AsicE {
            let u = encode_entry_path_to_reference_uri(
                MANIFEST_ENTRY_PATH,
                self.limits.max_path_length,
            )?;
            expected_uris.push(u.clone());
            Some(u)
        } else {
            None
        };
        if expected_uris.len().saturating_add(1) > self.limits.max_references_per_signature {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_LIMIT_REFERENCES",
            ));
        }

        // 6. Extract and pre-inspect all detached signatures to discover needed digest algorithms.
        let mut extracted_sigs: Vec<(ScrubbedBuf, bool)> = Vec::new();
        let mut needed_algs: HashSet<XmlDigestAlgorithm> = HashSet::new();
        let expected_uri_set: HashSet<&str> = expected_uris.iter().map(String::as_str).collect();

        for sp in &sig_paths {
            let wrapper_bytes = self.zip.read_entry_bytes(sp)?;
            if wrapper_bytes.len() > self.limits.max_signature_file_bytes {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidSignaturesWrapper,
                    "CXML_ASIC_SIG_FILE_TOO_LARGE",
                ));
            }
            let sig_slices = parse_asic_signatures_xml_with_limit(
                wrapper_bytes.as_slice(),
                self.limits.max_signatures_per_file,
            )?;
            for sig_xml in sig_slices {
                let info = inspect_detached_binary_signature(
                    sig_xml.as_slice(),
                    &self.options.xades_options.limits,
                )?;
                let covered: HashSet<&str> = info
                    .target_references
                    .iter()
                    .map(|r| r.uri.as_str())
                    .collect();
                if expected_uri_set.iter().any(|u| !covered.contains(u)) {
                    return Err(AsicError::new(
                        AsicFailureKind::IncompleteSignatureCoverage,
                        "CXML_ASIC_INCOMPLETE_COVERAGE",
                    ));
                }
                for r in &info.target_references {
                    needed_algs.insert(r.digest_algorithm);
                }
                let has_ats = !info.archive_timestamps.is_empty();
                extracted_sigs.push((sig_xml, has_ats));
            }
        }
        if extracted_sigs.is_empty() {
            return Err(AsicError::new(
                AsicFailureKind::InvalidSignaturesWrapper,
                "CXML_ASIC_ZERO_SIGNATURES",
            ));
        }

        let alg_list: Vec<XmlDigestAlgorithm> = needed_algs.into_iter().collect();
        let any_has_ats = extracted_sigs.iter().any(|(_, ats)| *ats);

        // 7. Single-pass streaming hash over every payload entry via BoundedZipEntryReader -> DigestSink.
        let mut precomputed_digests: Vec<XadesDetachedReferenceDigest> = Vec::new();
        let mut verified_entries: Vec<AsicVerifiedEntry> = Vec::with_capacity(payload_paths.len());
        let mut ats_resources: Vec<XadesDetachedResource> = Vec::new();
        let mut total_payload_bytes: u64 = 0;

        for (idx, path) in payload_paths.iter().enumerate() {
            let uri = entry_uris.get(idx).cloned().unwrap_or_default();
            let mut reader = self.zip.open_entry_reader(path)?;
            let mut sinks: Vec<(XmlDigestAlgorithm, DigestSink)> = alg_list
                .iter()
                .map(|&alg| (alg, DigestSink::new(alg)))
                .collect();
            let mut buffered_for_ats = if any_has_ats { Some(Vec::new()) } else { None };
            let mut scratch = ScrubbedBuf::with_capacity(STREAM_CHUNK_LEN);
            scratch.extend_from_slice(&[0u8; STREAM_CHUNK_LEN]);
            let mut entry_bytes: u64 = 0;

            loop {
                let n = reader.read_chunk(scratch.as_mut_slice())?;
                if n == 0 {
                    break;
                }
                entry_bytes = entry_bytes.checked_add(n as u64).ok_or_else(|| {
                    AsicError::new(AsicFailureKind::ZipFailure, "CXML_ASIC_LIMIT_BYTES")
                })?;
                total_payload_bytes =
                    total_payload_bytes.checked_add(n as u64).ok_or_else(|| {
                        AsicError::new(AsicFailureKind::ZipFailure, "CXML_ASIC_LIMIT_BYTES")
                    })?;
                if entry_bytes > self.limits.zip_limits.max_entry_bytes
                    || total_payload_bytes > self.limits.zip_limits.max_total_bytes
                {
                    return Err(AsicError::new(
                        AsicFailureKind::ZipFailure,
                        "CXML_ASIC_LIMIT_BYTES",
                    ));
                }
                let chunk = scratch.as_slice().get(..n).unwrap_or(&[]);
                for (_, sink) in &mut sinks {
                    sink.write_canonical_bytes(chunk)?;
                }
                if let Some(ref mut buf) = buffered_for_ats {
                    buf.extend_from_slice(chunk);
                }
            }

            for (alg, sink) in sinks {
                precomputed_digests.push(XadesDetachedReferenceDigest {
                    uri: uri.clone(),
                    digest_algorithm: alg,
                    digest: sink.finish().as_ref().to_vec(),
                });
            }
            if let Some(content) = buffered_for_ats {
                ats_resources.push(XadesDetachedResource {
                    reference_uri: uri.clone(),
                    content,
                    content_kind: XadesDetachedContentKind::BinaryOctets,
                });
            }
            verified_entries.push(AsicVerifiedEntry {
                path: path.clone(),
                reference_uri: uri,
                media_type: media_type_by_path.get(path).cloned(),
                byte_length: entry_bytes,
            });
        }

        if let (Some(mf_buf), Some(mf_uri)) = (manifest_bytes.as_ref(), manifest_uri.as_ref()) {
            for &alg in &alg_list {
                precomputed_digests.push(XadesDetachedReferenceDigest {
                    uri: mf_uri.clone(),
                    digest_algorithm: alg,
                    digest: alg.digest_bytes(mf_buf.as_slice()),
                });
            }
            if any_has_ats {
                ats_resources.push(XadesDetachedResource {
                    reference_uri: mf_uri.clone(),
                    content: mf_buf.as_slice().to_vec(),
                    content_kind: XadesDetachedContentKind::BinaryOctets,
                });
            }
        }

        // 8. Verify every signature against trust policy and enforce cross-file unique Signature/@Id.
        let mut results = Vec::with_capacity(extracted_sigs.len());
        let mut seen_signature_ids: HashSet<String> = HashSet::new();
        for (sig_xml, has_ats) in &extracted_sigs {
            let res = if *has_ats {
                verify_xades_detached(
                    sig_xml.as_slice(),
                    &ats_resources,
                    self.options.signer_trust_policy,
                    self.options.xades_options,
                )?
            } else {
                verify_xades_detached_binary_prehashed(
                    sig_xml.as_slice(),
                    &expected_uris,
                    &precomputed_digests,
                    self.options.signer_trust_policy,
                    self.options.xades_options,
                )?
            };
            if !res.signature_id.is_empty() && !seen_signature_ids.insert(res.signature_id.clone())
            {
                return Err(AsicError::new(
                    AsicFailureKind::InvalidSignaturesWrapper,
                    "CXML_ASIC_DUPLICATE_SIGNATURE_ID",
                ));
            }
            results.push(res);
        }

        self.verified_path_set = payload_paths.iter().cloned().collect();
        self.verified_entries = Some(verified_entries);
        self.verified_result = Some(AsicVerificationResult {
            profile,
            media_type,
            payload_paths,
            manifest_entries,
            signatures: results,
        });
        self.verified_result
            .as_ref()
            .ok_or_else(|| AsicError::new(AsicFailureKind::InvalidContainer, "CXML_ASIC_INTERNAL"))
    }

    /// Returns verified payload entry descriptors once [`Self::verify`] has succeeded.
    #[must_use]
    pub fn verified_entries(&self) -> Option<&[AsicVerifiedEntry]> {
        self.verified_entries.as_deref()
    }

    /// Reads the raw bytes of a verified payload entry. Fails closed if [`Self::verify`] has not
    /// succeeded or if `path` is not a verified payload entry.
    pub fn read_verified_entry_bytes(&mut self, path: &str) -> Result<ScrubbedBuf, AsicError> {
        if self.verified_result.is_none() {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_NOT_VERIFIED",
            ));
        }
        if !self.verified_path_set.contains(path) {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_ENTRY_NOT_VERIFIED",
            ));
        }
        self.zip.read_entry_bytes(path).map_err(AsicError::from)
    }
}

/// Creates a signed ETSI `ASiC-S` container with exactly one root-level payload file.
pub fn create_asic_s(
    data_object: &AsicDataObject,
    signer: &dyn XmlDigestSigner,
    signer_cert_der: &[u8],
    xades_opts: &XadesSigningOptions,
    zip_limits: XmlZipPackageLimits,
) -> Result<ScrubbedBuf, AsicError> {
    zip_limits.validate()?;
    if zip_limits.max_entries < 3 {
        return Err(AsicError::new(
            AsicFailureKind::ZipFailure,
            "CXML_ZIP_LIMIT_ENTRIES",
        ));
    }
    if data_object
        .entry_path
        .eq_ignore_ascii_case(MIMETYPE_ENTRY_PATH)
        || is_meta_inf_path(&data_object.entry_path)
    {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_S_INVALID_PATH",
        ));
    }
    let _ = validate_entry_path(&data_object.entry_path, zip_limits.max_path_length, false)?;
    let _ = validate_zip_entry_path(&data_object.entry_path, &zip_limits)?;
    let encoded_uri =
        encode_entry_path_to_reference_uri(&data_object.entry_path, zip_limits.max_path_length)?;
    let detached = vec![XadesDetachedResource {
        reference_uri: encoded_uri,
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
    zip_limits.validate()?;
    if data_objects.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_E_EMPTY",
        ));
    }
    // Pre-validate total entry count (`mimetype` + payloads + `manifest.xml` + `signatures.xml`),
    // nested archive extensions, and case-colliding paths BEFORE signing.
    if data_objects.len().saturating_add(3) > zip_limits.max_entries {
        return Err(AsicError::new(
            AsicFailureKind::ZipFailure,
            "CXML_ZIP_LIMIT_ENTRIES",
        ));
    }
    let mut seen_keys = HashSet::with_capacity(data_objects.len());
    let mut manifest_entries = Vec::with_capacity(data_objects.len());
    let mut detached = Vec::with_capacity(data_objects.len().saturating_add(1));
    for obj in data_objects {
        if is_meta_inf_path(&obj.entry_path)
            || obj.entry_path.eq_ignore_ascii_case(MIMETYPE_ENTRY_PATH)
        {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_E_RESERVED_PATH",
            ));
        }
        let _ = validate_entry_path(&obj.entry_path, zip_limits.max_path_length, true)?;
        let _ = validate_zip_entry_path(&obj.entry_path, &zip_limits)?;
        if !seen_keys.insert(zip_collision_key(&obj.entry_path)) {
            return Err(AsicError::new(
                AsicFailureKind::ZipFailure,
                "CXML_ZIP_DUP_ENTRY",
            ));
        }
        validate_media_type(&obj.media_type)?;
        let encoded_uri =
            encode_entry_path_to_reference_uri(&obj.entry_path, zip_limits.max_path_length)?;
        manifest_entries.push(AsicManifestEntry {
            full_path: obj.entry_path.clone(),
            media_type: obj.media_type.clone(),
        });
        detached.push(XadesDetachedResource {
            reference_uri: encoded_uri,
            content: obj.content.clone(),
            content_kind: XadesDetachedContentKind::BinaryOctets,
        });
    }
    let manifest_xml = write_odf_manifest(ASIC_E_MEDIA_TYPE, &manifest_entries)?;
    detached.push(XadesDetachedResource {
        reference_uri: encode_entry_path_to_reference_uri(
            MANIFEST_ENTRY_PATH,
            zip_limits.max_path_length,
        )?,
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
    let mut reader = AsicContainerReader::open(archive_bytes, options)?;
    Ok(reader.verify()?.clone())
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
