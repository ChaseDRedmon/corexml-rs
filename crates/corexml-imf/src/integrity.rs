//! O(1)-heap streaming MXF/asset fixity verifier backed by `aws-lc-rs`.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, SHA256, SHA384, SHA512};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use zeroize::Zeroizing;

use crate::models::{
    ImfAssetMap, ImfAssetVerificationResult, ImfDigestResult, ImfError, ImfHashAlgorithm,
    ImfOptions, ImfPackageVerificationReport, ImfPackingList, ImfPackingListAsset,
};
use crate::path::resolve_asset_path;

// corexml-lint: allow(CXML9009) -- SMPTE IMF legacy-SHA1 denylist/opt-in URI constant
const SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

/// O(1)-heap streaming fixity verifier for SMPTE IMF packages.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImfIntegrityVerifier;

impl ImfIntegrityVerifier {
    /// Computes a streaming cryptographic digest (SHA-256 / SHA-384 / SHA-512) using O(1) heap.
    pub fn compute_asset_digest<R: Read>(
        mut reader: R,
        algorithm: ImfHashAlgorithm,
        options: &ImfOptions,
    ) -> Result<ImfDigestResult, ImfError> {
        let alg = match algorithm {
            ImfHashAlgorithm::Sha256 => &SHA256,
            ImfHashAlgorithm::Sha384 => &SHA384,
            ImfHashAlgorithm::Sha512 => &SHA512,
        };
        let buf_len = options.hash_buffer_bytes.clamp(4_096, 16 * 1024 * 1024);
        let mut buf = Zeroizing::new(vec![0u8; buf_len]);
        let mut ctx = Context::new(alg);
        let mut total_bytes = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|_| ImfError::new("IMF_IO_ERROR", "Failed reading asset stream."))?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                ctx.update(chunk);
            }
            total_bytes = total_bytes.saturating_add(u64::try_from(n).unwrap_or(0));
        }
        let digest = ctx.finish();
        let bytes = digest.as_ref().to_vec();
        let b64 = BASE64_STD.encode(&bytes);
        Ok(ImfDigestResult {
            algorithm,
            digest: bytes,
            base64_digest: b64,
            bytes_hashed: total_bytes,
        })
    }

    /// Isolated legacy SHA-1 non-cryptographic bit-rot check.
    ///
    /// Fails closed unless BOTH `acknowledge_non_cryptographic_use == true` AND
    /// `options.allow_legacy_sha1_bit_rot_check == true`. Never grants XMLDSig trust.
    pub fn verify_legacy_sha1_bit_rot_non_cryptographic<R: Read>(
        mut reader: R,
        expected_base64_sha1: &str,
        acknowledge_non_cryptographic_use: bool,
        options: &ImfOptions,
    ) -> Result<bool, ImfError> {
        if !acknowledge_non_cryptographic_use || !options.allow_legacy_sha1_bit_rot_check {
            return Err(ImfError::new(
                "IMF_LEGACY_SHA1_DISABLED",
                "Legacy SHA-1 bit-rot check requires explicit double opt-in.",
            ));
        }
        let expected = BASE64_STD
            .decode(expected_base64_sha1.trim())
            .map_err(|_| {
                ImfError::new(
                    "IMF_INVALID_DIGEST_BASE64",
                    "Invalid Base64 value in expected SHA-1 digest.",
                )
            })?;
        let buf_len = options.hash_buffer_bytes.clamp(4_096, 16 * 1024 * 1024);
        let mut buf = Zeroizing::new(vec![0u8; buf_len]);
        let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|_| ImfError::new("IMF_IO_ERROR", "Failed reading asset stream."))?;
            if n == 0 {
                break;
            }
            if let Some(chunk) = buf.get(..n) {
                ctx.update(chunk);
            }
        }
        let actual = ctx.finish();
        Ok(verify_slices_are_equal(actual.as_ref(), &expected).is_ok())
    }

    /// Verifies every asset declared in `pkl` against physical files confined to `imp_root`.
    pub fn verify_packing_list(
        imp_root: &Path,
        asset_map: &ImfAssetMap,
        pkl: &ImfPackingList,
        options: &ImfOptions,
    ) -> Result<ImfPackageVerificationReport, ImfError> {
        let mut results = Vec::with_capacity(pkl.assets.len());
        for pkl_asset in &pkl.assets {
            results.push(Self::verify_packing_list_asset(
                imp_root, asset_map, pkl_asset, options,
            )?);
        }
        Ok(ImfPackageVerificationReport {
            packing_list_id: pkl.id.clone(),
            results,
        })
    }

    /// Verifies a single PKL asset entry against its mapped file confined beneath `imp_root`.
    pub fn verify_packing_list_asset(
        imp_root: &Path,
        asset_map: &ImfAssetMap,
        pkl_asset: &ImfPackingListAsset,
        options: &ImfOptions,
    ) -> Result<ImfAssetVerificationResult, ImfError> {
        let Some(mapped) = asset_map.assets.iter().find(|a| a.id == pkl_asset.id) else {
            return Ok(ImfAssetVerificationResult {
                asset_id: pkl_asset.id.clone(),
                is_valid: false,
                is_legacy_non_cryptographic_check: false,
                failure_reason: Some("Asset ID not found in ASSETMAP.".to_owned()),
                bytes_hashed: 0,
                expected_base64: pkl_asset.hash_base64.clone(),
                actual_base64: None,
            });
        };
        let Some(chunk) = mapped.chunks.first() else {
            return Ok(ImfAssetVerificationResult {
                asset_id: pkl_asset.id.clone(),
                is_valid: false,
                is_legacy_non_cryptographic_check: false,
                failure_reason: Some("Asset entry contains no file chunks.".to_owned()),
                bytes_hashed: 0,
                expected_base64: pkl_asset.hash_base64.clone(),
                actual_base64: None,
            });
        };

        let resolved = resolve_asset_path(imp_root, &chunk.path)?;
        let file = File::open(&resolved).map_err(|_| {
            ImfError::new(
                "IMF_ASSET_MISSING",
                format!("Mapped asset file '{}' was not found.", chunk.path),
            )
        })?;
        let file_len = file
            .metadata()
            .map_err(|_| ImfError::new("IMF_IO_ERROR", "Failed reading asset metadata."))?
            .len();

        let alg_uri = pkl_asset.hash_algorithm_uri.trim();
        let is_legacy_sha1 = alg_uri.eq_ignore_ascii_case(SHA1_URI);
        if is_legacy_sha1 {
            let matches = Self::verify_legacy_sha1_bit_rot_non_cryptographic(
                file,
                &pkl_asset.hash_base64,
                options.allow_legacy_sha1_bit_rot_check,
                options,
            )?;
            let size_ok = file_len == pkl_asset.size;
            return Ok(ImfAssetVerificationResult {
                asset_id: pkl_asset.id.clone(),
                is_valid: matches && size_ok,
                is_legacy_non_cryptographic_check: true,
                failure_reason: if !size_ok {
                    Some("Asset size mismatch.".to_owned())
                } else if !matches {
                    Some("Legacy SHA-1 bit-rot checksum mismatch.".to_owned())
                } else {
                    None
                },
                bytes_hashed: file_len,
                expected_base64: pkl_asset.hash_base64.clone(),
                actual_base64: None,
            });
        }

        let alg = if alg_uri.eq_ignore_ascii_case(SHA256_URI) {
            ImfHashAlgorithm::Sha256
        } else if alg_uri.eq_ignore_ascii_case(SHA384_URI) {
            ImfHashAlgorithm::Sha384
        } else if alg_uri.eq_ignore_ascii_case(SHA512_URI) {
            ImfHashAlgorithm::Sha512
        } else {
            return Err(ImfError::new(
                "IMF_UNSUPPORTED_HASH_ALGORITHM",
                format!("Unsupported PKL digest algorithm URI '{alg_uri}'."),
            ));
        };

        let digest_res = Self::compute_asset_digest(file, alg, options)?;
        let expected = BASE64_STD
            .decode(pkl_asset.hash_base64.trim())
            .map_err(|_| {
                ImfError::new(
                    "IMF_INVALID_DIGEST_BASE64",
                    "Invalid Base64 value in PKL <Hash>.",
                )
            })?;
        let digest_ok = verify_slices_are_equal(&digest_res.digest, &expected).is_ok();
        let size_ok = digest_res.bytes_hashed == pkl_asset.size;
        Ok(ImfAssetVerificationResult {
            asset_id: pkl_asset.id.clone(),
            is_valid: digest_ok && size_ok,
            is_legacy_non_cryptographic_check: false,
            failure_reason: if !size_ok {
                Some("Asset byte length mismatch.".to_owned())
            } else if !digest_ok {
                Some("Asset cryptographic digest mismatch.".to_owned())
            } else {
                None
            },
            bytes_hashed: digest_res.bytes_hashed,
            expected_base64: pkl_asset.hash_base64.clone(),
            actual_base64: Some(digest_res.base64_digest),
        })
    }
}
