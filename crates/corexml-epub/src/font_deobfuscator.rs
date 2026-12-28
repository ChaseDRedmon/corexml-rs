//! Strictly **non-cryptographic** EPUB 3.3 OCF §7.4 font de-obfuscation helpers.
//!
//! Neither IDPF SHA-1 prefix masking nor Adobe UUID prefix masking provides cryptographic
//! confidentiality, integrity, authentication, or DRM protection. These routines are isolated in
//! `corexml-epub` and never weaken `corexml-crypto`.

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};

use crate::error::{EpubError, EpubFailureKind};

/// EPUB 3.3 OCF IDPF non-cryptographic font obfuscation algorithm URI.
pub const IDPF_ALGORITHM_URI: &str = "http://www.idpf.org/2008/embedding";
/// Adobe non-cryptographic font obfuscation algorithm URI.
pub const ADOBE_ALGORITHM_URI: &str = "http://ns.adobe.com/pdf/enc#RC";
/// Number of leading bytes XOR-masked by the IDPF font obfuscation scheme.
pub const IDPF_PREFIX_LENGTH: usize = 1040;
/// Number of leading bytes XOR-masked by the Adobe font obfuscation scheme.
pub const ADOBE_PREFIX_LENGTH: usize = 1024;

/// Derives the 20-byte IDPF non-cryptographic mask key (OCF §7.4.1) by stripping ASCII whitespace
/// and computing SHA-1 over the UTF-8 bytes of `unique_identifier`.
pub fn derive_idpf_mask_key(unique_identifier: &str) -> Result<[u8; 20], EpubError> {
    if unique_identifier.is_empty() {
        return Err(EpubError::new(
            EpubFailureKind::InvalidFontDeobfuscationInput,
            "Unique identifier is required for IDPF font de-obfuscation.",
            None,
        ));
    }
    let normalized: String = unique_identifier
        .chars()
        .filter(|&c| !matches!(c, ' ' | '\t' | '\n' | '\r'))
        .collect();
    if normalized.is_empty() {
        return Err(EpubError::new(
            EpubFailureKind::InvalidFontDeobfuscationInput,
            "Unique identifier contains only whitespace.",
            None,
        ));
    }
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, normalized.as_bytes());
    let mut key = [0u8; 20];
    key.copy_from_slice(hash.as_ref());
    Ok(key)
}

/// Derives the 16-byte Adobe non-cryptographic mask key by stripping optional `urn:uuid:`,
/// hyphens, and ASCII whitespace, then decoding exactly 32 hexadecimal digits.
pub fn derive_adobe_mask_key(unique_identifier: &str) -> Result<[u8; 16], EpubError> {
    if unique_identifier.is_empty() {
        return Err(EpubError::new(
            EpubFailureKind::InvalidFontDeobfuscationInput,
            "Unique identifier is required for Adobe font de-obfuscation.",
            None,
        ));
    }
    let mut trimmed = unique_identifier.trim();
    if trimmed.len() >= 9
        && trimmed
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("urn:uuid:"))
    {
        trimmed = trimmed.get(9..).unwrap_or("");
    }

    let mut hex_bytes = [0u8; 32];
    let mut count = 0usize;
    for b in trimmed.bytes() {
        if matches!(b, b'-' | b' ' | b'\t' | b'\n' | b'\r') {
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => {
                return Err(EpubError::new(
                    EpubFailureKind::InvalidFontDeobfuscationInput,
                    "Adobe font de-obfuscation identifier must contain 32 hexadecimal digits.",
                    None,
                ));
            }
        };
        if let Some(slot) = hex_bytes.get_mut(count) {
            *slot = val;
            count = count.saturating_add(1);
        } else {
            return Err(EpubError::new(
                EpubFailureKind::InvalidFontDeobfuscationInput,
                "Adobe font de-obfuscation identifier exceeds 32 hexadecimal digits.",
                None,
            ));
        }
    }
    if count != 32 {
        return Err(EpubError::new(
            EpubFailureKind::InvalidFontDeobfuscationInput,
            "Adobe font de-obfuscation identifier must contain exactly 32 hexadecimal digits.",
            None,
        ));
    }

    let mut key = [0u8; 16];
    for (i, dst) in key.iter_mut().enumerate() {
        let hi = hex_bytes.get(i * 2).copied().unwrap_or(0);
        let lo = hex_bytes.get(i * 2 + 1).copied().unwrap_or(0);
        *dst = (hi << 4) | lo;
    }
    Ok(key)
}

/// Applies the reversible IDPF 20-byte XOR mask in place over the first 1,040 bytes.
pub fn apply_idpf_mask(font_bytes: &mut [u8], unique_identifier: &str) -> Result<(), EpubError> {
    let key = derive_idpf_mask_key(unique_identifier)?;
    apply_repeating_xor_prefix(font_bytes, &key, IDPF_PREFIX_LENGTH);
    Ok(())
}

/// Applies the reversible Adobe 16-byte XOR mask in place over the first 1,024 bytes.
pub fn apply_adobe_mask(font_bytes: &mut [u8], unique_identifier: &str) -> Result<(), EpubError> {
    let key = derive_adobe_mask_key(unique_identifier)?;
    apply_repeating_xor_prefix(font_bytes, &key, ADOBE_PREFIX_LENGTH);
    Ok(())
}

/// Returns a de-obfuscated copy of an IDPF-obfuscated font resource.
pub fn deobfuscate_idpf(
    obfuscated_font: &[u8],
    unique_identifier: &str,
) -> Result<Vec<u8>, EpubError> {
    let mut out = obfuscated_font.to_vec();
    apply_idpf_mask(&mut out, unique_identifier)?;
    Ok(out)
}

/// Returns a de-obfuscated copy of an Adobe-obfuscated font resource.
pub fn deobfuscate_adobe(
    obfuscated_font: &[u8],
    unique_identifier: &str,
) -> Result<Vec<u8>, EpubError> {
    let mut out = obfuscated_font.to_vec();
    apply_adobe_mask(&mut out, unique_identifier)?;
    Ok(out)
}

/// Dispatches strictly to IDPF or Adobe non-cryptographic font de-obfuscation; rejects all other
/// algorithm URIs (including DRM/encryption algorithms) fail-closed.
pub fn deobfuscate(
    obfuscated_font: &[u8],
    algorithm_uri: &str,
    unique_identifier: &str,
) -> Result<Vec<u8>, EpubError> {
    match algorithm_uri {
        IDPF_ALGORITHM_URI => deobfuscate_idpf(obfuscated_font, unique_identifier),
        ADOBE_ALGORITHM_URI => deobfuscate_adobe(obfuscated_font, unique_identifier),
        _ => Err(EpubError::new(
            EpubFailureKind::UnsupportedLegacyDrm,
            format!(
                "Algorithm '{algorithm_uri}' is not a supported non-cryptographic font de-obfuscation scheme."
            ),
            None,
        )),
    }
}

fn apply_repeating_xor_prefix(data: &mut [u8], key: &[u8], max_prefix_bytes: usize) {
    let limit = data.len().min(max_prefix_bytes);
    if let Some(prefix) = data.get_mut(..limit) {
        for (idx, byte) in prefix.iter_mut().enumerate() {
            if let Some(&k) = key.get(idx % key.len()) {
                *byte ^= k;
            }
        }
    }
}
