//! ETSI EN 319 162-1 V1.1.1 ASiC path, `META-INF/signatures*.xml`, RFC 3986 reference URI,
//! and RFC 2045 media-type codec ported from `CoreXml.Packaging.Asic/AsicUriCodec.cs`.

use crate::constants::{DEFAULT_SIGNATURES_ENTRY_PATH, META_INF_PREFIX};
use crate::models::{AsicContainerProfile, AsicError, AsicFailureKind};

const MAX_ENCODED_URI_LEN: usize = 2_048;

/// Returns `true` when `path` is `META-INF` or starts with `META-INF/` (ASCII case-insensitive).
#[must_use]
pub fn is_meta_inf_path(path: &str) -> bool {
    path.eq_ignore_ascii_case("META-INF")
        || path
            .get(..META_INF_PREFIX.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(META_INF_PREFIX))
}

/// Returns `true` when `path` is a permitted ETSI EN 319 162-1 XAdES signature file path for
/// `profile` (`META-INF/signatures.xml` only for ASiC-S; `META-INF/signatures*.xml` directly
/// under `META-INF/` with safe ASCII filename characters for ASiC-E).
#[must_use]
pub fn is_allowed_signature_entry_path(path: &str, profile: AsicContainerProfile) -> bool {
    if profile == AsicContainerProfile::AsicS {
        return path == DEFAULT_SIGNATURES_ENTRY_PATH;
    }
    let Some(file_name) = path.strip_prefix(META_INF_PREFIX) else {
        return false;
    };
    if !file_name.starts_with("signatures")
        || !file_name.ends_with(".xml")
        || file_name.contains('/')
    {
        return false;
    }
    file_name.bytes().all(is_safe_filename_byte)
}

/// Validates an archive entry path against ETSI EN 319 162-1 confinement and layout rules.
pub fn validate_entry_path(
    path: &str,
    max_path_len: usize,
    allow_subdirectories: bool,
) -> Result<&str, AsicError> {
    if path.is_empty() {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_EMPTY_PATH",
        ));
    }
    if path.len() > max_path_len {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_PATH_TOO_LONG",
        ));
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_INVALID_PATH",
        ));
    }
    if path.contains('\\') || path.contains('\0') || path.contains("//") {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_INVALID_PATH",
        ));
    }
    if path.chars().any(char::is_control) {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_INVALID_PATH",
        ));
    }
    if !allow_subdirectories && path.contains('/') {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_ASICS_SUBDIR_FORBIDDEN",
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_INVALID_PATH",
            ));
        }
        let bytes = seg.as_bytes();
        if bytes.len() >= 2
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
        {
            return Err(AsicError::new(
                AsicFailureKind::InvalidContainer,
                "CXML_ASIC_INVALID_PATH",
            ));
        }
    }
    Ok(path)
}

/// Encodes a validated ASiC archive entry path to an RFC 3986 percent-encoded `<ds:Reference/@URI>`.
pub fn encode_entry_path_to_reference_uri(
    normalized_entry_path: &str,
    max_path_len: usize,
) -> Result<String, AsicError> {
    let _ = validate_entry_path(normalized_entry_path, max_path_len, true)?;
    let mut out = String::with_capacity(normalized_entry_path.len().saturating_add(16));
    for b in normalized_entry_path.bytes() {
        if b == b'/' || is_rfc3986_unreserved(b) || is_safe_sub_delim(b) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    if out.len() > MAX_ENCODED_URI_LEN {
        return Err(AsicError::new(
            AsicFailureKind::InvalidContainer,
            "CXML_ASIC_URI_TOO_LONG",
        ));
    }
    Ok(out)
}

/// Validates an RFC 2045 `type/subtype` media type string for ODF 1.2 manifests.
pub fn validate_media_type(media_type: &str) -> Result<(), AsicError> {
    if media_type.trim().is_empty() || media_type.len() > 255 {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_INVALID_MEDIA_TYPE",
        ));
    }
    let Some((ty, sub)) = media_type.split_once('/') else {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_INVALID_MEDIA_TYPE",
        ));
    };
    if ty.is_empty()
        || sub.is_empty()
        || sub.contains('/')
        || !ty.bytes().all(is_media_type_token_byte)
        || !sub.bytes().all(is_media_type_token_byte)
    {
        return Err(AsicError::new(
            AsicFailureKind::ManifestMismatch,
            "CXML_ASIC_INVALID_MEDIA_TYPE",
        ));
    }
    Ok(())
}

const fn is_safe_filename_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

const fn is_rfc3986_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

const fn is_safe_sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

const fn is_media_type_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
        )
}

const fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}
