//! Namespace URI constants and profile detection for ISO 19115-3 (2023 and legacy) and
//! ISO 19139 (`gmd`) metadata documents.

/// Identifies the ISO 19115 / 19139 metadata namespace family detected on a document root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Iso19115Profile {
    /// Unrecognized or unsupported metadata namespace.
    #[default]
    Unknown,
    /// ISO 19115-3 using 2023 `https://schemas.isotc211.org/19115/-3/...` namespace URIs.
    Iso19115Part3Edition2023,
    /// ISO 19115-3 using legacy `http://standards.iso.org/iso/19115/-3/...` namespace URIs.
    Iso19115Part3Legacy,
    /// Legacy ISO 19139 using `http://www.isotc211.org/2005/gmd`.
    Iso19139Gmd,
}

/// ISO 19115-3 2023 `mdb` namespace URI.
pub const MDB_2023: &str = "https://schemas.isotc211.org/19115/-3/mdb/1.0";
/// ISO 19115-3 2023 `mdb/2.0` namespace URI.
pub const MDB_2023_20: &str = "https://schemas.isotc211.org/19115/-3/mdb/2.0";
/// ISO 19115-3 2023 `mri` namespace URI.
pub const MRI_2023: &str = "https://schemas.isotc211.org/19115/-3/mri/1.0";
/// ISO 19115-3 2023 `cit` namespace URI.
pub const CIT_2023: &str = "https://schemas.isotc211.org/19115/-3/cit/2.0";
/// ISO 19115-3 2023 `gco` namespace URI.
pub const GCO_2023: &str = "https://schemas.isotc211.org/19115/-3/gco/1.0";
/// ISO 19115-3 2023 `mcc` namespace URI.
pub const MCC_2023: &str = "https://schemas.isotc211.org/19115/-3/mcc/1.0";
/// ISO 19115-3 2023 `gex` namespace URI.
pub const GEX_2023: &str = "https://schemas.isotc211.org/19115/-3/gex/1.0";
/// ISO 19115-3 2023 `mrs` namespace URI.
pub const MRS_2023: &str = "https://schemas.isotc211.org/19115/-3/mrs/1.0";
/// ISO 19115-3 2023 `mrd` namespace URI.
pub const MRD_2023: &str = "https://schemas.isotc211.org/19115/-3/mrd/1.0";
/// ISO 19115-3 2023 `mrl` namespace URI.
pub const MRL_2023: &str = "https://schemas.isotc211.org/19115/-3/mrl/1.0";

/// ISO 19115-3 legacy `mdb/2.0` namespace URI.
pub const MDB_LEGACY_20: &str = "http://standards.iso.org/iso/19115/-3/mdb/2.0";
/// ISO 19115-3 legacy `mdb/1.0` namespace URI.
pub const MDB_LEGACY_10: &str = "http://standards.iso.org/iso/19115/-3/mdb/1.0";
/// ISO 19115-3 legacy `mri/1.0` namespace URI.
pub const MRI_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/mri/1.0";
/// ISO 19115-3 legacy `cit/2.0` namespace URI.
pub const CIT_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/cit/2.0";
/// ISO 19115-3 legacy `gco/1.0` namespace URI.
pub const GCO_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/gco/1.0";
/// ISO 19115-3 legacy `mcc/1.0` namespace URI.
pub const MCC_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/mcc/1.0";
/// ISO 19115-3 legacy `gex/1.0` namespace URI.
pub const GEX_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/gex/1.0";
/// ISO 19115-3 legacy `mrs/1.0` namespace URI.
pub const MRS_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/mrs/1.0";
/// ISO 19115-3 legacy `mrd/1.0` namespace URI.
pub const MRD_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/mrd/1.0";
/// ISO 19115-3 legacy `mrl/1.0` namespace URI.
pub const MRL_LEGACY: &str = "http://standards.iso.org/iso/19115/-3/mrl/1.0";

/// Legacy ISO 19139 `gmd` namespace URI.
pub const GMD: &str = "http://www.isotc211.org/2005/gmd";
/// Legacy ISO 19139 `gco` namespace URI.
pub const GCO_19139: &str = "http://www.isotc211.org/2005/gco";
/// Legacy ISO 19139 `gmx` namespace URI.
pub const GMX: &str = "http://www.isotc211.org/2005/gmx";
/// Legacy ISO 19139 `srv` namespace URI.
pub const SRV: &str = "http://www.isotc211.org/2005/srv";

/// Detects the ISO 19115/19139 profile from a root element namespace URI.
#[must_use]
pub fn detect_profile(root_namespace_uri: Option<&str>) -> Iso19115Profile {
    let Some(ns) = root_namespace_uri else {
        return Iso19115Profile::Unknown;
    };
    if ns.is_empty() {
        return Iso19115Profile::Unknown;
    }

    if ns.starts_with("https://schemas.isotc211.org/19115/-3/")
        || ns.starts_with("http://schemas.isotc211.org/19115/-3/")
    {
        return Iso19115Profile::Iso19115Part3Edition2023;
    }

    if ns.starts_with("http://standards.iso.org/iso/19115/-3/")
        || ns.starts_with("https://standards.iso.org/iso/19115/-3/")
    {
        return Iso19115Profile::Iso19115Part3Legacy;
    }

    if ns == GMD {
        return Iso19115Profile::Iso19139Gmd;
    }

    Iso19115Profile::Unknown
}
