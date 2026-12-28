//! Well-known ETSI EN 319 162-1 V1.1.1 ASiC and OASIS ODF 1.2 manifest constants.

/// ASCII media type stored in `mimetype` for ASiC-S containers.
pub const ASIC_S_MEDIA_TYPE: &str = "application/vnd.etsi.asic-s+zip";
/// ASCII media type stored in `mimetype` for ASiC-E containers.
pub const ASIC_E_MEDIA_TYPE: &str = "application/vnd.etsi.asic-e+zip";
/// ETSI ASiC v1.2.1 XML namespace URI.
pub const ASIC_NS: &str = "http://uri.etsi.org/02918/v1.2.1#";
/// OASIS OpenDocument v1.2 manifest XML namespace URI.
pub const ODF_MANIFEST_NS: &str = "urn:oasis:names:tc:opendocument:xmlns:manifest:1.0";
/// W3C XMLDSig namespace URI.
pub const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
/// Required stored-first entry path for container media type identification.
pub const MIMETYPE_ENTRY_PATH: &str = "mimetype";
/// Required manifest entry path for ASiC-E containers.
pub const MANIFEST_ENTRY_PATH: &str = "META-INF/manifest.xml";
/// Default XAdES signatures container entry path.
pub const DEFAULT_SIGNATURES_ENTRY_PATH: &str = "META-INF/signatures.xml";
/// Prefix for ASiC metadata entries.
pub(crate) const META_INF_PREFIX: &str = "META-INF/";
