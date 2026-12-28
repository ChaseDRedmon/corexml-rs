//! Normative ETSI EN 319 132-1 V1.3.1, XMLDSig, CMS, RFC 3161, and RFC 6960 URIs and OIDs.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    XmlDigestAlgorithm, XmlSecurityError, XmlSecurityFailureKind, XmlSignatureAlgorithm,
};
use der::asn1::ObjectIdentifier;

/// W3C XMLDSig namespace URI.
pub const XMLDSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
/// W3C Exclusive XML Canonicalization 1.0 namespace URI.
pub const EXC_C14N_NS_URI: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
/// ETSI XAdES v1.3.2 namespace URI.
pub const XADES_132_NS_URI: &str = "http://uri.etsi.org/01903/v1.3.2#";
/// ETSI XAdES v1.4.1 namespace URI (`ArchiveTimeStamp`).
pub const XADES_141_NS_URI: &str = "http://uri.etsi.org/01903/v1.4.1#";
/// Required `<ds:Reference/@Type>` URI for `<xades:SignedProperties>`.
pub const SIGNED_PROPERTIES_REFERENCE_TYPE: &str = "http://uri.etsi.org/01903#SignedProperties";

/// CMS `id-signedData` OID.
pub const SIGNED_DATA_OID: &str = "1.2.840.113549.1.7.2";
/// RFC 3161 `id-smime-ct-TSTInfo` OID.
pub const TST_INFO_CONTENT_TYPE_OID: &str = "1.2.840.113549.1.9.16.1.4";
/// RFC 6960 `id-pkix-ocsp-basic` OID.
pub const BASIC_OCSP_RESPONSE_OID: &str = "1.3.6.1.5.5.7.48.1.1";
/// RFC 5280 `id-kp-timeStamping` EKU OID.
pub const TIME_STAMPING_EKU_OID: &str = "1.3.6.1.5.5.7.3.8";
/// RFC 6960 `id-kp-OCSPSigning` EKU OID.
pub const OCSP_SIGNING_EKU_OID: &str = "1.3.6.1.5.5.7.3.9";
/// X.509 Extended Key Usage extension OID (`2.5.29.37`).
pub const EXT_KEY_USAGE_OID: &str = "2.5.29.37";

/// SHA-256 OID.
pub const SHA256_OID: &str = "2.16.840.1.101.3.4.2.1";
/// SHA-384 OID.
pub const SHA384_OID: &str = "2.16.840.1.101.3.4.2.2";
/// SHA-512 OID.
pub const SHA512_OID: &str = "2.16.840.1.101.3.4.2.3";

pub(crate) const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
pub(crate) const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
pub(crate) const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
pub(crate) const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
pub(crate) const OID_MGF1: &str = "1.2.840.113549.1.1.8";
pub(crate) const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
pub(crate) const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
pub(crate) const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

/// Default synthetic TSA policy OID for offline testing and deterministic timestamp generation.
pub const DEFAULT_SYNTHETIC_TSA_POLICY_OID: &str = "1.3.6.1.4.1.55555.1.1";

pub(crate) fn digest_oid(alg: XmlDigestAlgorithm) -> &'static str {
    match alg {
        XmlDigestAlgorithm::Sha256 => SHA256_OID,
        XmlDigestAlgorithm::Sha384 => SHA384_OID,
        XmlDigestAlgorithm::Sha512 => SHA512_OID,
    }
}

pub(crate) fn parse_digest_oid(
    oid: &ObjectIdentifier,
) -> Result<XmlDigestAlgorithm, XmlSecurityError> {
    let s = oid.to_string();
    match s.as_str() {
        SHA256_OID => Ok(XmlDigestAlgorithm::Sha256),
        SHA384_OID => Ok(XmlDigestAlgorithm::Sha384),
        SHA512_OID => Ok(XmlDigestAlgorithm::Sha512),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_DIGEST",
        )),
    }
}

pub(crate) fn digest_len(alg: XmlDigestAlgorithm) -> usize {
    match alg {
        XmlDigestAlgorithm::Sha256 => 32,
        XmlDigestAlgorithm::Sha384 => 48,
        XmlDigestAlgorithm::Sha512 => 64,
    }
}

pub(crate) fn digest_for_signature(
    alg: XmlSignatureAlgorithm,
) -> Result<XmlDigestAlgorithm, XmlSecurityError> {
    if alg.is_post_quantum() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_SIG_ALG",
        ));
    }
    Ok(alg.digest_algorithm())
}

pub(crate) fn c14n_uri(alg: XmlCanonicalizationAlgorithm) -> &'static str {
    match alg {
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#"
        }
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithComments => {
            "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n10WithComments => {
            "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
            "http://www.w3.org/2006/12/xml-c14n11"
        }
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithComments => {
            "http://www.w3.org/2006/12/xml-c14n11#WithComments"
        }
    }
}

pub(crate) fn is_allowed_c14n(alg: XmlCanonicalizationAlgorithm) -> bool {
    matches!(
        alg,
        XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments
            | XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments
            | XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments
    )
}
