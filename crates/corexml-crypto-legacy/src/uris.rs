//! Algorithm URIs hosted exclusively inside the quarantined `corexml-crypto-legacy` crate.

/// Legacy XMLDSig RSA with SHA-1 (`http://www.w3.org/2000/09/xmldsig#rsa-sha1`).
pub const LEGACY_RSA_SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#rsa-sha1";

/// Legacy XMLDSig SHA-1 digest (`http://www.w3.org/2000/09/xmldsig#sha1`).
pub const LEGACY_SHA1_URI: &str = "http://www.w3.org/2000/09/xmldsig#sha1";

/// Legacy XML Encryption AES-256-CBC with ISO 10126 padding.
pub const LEGACY_AES256_CBC_URI: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";

/// Legacy XML Encryption AES-128-CBC with ISO 10126 padding.
pub const LEGACY_AES128_CBC_URI: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";

/// Legacy XML Encryption RSAES-PKCS1-v1_5 key transport.
pub const LEGACY_RSA_15_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

/// Legacy XML Encryption RSA-OAEP-MGF1P with SHA-1.
pub const LEGACY_RSA_OAEP_MGF1P_URI: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";

/// Stage-2 classical mirror URI for RSA-SHA256 (`RSA >= 2048`).
pub const STAGE2_RSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";

/// Stage-2 classical mirror URI for ECDSA-SHA256 (NIST P-256).
pub const STAGE2_ECDSA_SHA256_URI: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";

/// Stage-2 classical mirror URI for AES-128-GCM.
pub const STAGE2_AES128_GCM_URI: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
