//! Public-key parsing, trust policies, and cloud-agnostic sync/async `XmlDigestSigner` traits
//! backed by `aws-lc-rs` (with optional `fips` mode).

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_FIXED, ECDSA_P521_SHA512_FIXED_SIGNING,
    EcdsaKeyPair, KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RSA_PSS_SHA256,
    RSA_PSS_SHA384, RSA_PSS_SHA512, RsaKeyPair, UnparsedPublicKey, VerificationAlgorithm,
};
use der::asn1::{ObjectIdentifier, UintRef};
use der::{Decode, Reader, SliceReader};
use x509_cert::Certificate;
use x509_cert::spki::SubjectPublicKeyInfoRef;
use zeroize::Zeroizing;

use crate::algorithms::XmlSignatureAlgorithm;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// Supported NIST elliptic curves for XMLDSig 1.1 ECDSA signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcCurve {
    /// NIST P-256 (`secp256r1`, 32-byte coordinates).
    P256,
    /// NIST P-384 (`secp384r1`, 48-byte coordinates).
    P384,
    /// NIST P-521 (`secp521r1`, 66-byte coordinates).
    P521,
}

impl EcCurve {
    /// Returns the fixed byte width of each ECDSA signature coordinate (`r`, `s`).
    #[must_use]
    pub const fn coord_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    /// Returns the matching [`EcCurve`] for an ECDSA [`XmlSignatureAlgorithm`].
    #[must_use]
    pub const fn for_algorithm(alg: XmlSignatureAlgorithm) -> Option<Self> {
        match alg {
            XmlSignatureAlgorithm::EcdsaP256Sha256 => Some(Self::P256),
            XmlSignatureAlgorithm::EcdsaP384Sha384 => Some(Self::P384),
            XmlSignatureAlgorithm::EcdsaP521Sha512 => Some(Self::P521),
            _ => None,
        }
    }

    /// Returns the rolling deprecation lifecycle metadata for this NIST elliptic curve.
    #[must_use]
    pub const fn lifecycle(self) -> crate::lifecycle::XmlAlgorithmLifecycleMetadata {
        use crate::XmlAlgorithmSecurityTier;
        use crate::lifecycle::{XmlAlgorithmLifecycleMetadata, XmlCryptoLifecycleStage};
        match self {
            Self::P256 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Deprecated,
                security_tier: XmlAlgorithmSecurityTier::LegacyCompat,
                replacement: Some("EcCurve::P384"),
                legacy_mirror: Some("XmlLegacyProfiles::stage2_classical_mirror_signature"),
                target_eviction_version: Some("2.0"),
                reason: "NIST P-256 is below the strict classical P-384 floor; migrate to EcCurve::P384.",
            },
            Self::P384 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: Some("3.0"),
                reason: "Active strict classical curve (NIST IR 8547 interim hardening through 2030).",
            },
            Self::P521 => XmlAlgorithmLifecycleMetadata {
                stage: XmlCryptoLifecycleStage::Active,
                security_tier: XmlAlgorithmSecurityTier::ClassicalStrong,
                replacement: None,
                legacy_mirror: None,
                target_eviction_version: Some("3.0"),
                reason: "Active strict classical curve (NIST IR 8547 interim hardening through 2030).",
            },
        }
    }
}

/// Verified public key extracted from SPKI DER, X.509 DER, or an `aws-lc-rs` key pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlPublicKey {
    /// RSA public key stored as PKCS#1 `RSAPublicKey` DER alongside its modulus bit length.
    Rsa {
        /// PKCS#1 DER (`SEQUENCE { INTEGER n, INTEGER e }`) passed to `aws-lc-rs`.
        rsa_pubkey_der: Vec<u8>,
        /// Exact RSA modulus bit length.
        modulus_bits: usize,
    },
    /// ECDSA public key stored as an uncompressed SEC1 point (`0x04 || x || y`).
    Ecdsa {
        /// NIST curve.
        curve: EcCurve,
        /// Uncompressed point bytes.
        uncompressed_point: Vec<u8>,
    },
    /// Post-quantum FIPS 204 ML-DSA raw public key.
    MlDsa {
        /// ML-DSA parameter set.
        variant: crate::pqc::MlDsaVariant,
        /// Raw FIPS 204 public key bytes.
        raw_public_key: Vec<u8>,
    },
}

impl XmlPublicKey {
    /// Parses a DER-encoded X.509 `SubjectPublicKeyInfo`.
    pub fn from_spki_der(spki_der: &[u8]) -> Result<Self, XmlSecurityError> {
        let spki = SubjectPublicKeyInfoRef::try_from(spki_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_SPKI",
            )
        })?;
        let raw_key = spki.subject_public_key.raw_bytes();
        if spki.algorithm.oid == OID_RSA_ENCRYPTION {
            let modulus_bits = rsa_modulus_bits_from_pkcs1(raw_key)?;
            Ok(Self::Rsa {
                rsa_pubkey_der: raw_key.to_vec(),
                modulus_bits,
            })
        } else if spki.algorithm.oid == OID_EC_PUBLIC_KEY {
            let params = spki.algorithm.parameters.ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_MISSING_EC_CURVE",
                )
            })?;
            let curve_oid: ObjectIdentifier = params.decode_as().map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_INVALID_EC_CURVE",
                )
            })?;
            let curve = match curve_oid {
                OID_SECP256R1 => EcCurve::P256,
                OID_SECP384R1 => EcCurve::P384,
                OID_SECP521R1 => EcCurve::P521,
                _ => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_UNSUPPORTED_EC_CURVE",
                    ));
                }
            };
            Ok(Self::Ecdsa {
                curve,
                uncompressed_point: raw_key.to_vec(),
            })
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KEY_TYPE",
            ))
        }
    }

    /// Extracts the public key from a DER-encoded X.509 certificate.
    pub fn from_x509_der(cert_der: &[u8]) -> Result<Self, XmlSecurityError> {
        let cert = Certificate::from_der(cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_CERT_DER",
            )
        })?;
        let spki_raw = cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes();
        let oid = cert.tbs_certificate.subject_public_key_info.algorithm.oid;
        if oid == OID_RSA_ENCRYPTION {
            let modulus_bits = rsa_modulus_bits_from_pkcs1(spki_raw)?;
            Ok(Self::Rsa {
                rsa_pubkey_der: spki_raw.to_vec(),
                modulus_bits,
            })
        } else if oid == OID_EC_PUBLIC_KEY {
            let params = cert
                .tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters
                .ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_MISSING_EC_CURVE",
                    )
                })?;
            let curve_oid: ObjectIdentifier = params.decode_as().map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_INVALID_EC_CURVE",
                )
            })?;
            let curve = match curve_oid {
                OID_SECP256R1 => EcCurve::P256,
                OID_SECP384R1 => EcCurve::P384,
                OID_SECP521R1 => EcCurve::P521,
                _ => {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_UNSUPPORTED_EC_CURVE",
                    ));
                }
            };
            Ok(Self::Ecdsa {
                curve,
                uncompressed_point: spki_raw.to_vec(),
            })
        } else {
            Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KEY_TYPE",
            ))
        }
    }

    /// Constructs an RSA [`XmlPublicKey`] directly from an [`RsaKeyPair`].
    pub fn from_rsa_key_pair(pair: &RsaKeyPair) -> Result<Self, XmlSecurityError> {
        let raw = pair.public_key().as_ref();
        let modulus_bits = rsa_modulus_bits_from_pkcs1(raw)?;
        Ok(Self::Rsa {
            rsa_pubkey_der: raw.to_vec(),
            modulus_bits,
        })
    }

    /// Constructs an ECDSA [`XmlPublicKey`] directly from an [`EcdsaKeyPair`].
    #[must_use]
    pub fn from_ecdsa_key_pair(curve: EcCurve, pair: &EcdsaKeyPair) -> Self {
        Self::Ecdsa {
            curve,
            uncompressed_point: pair.public_key().as_ref().to_vec(),
        }
    }

    /// Encodes this public key as canonical ASN.1 DER `SubjectPublicKeyInfo` (`SPKI`).
    pub fn to_spki_der(&self) -> Result<Vec<u8>, XmlSecurityError> {
        match self {
            Self::Rsa { rsa_pubkey_der, .. } => {
                crate::key_info::encode_rsa_spki_from_pkcs1(rsa_pubkey_der)
            }
            Self::Ecdsa {
                curve,
                uncompressed_point,
            } => crate::key_info::encode_ec_spki(*curve, uncompressed_point),
            Self::MlDsa {
                variant,
                raw_public_key,
            } => crate::key_info::encode_mldsa_spki(*variant, raw_public_key),
        }
    }

    /// Verifies `signature` over `message` using `algorithm`, enforcing minimum RSA key size
    /// and curve compatibility.
    pub fn verify_signature(
        &self,
        algorithm: XmlSignatureAlgorithm,
        min_rsa_bits: usize,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), XmlSecurityError> {
        match (self, algorithm) {
            (
                Self::Rsa {
                    rsa_pubkey_der,
                    modulus_bits,
                },
                XmlSignatureAlgorithm::RsaSha256
                | XmlSignatureAlgorithm::RsaSha384
                | XmlSignatureAlgorithm::RsaSha512
                | XmlSignatureAlgorithm::RsaPssSha256
                | XmlSignatureAlgorithm::RsaPssSha384
                | XmlSignatureAlgorithm::RsaPssSha512,
            ) => {
                if *modulus_bits < min_rsa_bits {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_RSA_KEY_TOO_SMALL",
                    ));
                }
                let verifier: &'static dyn VerificationAlgorithm = match algorithm {
                    XmlSignatureAlgorithm::RsaSha256 => &RSA_PKCS1_2048_8192_SHA256,
                    XmlSignatureAlgorithm::RsaSha384 => &RSA_PKCS1_2048_8192_SHA384,
                    XmlSignatureAlgorithm::RsaSha512 => &RSA_PKCS1_2048_8192_SHA512,
                    XmlSignatureAlgorithm::RsaPssSha256 => &RSA_PSS_2048_8192_SHA256,
                    XmlSignatureAlgorithm::RsaPssSha384 => &RSA_PSS_2048_8192_SHA384,
                    XmlSignatureAlgorithm::RsaPssSha512 => &RSA_PSS_2048_8192_SHA512,
                    _ => {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UnsupportedAlgorithm,
                            "CXML_SEC_UNSUPPORTED_SIG_ALG",
                        ));
                    }
                };
                UnparsedPublicKey::new(verifier, rsa_pubkey_der.as_slice())
                    .verify(message, signature)
                    .map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::AuthenticationFailed,
                            "CXML_SEC_SIG_VERIFY_FAILED",
                        )
                    })
            }
            (
                Self::Ecdsa {
                    curve,
                    uncompressed_point,
                },
                alg,
            ) => {
                let Some(expected_curve) = EcCurve::for_algorithm(alg) else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_KEY_ALG_MISMATCH",
                    ));
                };
                if *curve != expected_curve {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_CURVE_MISMATCH",
                    ));
                }
                if signature.len() != curve.coord_len().saturating_mul(2) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_SIG_LEN_INVALID",
                    ));
                }
                let verifier: &'static dyn VerificationAlgorithm = match curve {
                    EcCurve::P256 => &ECDSA_P256_SHA256_FIXED,
                    EcCurve::P384 => &ECDSA_P384_SHA384_FIXED,
                    EcCurve::P521 => &ECDSA_P521_SHA512_FIXED,
                };
                UnparsedPublicKey::new(verifier, uncompressed_point.as_slice())
                    .verify(message, signature)
                    .map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::AuthenticationFailed,
                            "CXML_SEC_SIG_VERIFY_FAILED",
                        )
                    })
            }
            (
                Self::MlDsa {
                    variant,
                    raw_public_key,
                },
                alg,
            ) if alg.is_post_quantum() => {
                if variant.to_signature_algorithm() != alg {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_SEC_KEY_ALG_MISMATCH",
                    ));
                }
                crate::pqc::verify_ml_dsa(*variant, raw_public_key, message, signature, &[])
            }
            (_, alg) if alg.is_post_quantum() && !crate::pqc::pq_backend_supported() => {
                Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedProvider,
                    "CXML_SEC_UNSUPPORTED_PROVIDER_MLDSA",
                ))
            }
            _ => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_KEY_ALG_MISMATCH",
            )),
        }
    }
}

fn rsa_modulus_bits_from_pkcs1(pkcs1_der: &[u8]) -> Result<usize, XmlSecurityError> {
    let mut reader = SliceReader::new(pkcs1_der).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_RSA_KEY",
        )
    })?;
    let n_uint = reader
        .sequence(|seq| {
            let n = UintRef::decode(seq)?;
            let _e = UintRef::decode(seq)?;
            Ok(n)
        })
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_RSA_KEY",
            )
        })?;
    if !reader.is_finished() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_RSA_KEY",
        ));
    }
    let bytes = n_uint.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_RSA_KEY",
        ));
    };
    let leading_zeros = first.leading_zeros() as usize;
    let total_bits = bytes.len().saturating_mul(8).saturating_sub(leading_zeros);
    Ok(total_bits)
}

/// Parsed `<ds:X509IssuerSerial>` identifier (`<ds:X509IssuerName>` + `<ds:X509SerialNumber>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlX509IssuerSerial {
    /// RFC 4514 Issuer Distinguished Name string.
    pub issuer_name: String,
    /// Decimal (or `0x`-hex) certificate serial number string.
    pub serial_number: String,
}

/// Extracted `<ds:KeyInfo>` metadata (never auto-trusted without an [`XmlTrustPolicy`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlKeyInfo {
    /// Embedded DER-encoded X.509 certificates from `<ds:X509Certificate>`.
    pub x509_certificates_der: Vec<Vec<u8>>,
    /// Optional `<ds:KeyName>` value.
    pub key_name: Option<String>,
    /// Optional raw Subject Key Identifier bytes decoded from `<ds:X509SKI>`.
    pub x509_ski: Option<Vec<u8>>,
    /// Optional parsed `<ds:X509IssuerSerial>`.
    pub x509_issuer_serial: Option<XmlX509IssuerSerial>,
    /// Optional `<ds:X509SubjectName>` value.
    pub x509_subject_name: Option<String>,
    /// Optional ASN.1 DER `SubjectPublicKeyInfo` decoded from `<ds:KeyValue>` (`RSAKeyValue`,
    /// `dsig11:ECKeyValue`, or `dsig11:DEREncodedKeyValue`).
    pub key_value_spki_der: Option<Vec<u8>>,
    /// Optional 20-byte SHA-1 certificate thumbprint decoded from WS-Security
    /// `<wsse:KeyIdentifier ValueType="...#ThumbprintSHA1">`.
    pub x509_thumbprint_sha1: Option<Vec<u8>>,
}

impl XmlKeyInfo {
    /// Creates an [`XmlKeyInfo`] carrying only DER-encoded X.509 certificates.
    #[must_use]
    pub fn from_certificates(x509_certificates_der: Vec<Vec<u8>>) -> Self {
        Self {
            x509_certificates_der,
            ..Self::default()
        }
    }
}

/// Required X.509 `KeyUsage` extension purpose requested when resolving signer verification keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum X509RequiredKeyUsage {
    /// End-entity or responder digital signature (`digitalSignature`, bit 0; default).
    #[default]
    DigitalSignature,
    /// Certificate Revocation List issuer signature (`cRLSign`, bit 6).
    CrlSign,
    /// Do not enforce a specific `KeyUsage` bit beyond CA path constraints.
    Any,
}

/// Caller-supplied fail-closed trust policy mapping `<ds:KeyInfo>` to trusted verification keys.
pub trait XmlTrustPolicy: fmt::Debug + Send + Sync {
    /// Resolves candidate trusted public keys for signature verification.
    fn resolve_verification_keys(
        &self,
        key_info: &XmlKeyInfo,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError>;

    /// Resolves candidate trusted public keys enforcing `required_usage` (e.g., `cRLSign` for
    /// offline CRL verification vs. `digitalSignature` for XMLDSig / OCSP / TSA verification).
    ///
    /// Defaults to [`Self::resolve_verification_keys`] for custom policies that do not inspect
    /// X.509 `KeyUsage` extensions directly.
    fn resolve_verification_keys_for_usage(
        &self,
        key_info: &XmlKeyInfo,
        _required_usage: X509RequiredKeyUsage,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        self.resolve_verification_keys(key_info)
    }
}

/// Trust policy accepting only an explicit static allowlist of [`XmlPublicKey`] values.
#[derive(Debug, Clone)]
pub struct StaticPublicKeyTrustPolicy {
    keys: Vec<XmlPublicKey>,
}

impl StaticPublicKeyTrustPolicy {
    /// Creates a policy trusting only `keys`.
    #[must_use]
    pub fn new(keys: Vec<XmlPublicKey>) -> Self {
        Self { keys }
    }
}

impl XmlTrustPolicy for StaticPublicKeyTrustPolicy {
    fn resolve_verification_keys(
        &self,
        _key_info: &XmlKeyInfo,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        if self.keys.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_SEC_NO_TRUSTED_KEYS",
            ));
        }
        Ok(self.keys.clone())
    }
}

/// Trust policy matching embedded `<ds:X509Certificate>` DER bytes strictly against pinned certs.
#[derive(Debug, Clone)]
pub struct PinnedCertificateTrustPolicy {
    trusted_certs_der: Vec<Vec<u8>>,
}

impl PinnedCertificateTrustPolicy {
    /// Creates a policy pinning exact DER-encoded leaf certificates.
    #[must_use]
    pub fn new(trusted_certs_der: Vec<Vec<u8>>) -> Self {
        Self { trusted_certs_der }
    }
}

impl XmlTrustPolicy for PinnedCertificateTrustPolicy {
    fn resolve_verification_keys(
        &self,
        key_info: &XmlKeyInfo,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        let mut matched = Vec::new();
        if !key_info.x509_certificates_der.is_empty() {
            for cert in &key_info.x509_certificates_der {
                if self
                    .trusted_certs_der
                    .iter()
                    .any(|p| crate::crl::ct_eq(p.as_slice(), cert.as_slice()))
                {
                    if !crate::key_info::XmlKeyInfoMatcher::matches_key_info_against_cert_der(
                        key_info,
                        cert,
                        crate::key_info::XmlKeyInfoMatchMode::PublicKey,
                    )? {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::AuthenticationFailed,
                            "CXML_KEYINFO_CONFLICTING_KEYS",
                        ));
                    }
                    matched.push(XmlPublicKey::from_x509_der(cert)?);
                }
            }
        } else if key_info.x509_ski.is_some()
            || key_info.x509_issuer_serial.is_some()
            || key_info.x509_subject_name.is_some()
            || key_info.key_value_spki_der.is_some()
            || key_info.x509_thumbprint_sha1.is_some()
        {
            for pinned in &self.trusted_certs_der {
                if crate::key_info::XmlKeyInfoMatcher::matches_key_info_against_cert_der(
                    key_info,
                    pinned,
                    crate::key_info::XmlKeyInfoMatchMode::PublicKey,
                )? {
                    matched.push(XmlPublicKey::from_x509_der(pinned)?);
                }
            }
        }
        if matched.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_SEC_UNTRUSTED_CERT",
            ));
        }
        Ok(matched)
    }
}

/// Input supplied to an [`XmlDigestSigner`] or [`AsyncXmlDigestSigner`] when signing
/// `<ds:SignedInfo>`.
#[derive(Debug, Clone, Copy)]
pub struct XmlSigningInput<'a> {
    /// Selected XMLDSig 1.1 signature algorithm.
    pub algorithm: XmlSignatureAlgorithm,
    /// Canonical UTF-8 bytes of `<ds:SignedInfo>`.
    pub canonical_signed_info: &'a [u8],
    /// Precomputed digest of `canonical_signed_info` matching `algorithm`.
    pub digest: &'a [u8],
}

/// Boxed `Send` future alias returned by [`AsyncXmlDigestSigner`].
pub type CryptoBoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Synchronous cloud-agnostic XMLDSig 1.1 signer trait.
///
/// For ECDSA algorithms, implementations MUST return fixed-width raw `r || s` bytes.
pub trait XmlDigestSigner: fmt::Debug + Send + Sync {
    /// Returns the XMLDSig 1.1 algorithm produced by this signer.
    fn algorithm(&self) -> XmlSignatureAlgorithm;

    /// Returns an optional DER-encoded X.509 certificate to embed in `<ds:KeyInfo>`.
    fn x509_certificate_der(&self) -> Option<&[u8]> {
        None
    }

    /// Returns an optional leaf-first DER-encoded X.509 certificate chain to embed inside
    /// `<ds:KeyInfo><ds:X509Data>`. When empty, callers fall back to [`Self::x509_certificate_der`].
    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &[]
    }

    /// Signs `input.canonical_signed_info` (or `input.digest`) and returns raw signature bytes.
    fn sign_signed_info(&self, input: XmlSigningInput<'_>) -> Result<Vec<u8>, XmlSecurityError>;
}

/// Asynchronous cloud-agnostic XMLDSig 1.1 signer trait (for PKCS#11 HSMs or remote KMS).
///
/// For ECDSA algorithms, implementations MUST return fixed-width raw `r || s` bytes.
pub trait AsyncXmlDigestSigner: fmt::Debug + Send + Sync {
    /// Returns the XMLDSig 1.1 algorithm produced by this signer.
    fn algorithm(&self) -> XmlSignatureAlgorithm;

    /// Returns an optional DER-encoded X.509 certificate to embed in `<ds:KeyInfo>`.
    fn x509_certificate_der(&self) -> Option<&[u8]> {
        None
    }

    /// Returns an optional leaf-first DER-encoded X.509 certificate chain to embed inside
    /// `<ds:KeyInfo><ds:X509Data>`. When empty, callers fall back to [`Self::x509_certificate_der`].
    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &[]
    }

    /// Asynchronously signs `<ds:SignedInfo>` and returns raw signature bytes.
    fn sign_signed_info_async<'a>(
        &'a self,
        input: XmlSigningInput<'a>,
    ) -> CryptoBoxFuture<'a, Result<Vec<u8>, XmlSecurityError>>;
}

/// Built-in `aws-lc-rs` RSA signer implementing both sync and async XMLDSig signer traits.
pub struct AwsLcRsaSigner {
    key_pair: RsaKeyPair,
    algorithm: XmlSignatureAlgorithm,
    x509_cert_der: Option<Vec<u8>>,
    x509_cert_chain_der: Vec<Vec<u8>>,
}

impl fmt::Debug for AwsLcRsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsLcRsaSigner")
            .field("algorithm", &self.algorithm)
            .field("has_x509_cert", &self.x509_cert_der.is_some())
            .finish_non_exhaustive()
    }
}

impl AwsLcRsaSigner {
    /// Wraps an existing [`RsaKeyPair`] for `algorithm`.
    pub fn new(
        key_pair: RsaKeyPair,
        algorithm: XmlSignatureAlgorithm,
        x509_cert_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        if !algorithm.is_rsa() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_KEY_ALG_MISMATCH",
            ));
        }
        let x509_cert_chain_der = x509_cert_der.iter().cloned().collect();
        Ok(Self {
            key_pair,
            algorithm,
            x509_cert_der,
            x509_cert_chain_der,
        })
    }

    /// Attaches a leaf-first DER-encoded X.509 certificate chain for `<ds:KeyInfo><ds:X509Data>`.
    #[must_use]
    pub fn with_x509_certificate_chain_der(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.x509_cert_der = chain.first().cloned();
        self.x509_cert_chain_der = chain;
        self
    }

    /// Loads an RSA signer from PKCS#8 DER bytes (copied into a `Zeroizing` buffer).
    pub fn from_pkcs8_der(
        algorithm: XmlSignatureAlgorithm,
        pkcs8_der: &[u8],
        x509_cert_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let secret = Zeroizing::new(pkcs8_der.to_vec());
        let pair = RsaKeyPair::from_pkcs8(secret.as_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_RSA_PKCS8",
            )
        })?;
        Self::new(pair, algorithm, x509_cert_der)
    }

    /// Returns the corresponding [`XmlPublicKey`].
    pub fn public_key(&self) -> Result<XmlPublicKey, XmlSecurityError> {
        XmlPublicKey::from_rsa_key_pair(&self.key_pair)
    }
}

impl XmlDigestSigner for AwsLcRsaSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.algorithm
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.x509_cert_chain_der
    }

    fn sign_signed_info(&self, input: XmlSigningInput<'_>) -> Result<Vec<u8>, XmlSecurityError> {
        let padding: &'static dyn aws_lc_rs::signature::RsaEncoding = match input.algorithm {
            XmlSignatureAlgorithm::RsaSha256 => &RSA_PKCS1_SHA256,
            XmlSignatureAlgorithm::RsaSha384 => &RSA_PKCS1_SHA384,
            XmlSignatureAlgorithm::RsaSha512 => &RSA_PKCS1_SHA512,
            XmlSignatureAlgorithm::RsaPssSha256 => &RSA_PSS_SHA256,
            XmlSignatureAlgorithm::RsaPssSha384 => &RSA_PSS_SHA384,
            XmlSignatureAlgorithm::RsaPssSha512 => &RSA_PSS_SHA512,
            _ => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_ALG_MISMATCH",
                ));
            }
        };
        let rng = SystemRandom::new();
        let mut sig = vec![0u8; self.key_pair.public_modulus_len()];
        self.key_pair
            .sign(padding, &rng, input.canonical_signed_info, &mut sig)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIGN_FAILED",
                )
            })?;
        Ok(sig)
    }
}

impl AsyncXmlDigestSigner for AwsLcRsaSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.algorithm
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.x509_cert_chain_der
    }

    fn sign_signed_info_async<'a>(
        &'a self,
        input: XmlSigningInput<'a>,
    ) -> CryptoBoxFuture<'a, Result<Vec<u8>, XmlSecurityError>> {
        let result = self.sign_signed_info(input);
        Box::pin(async move { result })
    }
}

/// Built-in `aws-lc-rs` ECDSA signer producing fixed-width raw `r || s` XMLDSig 1.1 signatures.
pub struct AwsLcEcdsaSigner {
    key_pair: EcdsaKeyPair,
    algorithm: XmlSignatureAlgorithm,
    curve: EcCurve,
    x509_cert_der: Option<Vec<u8>>,
    x509_cert_chain_der: Vec<Vec<u8>>,
}

impl fmt::Debug for AwsLcEcdsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsLcEcdsaSigner")
            .field("algorithm", &self.algorithm)
            .field("curve", &self.curve)
            .field("has_x509_cert", &self.x509_cert_der.is_some())
            .finish_non_exhaustive()
    }
}

impl AwsLcEcdsaSigner {
    /// Generates a fresh ECDSA key pair for `algorithm` using `aws-lc-rs` CSPRNG.
    pub fn generate(
        algorithm: XmlSignatureAlgorithm,
        x509_cert_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let (curve, signing_alg) = match algorithm {
            XmlSignatureAlgorithm::EcdsaP256Sha256 => {
                (EcCurve::P256, &ECDSA_P256_SHA256_FIXED_SIGNING)
            }
            XmlSignatureAlgorithm::EcdsaP384Sha384 => {
                (EcCurve::P384, &ECDSA_P384_SHA384_FIXED_SIGNING)
            }
            XmlSignatureAlgorithm::EcdsaP521Sha512 => {
                (EcCurve::P521, &ECDSA_P521_SHA512_FIXED_SIGNING)
            }
            _ => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_ALG_MISMATCH",
                ));
            }
        };
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(signing_alg, &rng).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_KEYGEN_FAILED",
            )
        })?;
        let pair = EcdsaKeyPair::from_pkcs8(signing_alg, pkcs8.as_ref()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_ECDSA_PKCS8",
            )
        })?;
        let x509_cert_chain_der = x509_cert_der.iter().cloned().collect();
        Ok(Self {
            key_pair: pair,
            algorithm,
            curve,
            x509_cert_der,
            x509_cert_chain_der,
        })
    }

    /// Loads an ECDSA signer from PKCS#8 DER bytes (copied into a `Zeroizing` buffer).
    pub fn from_pkcs8_der(
        algorithm: XmlSignatureAlgorithm,
        pkcs8_der: &[u8],
        x509_cert_der: Option<Vec<u8>>,
    ) -> Result<Self, XmlSecurityError> {
        let (curve, signing_alg) = match algorithm {
            XmlSignatureAlgorithm::EcdsaP256Sha256 => {
                (EcCurve::P256, &ECDSA_P256_SHA256_FIXED_SIGNING)
            }
            XmlSignatureAlgorithm::EcdsaP384Sha384 => {
                (EcCurve::P384, &ECDSA_P384_SHA384_FIXED_SIGNING)
            }
            XmlSignatureAlgorithm::EcdsaP521Sha512 => {
                (EcCurve::P521, &ECDSA_P521_SHA512_FIXED_SIGNING)
            }
            _ => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_ALG_MISMATCH",
                ));
            }
        };
        let secret = Zeroizing::new(pkcs8_der.to_vec());
        let pair = EcdsaKeyPair::from_pkcs8(signing_alg, secret.as_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_ECDSA_PKCS8",
            )
        })?;
        let x509_cert_chain_der = x509_cert_der.iter().cloned().collect();
        Ok(Self {
            key_pair: pair,
            algorithm,
            curve,
            x509_cert_der,
            x509_cert_chain_der,
        })
    }

    /// Attaches a leaf-first DER-encoded X.509 certificate chain for `<ds:KeyInfo><ds:X509Data>`.
    #[must_use]
    pub fn with_x509_certificate_chain_der(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.x509_cert_der = chain.first().cloned();
        self.x509_cert_chain_der = chain;
        self
    }

    /// Returns the corresponding [`XmlPublicKey`].
    #[must_use]
    pub fn public_key(&self) -> XmlPublicKey {
        XmlPublicKey::from_ecdsa_key_pair(self.curve, &self.key_pair)
    }
}

impl XmlDigestSigner for AwsLcEcdsaSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.algorithm
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.x509_cert_chain_der
    }

    fn sign_signed_info(&self, input: XmlSigningInput<'_>) -> Result<Vec<u8>, XmlSecurityError> {
        if input.algorithm != self.algorithm {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_KEY_ALG_MISMATCH",
            ));
        }
        let rng = SystemRandom::new();
        let sig = self
            .key_pair
            .sign(&rng, input.canonical_signed_info)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_SIGN_FAILED",
                )
            })?;
        Ok(sig.as_ref().to_vec())
    }
}

impl AsyncXmlDigestSigner for AwsLcEcdsaSigner {
    fn algorithm(&self) -> XmlSignatureAlgorithm {
        self.algorithm
    }

    fn x509_certificate_der(&self) -> Option<&[u8]> {
        self.x509_cert_der.as_deref()
    }

    fn x509_certificate_chain_der(&self) -> &[Vec<u8>] {
        &self.x509_cert_chain_der
    }

    fn sign_signed_info_async<'a>(
        &'a self,
        input: XmlSigningInput<'a>,
    ) -> CryptoBoxFuture<'a, Result<Vec<u8>, XmlSecurityError>> {
        let result = self.sign_signed_info(input);
        Box::pin(async move { result })
    }
}

/// Shared raw signature verification helper supporting RSA, ECDSA (IEEE P1363 fixed `r || s` or
/// ASN.1 DER `Ecdsa-Sig-Value`), and post-quantum ML-DSA.
pub fn verify_raw_signature_with_key(
    public_key: &XmlPublicKey,
    algorithm: XmlSignatureAlgorithm,
    min_rsa_bits: usize,
    message: &[u8],
    signature: &[u8],
    ecdsa_signature_is_der: bool,
) -> Result<(), XmlSecurityError> {
    if ecdsa_signature_is_der
        && let XmlPublicKey::Ecdsa { curve, .. } = public_key
    {
        let raw_rs = crate::algorithms::ecdsa_der_to_raw_rs(signature, curve.coord_len())?;
        return public_key.verify_signature(algorithm, min_rsa_bits, message, &raw_rs);
    }
    public_key.verify_signature(algorithm, min_rsa_bits, message, signature)
}

/// Shared raw signing helper computing the algorithm digest, invoking `signer`, and optionally
/// encoding ECDSA fixed `r || s` signatures as ASN.1 DER `Ecdsa-Sig-Value`.
pub fn sign_raw_bytes(
    signer: &dyn XmlDigestSigner,
    message: &[u8],
    encode_ecdsa_as_der: bool,
) -> Result<Vec<u8>, XmlSecurityError> {
    let sig_alg = signer.algorithm();
    let digest = sig_alg.digest_algorithm().digest_bytes(message);
    let raw_sig = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: message,
        digest: digest.as_slice(),
    })?;
    if encode_ecdsa_as_der && EcCurve::for_algorithm(sig_alg).is_some() {
        ecdsa_raw_rs_to_der(&raw_sig)
    } else {
        Ok(raw_sig)
    }
}

fn ecdsa_raw_rs_to_der(raw_rs: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
    if raw_rs.is_empty() || !raw_rs.len().is_multiple_of(2) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_SIG_LEN_INVALID",
        ));
    }
    let half = raw_rs.len() / 2;
    let (Some(r), Some(s)) = (raw_rs.get(..half), raw_rs.get(half..)) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_SIG_LEN_INVALID",
        ));
    };
    let r_der = encode_der_unsigned_int(r);
    let s_der = encode_der_unsigned_int(s);
    let body_len = r_der.len().saturating_add(s_der.len());
    let mut seq = Vec::with_capacity(body_len.saturating_add(6));
    seq.push(0x30);
    push_der_len(&mut seq, body_len);
    seq.extend_from_slice(&r_der);
    seq.extend_from_slice(&s_der);
    Ok(seq)
}

fn encode_der_unsigned_int(be: &[u8]) -> Vec<u8> {
    let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len());
    let trimmed = be.get(first_nz..).unwrap_or(&[]);
    let body: Vec<u8> = if trimmed.is_empty() {
        vec![0]
    } else if trimmed.first().is_some_and(|&b| (b & 0x80) != 0) {
        let mut v = Vec::with_capacity(trimmed.len().saturating_add(1));
        v.push(0);
        v.extend_from_slice(trimmed);
        v
    } else {
        trimmed.to_vec()
    };
    let mut out = Vec::with_capacity(body.len().saturating_add(4));
    out.push(0x02);
    push_der_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}
