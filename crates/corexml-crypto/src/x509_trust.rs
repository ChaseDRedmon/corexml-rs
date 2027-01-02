//! Built-in offline RFC 5280 X.509 certificate path validator and [`XmlTrustPolicy`]
//! (`X509ChainTrustPolicy`) backed by `aws-lc-rs` with zero operating-system trust store leaks
//! and zero network calls.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::algorithms::XmlDigestAlgorithm;
use crate::crl::{
    DEFAULT_MAX_CRL_DER_BYTES, OID_EXT_AKI, OID_EXT_BASIC_CONSTRAINTS, OID_EXT_CERT_POLICIES,
    OID_EXT_EKU, OID_EXT_KEY_USAGE, OID_EXT_SAN, OID_EXT_SKI, OfflineCrlValidationOptions,
    PreParsedOfflineCrl, X509OfflineCrlValidator, bit_is_set, cert_validity_unix, ct_eq,
    extract_aki_key_id, extract_basic_constraints, extract_eku_oids, extract_key_usage_bits,
    extract_san_dns_and_uris, extract_ski, parse_cert_signature_parts, verify_x509_raw_signature,
};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::key_info::{XmlKeyInfoMatchMode, XmlKeyInfoMatcher, sha256_hex_upper};
use crate::keys::{
    CryptoBoxFuture, EcCurve, X509RequiredKeyUsage, XmlKeyInfo, XmlPublicKey, XmlTrustPolicy,
};

const MAX_CLOCK_SKEW_SECS: i64 = 86_400;
const RECOGNIZED_CRITICAL_EXT_OIDS: &[&str] = &[
    OID_EXT_KEY_USAGE,
    OID_EXT_BASIC_CONSTRAINTS,
    OID_EXT_SAN,
    OID_EXT_EKU,
    OID_EXT_SKI,
    OID_EXT_AKI,
    OID_EXT_CERT_POLICIES,
];

/// Offline revocation enforcement mode for [`X509ChainTrustPolicy`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum X509RevocationPolicy {
    /// Fail-closed offline CRL verification using caller-supplied `offline_crls_der` (default).
    #[default]
    OfflineCrls,
    /// Explicitly disables revocation checks (caller opt-out).
    NoCheck,
}

/// Asynchronous revocation status returned by [`X509AsyncRevocationChecker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum X509RevocationStatus {
    /// Certificate is confirmed not revoked at the evaluation time.
    Good,
    /// Certificate is revoked.
    Revoked,
    /// Revocation status could not be determined (treated fail-closed as untrusted).
    Unknown,
}

/// Pluggable asynchronous certificate revocation checker (for example, an OCSP responder
/// client or a cached DER OCSP verifier).
pub trait X509AsyncRevocationChecker: std::fmt::Debug + Send + Sync {
    /// Checks revocation status of `subject_cert_der` issued by `issuer_cert_der` at
    /// `evaluation_time_unix`.
    fn check_revocation_async<'a>(
        &'a self,
        subject_cert_der: &'a [u8],
        issuer_cert_der: &'a [u8],
        evaluation_time_unix: i64,
    ) -> CryptoBoxFuture<'a, Result<X509RevocationStatus, XmlSecurityError>>;
}

/// Controls which elements of a validated certificate chain are checked for revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum X509RevocationScope {
    /// Check only the leaf end-entity certificate.
    EndCertificateOnly,
    /// Check the leaf and all intermediate CA certificates, excluding the explicit root anchor
    /// (default).
    #[default]
    ExcludeRoot,
    /// Check every certificate in the chain including the root anchor.
    EntireChain,
}

/// Configuration for [`X509ChainTrustPolicy`].
///
/// Defaults to strictly custom trust anchors (zero OS trust store leaks), fail-closed
/// [`X509RevocationPolicy::OfflineCrls`], `digitalSignature` KeyUsage required, validity window
/// enforcement enabled, RSA >= 2048 bits, SHA-256/384/512 digests, and bounded chain depth 8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509ChainTrustPolicyOptions {
    /// Explicit caller-trusted root CA certificates (DER-encoded; MUST be non-empty).
    pub trusted_root_certificates_der: Vec<Vec<u8>>,
    /// Additional intermediate CA certificates used during offline chain building (DER-encoded).
    pub intermediate_certificates_der: Vec<Vec<u8>>,
    /// Optional pre-known leaf signer certificates (DER-encoded) used when `<ds:KeyInfo>` omits
    /// an embedded `<ds:X509Certificate>` and supplies `X509SKI`, `X509IssuerSerial`,
    /// `X509SubjectName`, or `KeyValue`.
    pub known_signer_certificates_der: Vec<Vec<u8>>,
    /// Caller-supplied DER-encoded X.509 CRLs validated offline when
    /// `revocation_policy == X509RevocationPolicy::OfflineCrls`.
    pub offline_crls_der: Vec<Vec<u8>>,
    /// Revocation enforcement mode (default: [`X509RevocationPolicy::OfflineCrls`]).
    pub revocation_policy: X509RevocationPolicy,
    /// Which chain elements undergo revocation checks (default: [`X509RevocationScope::ExcludeRoot`]).
    pub revocation_scope: X509RevocationScope,
    /// Extended Key Usage (EKU) OIDs that MUST all be present on the leaf signer certificate.
    pub required_eku_oids: Vec<String>,
    /// Extended Key Usage (EKU) OIDs of which at least ONE must be present on the leaf signer
    /// certificate when non-empty (e.g., `clientAuth` OR `serverAuth`).
    pub any_of_eku_oids: Vec<String>,
    /// When `true` and `any_of_eku_oids` is non-empty, permits leaf certificates that omit the
    /// EKU extension altogether (default: `false`, fail-closed).
    pub allow_absent_eku_for_any_of: bool,
    /// Requires the `KeyUsage` extension with `digitalSignature` (bit 0) on the leaf signer
    /// certificate (default: `true`).
    pub require_digital_signature_key_usage: bool,
    /// Optional exact allowlist of permitted leaf RFC 4514 Subject Distinguished Names.
    pub allowed_subject_names: Vec<String>,
    /// Optional ASCII case-insensitive allowlist of permitted leaf SAN `dNSName` entries.
    pub allowed_dns_names: Vec<String>,
    /// Optional exact ordinal allowlist of permitted leaf SAN `uniformResourceIdentifier` entries.
    pub allowed_uri_names: Vec<String>,
    /// Explicit UTC Unix evaluation timestamp in seconds (`None` reads `SystemTime::now()`).
    pub evaluation_time_unix: Option<i64>,
    /// Allowed clock skew in seconds (`0..=86_400`, default: `0`).
    pub clock_skew_secs: i64,
    /// Enforces `notBefore`/`notAfter` validity windows across every element in the chain
    /// (default: `true`).
    pub enforce_validity_window: bool,
    /// Maximum permitted chain length from leaf through root (`1..=16`, default: `8`).
    pub max_chain_depth: usize,
    /// Minimum RSA modulus size in bits across leaf and CA certificates (`>= 2048`, default: `2048`).
    pub minimum_rsa_key_size_bits: usize,
    /// Optional explicit allowlist of permitted NIST elliptic curves for ECDSA certificates
    /// across the validated chain (empty = all supported curves permitted).
    pub allowed_ec_curves: Vec<EcCurve>,
    /// Permitted digest algorithms for certificate and CRL signatures (default: SHA-256/384/512).
    pub allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
    /// Maximum DER byte length accepted for any parsed certificate (`256..=65_536`, default: `16_384`).
    pub max_certificate_der_bytes: usize,
    /// Maximum DER byte length accepted for any offline CRL (default: `8 MiB`).
    pub max_crl_der_bytes: usize,
    /// Maximum number of verified leaf certificate chains retained in the bounded LRU cache
    /// (`1..=4096`, default: `64`). Untrusted leaves are never cached; validity windows and
    /// offline CRL freshness are always re-checked on every cache hit.
    pub max_cached_leaf_certificates: usize,
}

impl Default for X509ChainTrustPolicyOptions {
    fn default() -> Self {
        Self {
            trusted_root_certificates_der: Vec::new(),
            intermediate_certificates_der: Vec::new(),
            known_signer_certificates_der: Vec::new(),
            offline_crls_der: Vec::new(),
            revocation_policy: X509RevocationPolicy::OfflineCrls,
            revocation_scope: X509RevocationScope::ExcludeRoot,
            required_eku_oids: Vec::new(),
            any_of_eku_oids: Vec::new(),
            allow_absent_eku_for_any_of: false,
            require_digital_signature_key_usage: true,
            allowed_subject_names: Vec::new(),
            allowed_dns_names: Vec::new(),
            allowed_uri_names: Vec::new(),
            evaluation_time_unix: None,
            clock_skew_secs: 0,
            enforce_validity_window: true,
            max_chain_depth: 8,
            minimum_rsa_key_size_bits: 2048,
            allowed_ec_curves: Vec::new(),
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            max_certificate_der_bytes: 16_384,
            max_crl_der_bytes: DEFAULT_MAX_CRL_DER_BYTES,
            max_cached_leaf_certificates: 64,
        }
    }
}

/// Verified X.509 certificate path returned by [`X509ChainTrustPolicy::validate_certificate_der`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedX509Chain {
    /// Ordered DER certificates from leaf (`index 0`) through the explicit trusted root anchor.
    pub chain_certificates_der: Vec<Vec<u8>>,
    /// Verified public key extracted from the leaf certificate.
    pub leaf_public_key: XmlPublicKey,
    /// Uppercase hexadecimal SHA-256 thumbprint of the leaf certificate.
    pub leaf_thumbprint_sha256: String,
    /// RFC 4514 Subject Distinguished Name of the leaf certificate.
    pub leaf_subject: String,
}

#[derive(Debug, Clone)]
struct ParsedCertEntry {
    der: Vec<u8>,
    fingerprint: Vec<u8>,
    serial_number_be: Vec<u8>,
    subject_der: Vec<u8>,
    issuer_der: Vec<u8>,
    ski: Option<Vec<u8>>,
    aki: Option<Vec<u8>>,
    public_key: XmlPublicKey,
    not_before_unix: i64,
    not_after_unix: i64,
    basic_constraints: Option<(bool, Option<u64>)>,
    key_usage: Option<(Vec<u8>, u8)>,
    can_sign_crl: bool,
    eku_oids: Vec<String>,
    san_dns_names: Vec<String>,
    san_uri_names: Vec<String>,
    has_unhandled_critical_ext: bool,
    subject_string: String,
}

impl ParsedCertEntry {
    fn parse(der: &[u8], max_bytes: usize) -> Result<Self, XmlSecurityError> {
        if der.is_empty() || der.len() > max_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_TRUST_CERT_SIZE_INVALID",
            ));
        }
        let cert = Certificate::from_der(der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let subject_der = cert.tbs_certificate.subject.to_der().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let issuer_der = cert.tbs_certificate.issuer.to_der().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let public_key = XmlPublicKey::from_x509_der(der)?;
        let (not_before_unix, not_after_unix) = cert_validity_unix(&cert)?;
        let basic_constraints = extract_basic_constraints(&cert)?;
        let key_usage = extract_key_usage_bits(&cert)?;
        let can_sign_crl = match key_usage {
            Some((ref bytes, unused)) => bit_is_set(bytes, unused, 6),
            None => true,
        };
        let eku_oids = extract_eku_oids(&cert)?;
        let (san_dns_names, san_uri_names) = extract_san_dns_and_uris(&cert)?;
        let ski = extract_ski(&cert)?;
        let aki = extract_aki_key_id(&cert)?;
        let has_unhandled_critical_ext =
            cert.tbs_certificate
                .extensions
                .as_ref()
                .is_some_and(|exts| {
                    exts.iter().any(|ext| {
                        ext.critical
                            && !RECOGNIZED_CRITICAL_EXT_OIDS
                                .contains(&ext.extn_id.to_string().as_str())
                    })
                });
        let fingerprint = XmlDigestAlgorithm::Sha256.digest_bytes(der);
        let serial_number_be = cert.tbs_certificate.serial_number.as_bytes().to_vec();
        let subject_string = cert.tbs_certificate.subject.to_string();

        Ok(Self {
            der: der.to_vec(),
            fingerprint,
            serial_number_be,
            subject_der,
            issuer_der,
            ski,
            aki,
            public_key,
            not_before_unix,
            not_after_unix,
            basic_constraints,
            key_usage,
            can_sign_crl,
            eku_oids,
            san_dns_names,
            san_uri_names,
            has_unhandled_critical_ext,
            subject_string,
        })
    }

    fn is_self_issued(&self) -> bool {
        ct_eq(&self.subject_der, &self.issuer_der)
    }
}

#[derive(Debug)]
struct CachedLeafEntry {
    chain: Vec<ParsedCertEntry>,
    validated: ValidatedX509Chain,
}

#[derive(Debug)]
struct LeafCertCache {
    max_entries: usize,
    tick: u64,
    entries: HashMap<String, (u64, Arc<CachedLeafEntry>)>,
}

impl LeafCertCache {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            tick: 0,
            entries: HashMap::with_capacity(max_entries.min(16)),
        }
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn get_and_promote(&mut self, key: &str) -> Option<Arc<CachedLeafEntry>> {
        let tick = self.next_tick();
        let (last_used, entry) = self.entries.get_mut(key)?;
        *last_used = tick;
        Some(Arc::clone(entry))
    }

    fn insert(&mut self, key: String, value: CachedLeafEntry) {
        let tick = self.next_tick();
        let arc_val = Arc::new(value);
        let at_capacity = self.entries.len() >= self.max_entries;
        match self.entries.entry(key) {
            Entry::Occupied(mut occupied) => {
                *occupied.get_mut() = (tick, arc_val);
            }
            Entry::Vacant(vacant) => {
                if !at_capacity {
                    let _ = vacant.insert((tick, arc_val));
                } else {
                    let key_owned = vacant.into_key();
                    while self.entries.len() >= self.max_entries {
                        let oldest = self
                            .entries
                            .iter()
                            .min_by_key(|(_, (t, _))| *t)
                            .map(|(k, _)| k.clone());
                        let Some(evict_key) = oldest else {
                            break;
                        };
                        let _ = self.entries.remove(&evict_key);
                    }
                    let _ = self.entries.insert(key_owned, (tick, arc_val));
                }
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Fail-closed offline RFC 5280 X.509 certificate chain trust policy backed by `aws-lc-rs`.
///
/// Pre-parses trusted roots, intermediates, known signers, and offline CRLs once at construction
/// time, caches anchor-verified leaf chains in a bounded LRU cache (never caching untrusted
/// leaves), and re-checks validity windows and offline CRL freshness on every call. Never consults
/// operating-system trust stores and performs zero network I/O.
#[derive(Debug)]
pub struct X509ChainTrustPolicy {
    roots: Vec<ParsedCertEntry>,
    intermediates: Vec<ParsedCertEntry>,
    known_signers: Vec<ParsedCertEntry>,
    preparsed_crls: Vec<PreParsedOfflineCrl>,
    verified_crl_sigs: HashSet<(usize, Vec<u8>)>,
    revocation_policy: X509RevocationPolicy,
    revocation_scope: X509RevocationScope,
    required_eku_oids: Vec<String>,
    any_of_eku_oids: Vec<String>,
    allow_absent_eku_for_any_of: bool,
    require_digital_signature_key_usage: bool,
    allowed_subject_names: Vec<String>,
    allowed_dns_names: Vec<String>,
    allowed_uri_names: Vec<String>,
    evaluation_time_unix: Option<i64>,
    clock_skew_secs: i64,
    enforce_validity_window: bool,
    max_chain_depth: usize,
    minimum_rsa_key_size_bits: usize,
    allowed_ec_curves: Vec<EcCurve>,
    allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
    max_certificate_der_bytes: usize,
    max_crl_der_bytes: usize,
    max_cached_leaf_certificates: usize,
    leaf_cache: Mutex<LeafCertCache>,
}

impl Clone for X509ChainTrustPolicy {
    fn clone(&self) -> Self {
        Self {
            roots: self.roots.clone(),
            intermediates: self.intermediates.clone(),
            known_signers: self.known_signers.clone(),
            preparsed_crls: self.preparsed_crls.clone(),
            verified_crl_sigs: self.verified_crl_sigs.clone(),
            revocation_policy: self.revocation_policy,
            revocation_scope: self.revocation_scope,
            required_eku_oids: self.required_eku_oids.clone(),
            any_of_eku_oids: self.any_of_eku_oids.clone(),
            allow_absent_eku_for_any_of: self.allow_absent_eku_for_any_of,
            require_digital_signature_key_usage: self.require_digital_signature_key_usage,
            allowed_subject_names: self.allowed_subject_names.clone(),
            allowed_dns_names: self.allowed_dns_names.clone(),
            allowed_uri_names: self.allowed_uri_names.clone(),
            evaluation_time_unix: self.evaluation_time_unix,
            clock_skew_secs: self.clock_skew_secs,
            enforce_validity_window: self.enforce_validity_window,
            max_chain_depth: self.max_chain_depth,
            minimum_rsa_key_size_bits: self.minimum_rsa_key_size_bits,
            allowed_ec_curves: self.allowed_ec_curves.clone(),
            allowed_digest_algorithms: self.allowed_digest_algorithms.clone(),
            max_certificate_der_bytes: self.max_certificate_der_bytes,
            max_crl_der_bytes: self.max_crl_der_bytes,
            max_cached_leaf_certificates: self.max_cached_leaf_certificates,
            leaf_cache: Mutex::new(LeafCertCache::new(self.max_cached_leaf_certificates)),
        }
    }
}

impl X509ChainTrustPolicy {
    /// Constructs a validated fail-closed [`X509ChainTrustPolicy`].
    pub fn new(options: X509ChainTrustPolicyOptions) -> Result<Self, XmlSecurityError> {
        if options.trusted_root_certificates_der.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_NO_ROOT_ANCHORS",
            ));
        }
        if options.clock_skew_secs < 0 || options.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CLOCK_SKEW",
            ));
        }
        if !(1..=16).contains(&options.max_chain_depth) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CHAIN_DEPTH",
            ));
        }
        if options.minimum_rsa_key_size_bits < 2048 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_RSA_MIN_TOO_SMALL",
            ));
        }
        if options.allowed_digest_algorithms.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_EMPTY_DIGEST_ALLOWLIST",
            ));
        }
        if !(256..=65_536).contains(&options.max_certificate_der_bytes) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_LIMIT",
            ));
        }
        if options.max_crl_der_bytes == 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_LIMIT",
            ));
        }
        if !(1..=4096).contains(&options.max_cached_leaf_certificates) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_LIMIT",
            ));
        }
        if options.offline_crls_der.iter().any(Vec::is_empty) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_SIZE_INVALID",
            ));
        }

        let mut roots = Vec::with_capacity(options.trusted_root_certificates_der.len());
        for der in &options.trusted_root_certificates_der {
            roots.push(ParsedCertEntry::parse(
                der,
                options.max_certificate_der_bytes,
            )?);
        }
        let mut intermediates = Vec::with_capacity(options.intermediate_certificates_der.len());
        for der in &options.intermediate_certificates_der {
            intermediates.push(ParsedCertEntry::parse(
                der,
                options.max_certificate_der_bytes,
            )?);
        }
        let mut known_signers = Vec::with_capacity(options.known_signer_certificates_der.len());
        for der in &options.known_signer_certificates_der {
            known_signers.push(ParsedCertEntry::parse(
                der,
                options.max_certificate_der_bytes,
            )?);
        }

        let preparsed_crls = X509OfflineCrlValidator::preparse_crls(
            &options.offline_crls_der,
            options.max_crl_der_bytes,
        );
        let mut verified_crl_sigs = HashSet::new();
        for (crl_idx, crl_entry) in preparsed_crls.iter().enumerate() {
            let PreParsedOfflineCrl::Valid(owned) = crl_entry else {
                continue;
            };
            let dig = owned.signature_algorithm.digest_algorithm();
            if !options.allowed_digest_algorithms.contains(&dig) {
                continue;
            }
            for ca in roots.iter().chain(intermediates.iter()) {
                if !ct_eq(&owned.issuer_der, &ca.subject_der) {
                    continue;
                }
                if verify_x509_raw_signature(
                    &ca.public_key,
                    owned.signature_algorithm,
                    options.minimum_rsa_key_size_bits,
                    &owned.tbs_der,
                    &owned.signature_bytes,
                )
                .is_ok()
                {
                    verified_crl_sigs.insert((crl_idx, ca.fingerprint.clone()));
                }
            }
        }

        let max_cached = options.max_cached_leaf_certificates;
        Ok(Self {
            roots,
            intermediates,
            known_signers,
            preparsed_crls,
            verified_crl_sigs,
            revocation_policy: options.revocation_policy,
            revocation_scope: options.revocation_scope,
            required_eku_oids: options.required_eku_oids,
            any_of_eku_oids: options.any_of_eku_oids,
            allow_absent_eku_for_any_of: options.allow_absent_eku_for_any_of,
            require_digital_signature_key_usage: options.require_digital_signature_key_usage,
            allowed_subject_names: options.allowed_subject_names,
            allowed_dns_names: options.allowed_dns_names,
            allowed_uri_names: options.allowed_uri_names,
            evaluation_time_unix: options.evaluation_time_unix,
            clock_skew_secs: options.clock_skew_secs,
            enforce_validity_window: options.enforce_validity_window,
            max_chain_depth: options.max_chain_depth,
            minimum_rsa_key_size_bits: options.minimum_rsa_key_size_bits,
            allowed_ec_curves: options.allowed_ec_curves,
            allowed_digest_algorithms: options.allowed_digest_algorithms,
            max_certificate_der_bytes: options.max_certificate_der_bytes,
            max_crl_der_bytes: options.max_crl_der_bytes,
            max_cached_leaf_certificates: max_cached,
            leaf_cache: Mutex::new(LeafCertCache::new(max_cached)),
        })
    }

    /// Returns the number of anchor-verified leaf chains currently retained in the bounded LRU cache.
    #[must_use]
    pub fn cached_leaf_count(&self) -> usize {
        self.leaf_cache.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Performs full offline RFC 5280 chain building, cryptographic signature verification,
    /// `BasicConstraints`/`pathLenConstraint`/`KeyUsage`/`EKU`/Subject/SAN enforcement, validity
    /// window checks, critical-extension rejection, and offline CRL validation.
    pub fn validate_certificate_der(
        &self,
        leaf_der: &[u8],
        extra_untrusted_certs_der: &[Vec<u8>],
    ) -> Result<ValidatedX509Chain, XmlSecurityError> {
        self.validate_certificate_der_at(
            leaf_der,
            extra_untrusted_certs_der,
            self.effective_eval_time_unix(),
        )
    }

    /// Evaluates [`Self::validate_certificate_der`] and additionally invokes an optional
    /// asynchronous [`X509AsyncRevocationChecker`] (e.g. OCSP) across
    /// [`X509ChainTrustPolicyOptions::revocation_scope`], failing closed on
    /// [`X509RevocationStatus::Revoked`] or [`X509RevocationStatus::Unknown`].
    pub async fn validate_certificate_der_async(
        &self,
        leaf_der: &[u8],
        extra_untrusted_certs_der: &[Vec<u8>],
        revocation_checker: Option<&dyn X509AsyncRevocationChecker>,
    ) -> Result<ValidatedX509Chain, XmlSecurityError> {
        self.validate_certificate_der_at_async(
            leaf_der,
            extra_untrusted_certs_der,
            self.effective_eval_time_unix(),
            revocation_checker,
        )
        .await
    }

    /// Evaluates [`Self::validate_certificate_der_at`] at `evaluation_time_unix` and invokes an
    /// optional [`X509AsyncRevocationChecker`] across
    /// [`X509ChainTrustPolicyOptions::revocation_scope`].
    pub async fn validate_certificate_der_at_async(
        &self,
        leaf_der: &[u8],
        extra_untrusted_certs_der: &[Vec<u8>],
        evaluation_time_unix: i64,
        revocation_checker: Option<&dyn X509AsyncRevocationChecker>,
    ) -> Result<ValidatedX509Chain, XmlSecurityError> {
        let validated = self.validate_certificate_der_at(
            leaf_der,
            extra_untrusted_certs_der,
            evaluation_time_unix,
        )?;
        if let Some(checker) = revocation_checker {
            let chain = &validated.chain_certificates_der;
            let count = chain.len();
            let rev_count = match self.revocation_scope {
                X509RevocationScope::EndCertificateOnly => 1.min(count),
                X509RevocationScope::ExcludeRoot => {
                    if count > 1 {
                        count.saturating_sub(1)
                    } else if chain
                        .first()
                        .is_some_and(|c| self.roots.iter().any(|r| ct_eq(&r.der, c)))
                    {
                        0
                    } else {
                        count
                    }
                }
                X509RevocationScope::EntireChain => count,
            };
            for i in 0..rev_count {
                let Some(subject_der) = chain.get(i) else {
                    break;
                };
                let issuer_der = chain.get(i.saturating_add(1)).unwrap_or(subject_der);
                match checker
                    .check_revocation_async(subject_der, issuer_der, evaluation_time_unix)
                    .await?
                {
                    X509RevocationStatus::Good => {}
                    X509RevocationStatus::Revoked => {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UntrustedSigner,
                            "CXML_TRUST_CERT_REVOKED",
                        ));
                    }
                    X509RevocationStatus::Unknown => {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UntrustedSigner,
                            "CXML_TRUST_REVOCATION_UNKNOWN",
                        ));
                    }
                }
            }
        }
        Ok(validated)
    }

    /// Evaluates [`Self::validate_certificate_der`] at an explicit UTC Unix timestamp
    /// `evaluation_time_unix`, always re-enforcing validity windows and offline CRL freshness
    /// even when the anchor-verified chain hits the bounded LRU leaf cache.
    pub fn validate_certificate_der_at(
        &self,
        leaf_der: &[u8],
        extra_untrusted_certs_der: &[Vec<u8>],
        evaluation_time_unix: i64,
    ) -> Result<ValidatedX509Chain, XmlSecurityError> {
        self.validate_certificate_der_at_for_usage(
            leaf_der,
            extra_untrusted_certs_der,
            evaluation_time_unix,
            X509RequiredKeyUsage::DigitalSignature,
        )
    }

    /// Evaluates [`Self::validate_certificate_der_at`] enforcing a specific [`X509RequiredKeyUsage`]
    /// (such as [`X509RequiredKeyUsage::CrlSign`] for offline CRL issuers or
    /// [`X509RequiredKeyUsage::DigitalSignature`] for XMLDSig / OCSP / TSA signers).
    pub fn validate_certificate_der_at_for_usage(
        &self,
        leaf_der: &[u8],
        extra_untrusted_certs_der: &[Vec<u8>],
        evaluation_time_unix: i64,
        required_usage: X509RequiredKeyUsage,
    ) -> Result<ValidatedX509Chain, XmlSecurityError> {
        if leaf_der.is_empty() || leaf_der.len() > self.max_certificate_der_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_TRUST_CERT_SIZE_INVALID",
            ));
        }

        let eval_time = evaluation_time_unix;
        let cache_key = compute_leaf_cache_key(leaf_der, extra_untrusted_certs_der, required_usage);

        // Fast path: anchor-verified leaf chain hit in bounded LRU cache.
        // Validity windows and offline CRL revocation are ALWAYS re-evaluated against `eval_time`.
        if let Some(cached) = self
            .leaf_cache
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_and_promote(&cache_key))
        {
            self.check_chain_validity_and_revocation(&cached.chain, eval_time)?;
            return Ok(cached.validated.clone());
        }

        let leaf = ParsedCertEntry::parse(leaf_der, self.max_certificate_der_bytes)?;

        // 1. Fast fail-closed leaf policy gates.
        self.check_leaf_key_usage_for(&leaf, required_usage)?;
        self.check_leaf_ekus(&leaf)?;
        self.check_leaf_names(&leaf)?;

        // Parse any untrusted helper certificates bundled alongside the leaf (e.g. from KeyInfo).
        let mut extra_parsed = Vec::new();
        for der in extra_untrusted_certs_der {
            if let Ok(entry) = ParsedCertEntry::parse(der, self.max_certificate_der_bytes) {
                extra_parsed.push(entry);
            }
        }

        // 2. Build anchored chain up to an explicit trusted root.
        let chain = self.build_chain(leaf, &extra_parsed)?;
        let count = chain.len();

        // 3. Enforce time-independent chain invariants: critical extensions, key hygiene,
        //    CA BasicConstraints, KeyUsage, pathLenConstraint, and signature algorithm hygiene.
        for (idx, elem) in chain.iter().enumerate() {
            if elem.has_unhandled_critical_ext {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_TRUST_UNHANDLED_CRITICAL_EXT",
                ));
            }
            if let XmlPublicKey::Rsa { modulus_bits, .. } = elem.public_key
                && modulus_bits < self.minimum_rsa_key_size_bits
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_KEY_SIZE_TOO_SMALL",
                ));
            }
            if !self.allowed_ec_curves.is_empty()
                && let XmlPublicKey::Ecdsa { curve, .. } = elem.public_key
                && !self.allowed_ec_curves.contains(&curve)
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            if idx >= 1 {
                let Some((is_ca, path_len)) = elem.basic_constraints else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_CA_CONSTRAINT_INVALID",
                    ));
                };
                if !is_ca {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_CA_CONSTRAINT_INVALID",
                    ));
                }
                if let Some((ref ku_bytes, unused)) = elem.key_usage
                    && !bit_is_set(ku_bytes, unused, 5)
                {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_KEY_USAGE_INVALID",
                    ));
                }
                if let Some(max_intermediates) = path_len {
                    let intermediate_count = chain
                        .get(1..idx)
                        .unwrap_or(&[])
                        .iter()
                        .filter(|c| !c.is_self_issued())
                        .count() as u64;
                    if intermediate_count > max_intermediates {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::UntrustedSigner,
                            "CXML_TRUST_PATHLEN_EXCEEDED",
                        ));
                    }
                }
            }
        }

        let hygiene_limit = if count > 1 {
            count.saturating_sub(1)
        } else {
            1
        };
        for elem in chain.iter().take(hygiene_limit) {
            let parts = parse_cert_signature_parts(&elem.der)?;
            let dig = parts.signature_algorithm.digest_algorithm();
            if !self.allowed_digest_algorithms.contains(&dig) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
        }

        let Some(leaf_entry) = chain.first() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_CHAIN_INVALID",
            ));
        };
        let validated = ValidatedX509Chain {
            chain_certificates_der: chain.iter().map(|c| c.der.clone()).collect(),
            leaf_public_key: leaf_entry.public_key.clone(),
            leaf_thumbprint_sha256: sha256_hex_upper(&leaf_entry.der),
            leaf_subject: leaf_entry.subject_string.clone(),
        };

        // 4. Enforce live validity window and offline CRL revocation BEFORE returning.
        self.check_chain_validity_and_revocation(&chain, eval_time)?;

        // Cache ONLY after full anchor, hygiene, validity, and revocation checks succeed
        // (untrusted or revoked leaves never occupy or evict cache slots).
        if let Ok(mut guard) = self.leaf_cache.lock() {
            guard.insert(
                cache_key,
                CachedLeafEntry {
                    chain,
                    validated: validated.clone(),
                },
            );
        }

        Ok(validated)
    }

    fn check_chain_validity_and_revocation(
        &self,
        chain: &[ParsedCertEntry],
        eval_time: i64,
    ) -> Result<(), XmlSecurityError> {
        let count = chain.len();
        if self.enforce_validity_window {
            for elem in chain {
                if elem.not_before_unix.saturating_sub(eval_time) > self.clock_skew_secs {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_CERT_NOT_YET_VALID",
                    ));
                }
                if eval_time.saturating_sub(elem.not_after_unix) > self.clock_skew_secs {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_CERT_EXPIRED",
                    ));
                }
            }
        }

        if self.revocation_policy == X509RevocationPolicy::OfflineCrls {
            let rev_count = match self.revocation_scope {
                X509RevocationScope::EndCertificateOnly => 1,
                X509RevocationScope::ExcludeRoot => {
                    if count > 1 {
                        count.saturating_sub(1)
                    } else if chain.first().is_some_and(|c| self.is_explicit_root(c)) {
                        0
                    } else {
                        1
                    }
                }
                X509RevocationScope::EntireChain => count,
            };

            let crl_opts = OfflineCrlValidationOptions {
                evaluation_time_unix: eval_time,
                clock_skew_secs: self.clock_skew_secs,
                allowed_digest_algorithms: self.allowed_digest_algorithms.clone(),
                minimum_rsa_key_size_bits: self.minimum_rsa_key_size_bits,
                require_next_update: true,
                require_explicit_crl_sign_key_usage: false,
                max_crl_der_bytes: self.max_crl_der_bytes,
                max_certificate_der_bytes: self.max_certificate_der_bytes,
            };

            for i in 0..rev_count {
                let Some(subject) = chain.get(i) else {
                    break;
                };
                let issuer = chain.get(i.saturating_add(1)).unwrap_or(subject);
                X509OfflineCrlValidator::validate_preparsed_crls_for_entry(
                    &subject.serial_number_be,
                    &issuer.subject_der,
                    &issuer.public_key,
                    issuer.can_sign_crl,
                    &issuer.fingerprint,
                    &self.preparsed_crls,
                    Some(&self.verified_crl_sigs),
                    &crl_opts,
                )?;
            }
        }
        Ok(())
    }

    fn effective_eval_time_unix(&self) -> i64 {
        if let Some(t) = self.evaluation_time_unix {
            return t;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn is_explicit_root(&self, cert: &ParsedCertEntry) -> bool {
        self.roots.iter().any(|r| ct_eq(&r.der, &cert.der))
    }

    fn check_leaf_key_usage_for(
        &self,
        leaf: &ParsedCertEntry,
        required_usage: X509RequiredKeyUsage,
    ) -> Result<(), XmlSecurityError> {
        let required_bit = match required_usage {
            X509RequiredKeyUsage::DigitalSignature => 0usize,
            X509RequiredKeyUsage::CrlSign => 6usize,
            X509RequiredKeyUsage::Any => return Ok(()),
        };
        match leaf.key_usage {
            Some((ref bytes, unused)) => {
                if !bit_is_set(bytes, unused, required_bit) {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_KEY_USAGE_INVALID",
                    ));
                }
                Ok(())
            }
            None if self.require_digital_signature_key_usage => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_KEY_USAGE_INVALID",
            )),
            None => Ok(()),
        }
    }

    fn check_leaf_ekus(&self, leaf: &ParsedCertEntry) -> Result<(), XmlSecurityError> {
        for req in &self.required_eku_oids {
            if !leaf.eku_oids.iter().any(|p| p == req) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_EKU_MISMATCH",
                ));
            }
        }
        if !self.any_of_eku_oids.is_empty() {
            if leaf.eku_oids.is_empty() {
                if !self.allow_absent_eku_for_any_of {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_EKU_MISMATCH",
                    ));
                }
            } else if !leaf
                .eku_oids
                .iter()
                .any(|p| self.any_of_eku_oids.iter().any(|a| a == p))
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_EKU_MISMATCH",
                ));
            }
        }
        Ok(())
    }

    fn check_leaf_names(&self, leaf: &ParsedCertEntry) -> Result<(), XmlSecurityError> {
        if !self.allowed_subject_names.is_empty()
            && !self
                .allowed_subject_names
                .iter()
                .any(|allowed| allowed == &leaf.subject_string)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_SUBJECT_MISMATCH",
            ));
        }

        if !self.allowed_dns_names.is_empty()
            && !leaf.san_dns_names.iter().any(|d| {
                self.allowed_dns_names
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(d))
            })
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_SAN_MISMATCH",
            ));
        }
        if !self.allowed_uri_names.is_empty()
            && !leaf
                .san_uri_names
                .iter()
                .any(|u| self.allowed_uri_names.iter().any(|a| a == u))
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_SAN_MISMATCH",
            ));
        }

        Ok(())
    }

    fn build_chain(
        &self,
        leaf: ParsedCertEntry,
        extra: &[ParsedCertEntry],
    ) -> Result<Vec<ParsedCertEntry>, XmlSecurityError> {
        // Direct match to an explicit trusted root anchor.
        if self.is_explicit_root(&leaf) {
            self.verify_cert_issued_by(&leaf, &leaf)?;
            return Ok(vec![leaf]);
        }

        let mut visited = HashSet::new();
        visited.insert(leaf.fingerprint.clone());
        let mut path = vec![leaf];
        let mut hit_depth_limit = false;
        let mut ca_constraint_error: Option<XmlSecurityError> = None;

        if self.dfs_find_root(
            &mut path,
            &mut visited,
            extra,
            &mut hit_depth_limit,
            &mut ca_constraint_error,
        ) {
            return Ok(path);
        }

        if hit_depth_limit {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_TRUST_CHAIN_DEPTH_EXCEEDED",
            ));
        }
        if let Some(err) = ca_constraint_error {
            return Err(err);
        }
        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_TRUST_CHAIN_UNTRUSTED_ROOT",
        ))
    }

    fn dfs_find_root(
        &self,
        path: &mut Vec<ParsedCertEntry>,
        visited: &mut HashSet<Vec<u8>>,
        extra: &[ParsedCertEntry],
        hit_depth_limit: &mut bool,
        ca_constraint_error: &mut Option<XmlSecurityError>,
    ) -> bool {
        let Some(current) = path.last().cloned() else {
            return false;
        };

        // 1. Try direct trusted root anchors first.
        for root in &self.roots {
            if !self.issuer_matches(&current, root) {
                continue;
            }
            if path.len() >= self.max_chain_depth {
                *hit_depth_limit = true;
                continue;
            }
            if self.verify_cert_issued_by(&current, root).is_ok() {
                if let Err(e) = check_ca_eligibility(root) {
                    *ca_constraint_error = Some(e);
                    continue;
                }
                path.push(root.clone());
                return true;
            }
        }

        // 2. Try configured intermediates, then untrusted extra certificates.
        if path.len() >= self.max_chain_depth {
            *hit_depth_limit = true;
            return false;
        }

        for candidate in self.intermediates.iter().chain(extra.iter()) {
            if visited.contains(&candidate.fingerprint) {
                continue;
            }
            if !self.issuer_matches(&current, candidate) {
                continue;
            }
            if self.verify_cert_issued_by(&current, candidate).is_err() {
                continue;
            }
            if let Err(e) = check_ca_eligibility(candidate) {
                *ca_constraint_error = Some(e);
                continue;
            }

            visited.insert(candidate.fingerprint.clone());
            path.push(candidate.clone());
            if self.dfs_find_root(path, visited, extra, hit_depth_limit, ca_constraint_error) {
                return true;
            }
            path.pop();
            visited.remove(&candidate.fingerprint);
        }

        false
    }

    fn issuer_matches(&self, child: &ParsedCertEntry, candidate_issuer: &ParsedCertEntry) -> bool {
        if !ct_eq(&child.issuer_der, &candidate_issuer.subject_der) {
            return false;
        }
        if let (Some(aki), Some(ski)) = (child.aki.as_deref(), candidate_issuer.ski.as_deref())
            && !ct_eq(aki, ski)
        {
            return false;
        }
        true
    }

    fn verify_cert_issued_by(
        &self,
        child: &ParsedCertEntry,
        issuer: &ParsedCertEntry,
    ) -> Result<(), XmlSecurityError> {
        let parts = parse_cert_signature_parts(&child.der)?;
        let dig = parts.signature_algorithm.digest_algorithm();
        if !self.allowed_digest_algorithms.contains(&dig) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_TRUST_ALGORITHM_UNSUPPORTED",
            ));
        }
        verify_x509_raw_signature(
            &issuer.public_key,
            parts.signature_algorithm,
            self.minimum_rsa_key_size_bits,
            parts.tbs_der,
            parts.signature_bytes,
        )
    }
}

fn compute_leaf_cache_key(
    leaf_der: &[u8],
    extra_untrusted_certs_der: &[Vec<u8>],
    required_usage: X509RequiredKeyUsage,
) -> String {
    let usage_tag: u8 = match required_usage {
        X509RequiredKeyUsage::DigitalSignature => 0,
        X509RequiredKeyUsage::CrlSign => 1,
        X509RequiredKeyUsage::Any => 2,
    };
    let mut material = Vec::with_capacity(
        leaf_der
            .len()
            .saturating_add(9)
            .saturating_add(extra_untrusted_certs_der.len().saturating_mul(64)),
    );
    material.push(usage_tag);
    material.extend_from_slice(&(leaf_der.len() as u64).to_be_bytes());
    material.extend_from_slice(leaf_der);
    for extra in extra_untrusted_certs_der {
        material.extend_from_slice(&(extra.len() as u64).to_be_bytes());
        material.extend_from_slice(extra);
    }
    sha256_hex_upper(&material)
}

fn check_ca_eligibility(ca: &ParsedCertEntry) -> Result<(), XmlSecurityError> {
    let Some((is_ca, _)) = ca.basic_constraints else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_TRUST_CA_CONSTRAINT_INVALID",
        ));
    };
    if !is_ca {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_TRUST_CA_CONSTRAINT_INVALID",
        ));
    }
    if let Some((ref ku_bytes, unused)) = ca.key_usage
        && !bit_is_set(ku_bytes, unused, 5)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_TRUST_KEY_USAGE_INVALID",
        ));
    }
    Ok(())
}

impl XmlTrustPolicy for X509ChainTrustPolicy {
    fn resolve_verification_keys(
        &self,
        key_info: &XmlKeyInfo,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        self.resolve_verification_keys_for_usage(key_info, X509RequiredKeyUsage::DigitalSignature)
    }

    fn resolve_verification_keys_for_usage(
        &self,
        key_info: &XmlKeyInfo,
        required_usage: X509RequiredKeyUsage,
    ) -> Result<Vec<XmlPublicKey>, XmlSecurityError> {
        let eval_time = self.effective_eval_time_unix();
        if let Some(leaf_der) = key_info.x509_certificates_der.first() {
            let extra = key_info.x509_certificates_der.get(1..).unwrap_or(&[]);
            if !XmlKeyInfoMatcher::matches_key_info_against_cert_der(
                key_info,
                leaf_der,
                XmlKeyInfoMatchMode::PublicKey,
            )? {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_KEYINFO_CONFLICTING_KEYS",
                ));
            }
            let validated = self.validate_certificate_der_at_for_usage(
                leaf_der,
                extra,
                eval_time,
                required_usage,
            )?;
            return Ok(vec![validated.leaf_public_key]);
        }

        if !self.known_signers.is_empty() {
            let has_hint = key_info.x509_ski.is_some()
                || key_info.x509_issuer_serial.is_some()
                || key_info.x509_subject_name.is_some()
                || key_info.key_value_spki_der.is_some()
                || key_info.x509_thumbprint_sha1.is_some();
            let mut keys = Vec::new();
            let mut last_err: Option<XmlSecurityError> = None;
            for known in &self.known_signers {
                if has_hint
                    && !XmlKeyInfoMatcher::matches_key_info_against_cert_der(
                        key_info,
                        &known.der,
                        XmlKeyInfoMatchMode::PublicKey,
                    )?
                {
                    continue;
                }
                match self.validate_certificate_der_at_for_usage(
                    &known.der,
                    &[],
                    eval_time,
                    required_usage,
                ) {
                    Ok(validated) => keys.push(validated.leaf_public_key),
                    Err(e) => last_err = Some(e),
                }
            }
            if !keys.is_empty() {
                return Ok(keys);
            }
            if let Some(e) = last_err {
                return Err(e);
            }
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_SEC_UNTRUSTED_CERT",
            ));
        }

        Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_TRUST_MISSING_CERT",
        ))
    }
}

#[cfg(test)]
mod leaf_cache_tests {
    use super::*;

    fn dummy_entry(thumb: &str) -> CachedLeafEntry {
        CachedLeafEntry {
            chain: Vec::new(),
            validated: ValidatedX509Chain {
                chain_certificates_der: Vec::new(),
                leaf_public_key: XmlPublicKey::Ecdsa {
                    curve: EcCurve::P256,
                    uncompressed_point: Vec::new(),
                },
                leaf_thumbprint_sha256: thumb.to_owned(),
                leaf_subject: thumb.to_owned(),
            },
        }
    }

    #[test]
    fn leaf_cert_cache_shares_arc_and_evicts_least_recently_used() {
        let mut cache = LeafCertCache::new(2);
        cache.insert("k1".to_owned(), dummy_entry("t1"));
        cache.insert("k2".to_owned(), dummy_entry("t2"));
        assert_eq!(cache.len(), 2);

        // Promote k1; repeated hits share the same Arc allocation.
        let h1 = cache.get_and_promote("k1");
        let h2 = cache.get_and_promote("k1");
        assert!(h1.is_some() && h2.is_some());
        if let (Some(a), Some(b)) = (h1, h2) {
            assert!(Arc::ptr_eq(&a, &b));
        }

        // Inserting k3 must evict k2 (least recently used), keeping k1 and k3.
        cache.insert("k3".to_owned(), dummy_entry("t3"));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_and_promote("k2").is_none());
        assert!(cache.get_and_promote("k1").is_some());
        assert!(cache.get_and_promote("k3").is_some());
    }
}
