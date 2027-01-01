//! Offline-only ASN.1 DER validator and synthetic test encoder for X.509 CRLs and RFC 6960
//! OCSP responses (zero network calls).

use corexml_crypto::{
    X509OfflineCrlValidator, X509RequiredKeyUsage, XmlDigestAlgorithm, XmlDigestSigner, XmlKeyInfo,
    XmlSecurityError, XmlSecurityFailureKind, XmlTrustPolicy, verify_raw_signature_with_key,
};

use crate::constants::{BASIC_OCSP_RESPONSE_OID, OCSP_SIGNING_EKU_OID, digest_for_signature};
use crate::der_codec::{
    TAG_CTX0_CONSTRUCTED, TAG_CTX0_PRIMITIVE, TAG_CTX1_CONSTRUCTED, TAG_CTX1_PRIMITIVE,
    TAG_CTX2_CONSTRUCTED, TAG_CTX2_PRIMITIVE, TAG_ENUMERATED, TAG_GENERALIZED_TIME, TAG_NULL,
    TAG_SEQUENCE, bad_der, cert_has_eku, cert_issuer_der, cert_spki_der, cert_subject_der,
    cert_validity_unix, ct_eq, decode_bit_string_aligned, decode_int_be, decode_octets,
    decode_oid_tlv, decode_time_unix, der_alg_id_digest, der_alg_id_sig, der_bit_string,
    der_ctx_constructed, der_enum, der_generalized_time_unix, der_int_u64, der_int_unsigned_be,
    der_octets, der_oid_str, der_seq, der_tlv, load_cert_bounded, parse_digest_alg_id,
    parse_sig_alg_id, read_seq_children, read_single_tlv, serial_bytes_eq, sign_cms_der,
};
use crate::models::XadesLimits;

/// Validation outcome returned by [`validate_crl_der`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlValidationOutcome {
    /// `true` when the CRL issuer matched the signer certificate issuer.
    pub covers_signer: bool,
    /// `true` when the CRL cryptographic signature was verified against the trust policy.
    pub signature_verified: bool,
}

/// Detailed CRL validation outcome including `thisUpdate` / `nextUpdate` freshness timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetailedCrlValidationOutcome {
    /// Core coverage and signature flags.
    pub outcome: CrlValidationOutcome,
    /// CRL `thisUpdate` UTC Unix seconds.
    pub this_update_unix: i64,
    /// Optional CRL `nextUpdate` UTC Unix seconds.
    pub next_update_unix: Option<i64>,
}

/// Certificate revocation status parsed from an RFC 6960 OCSP `SingleResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspCertStatus {
    /// Certificate is not revoked (`good [0] IMPLICIT NULL`).
    Good,
    /// Certificate is revoked (`revoked [1] IMPLICIT RevokedInfo`).
    Revoked,
    /// Certificate status is unknown (`unknown [2] IMPLICIT UnknownInfo`).
    Unknown,
}

/// Validation outcome returned by [`validate_ocsp_response_der`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcspValidationOutcome {
    /// `true` when a `SingleResponse` matched the signer certificate.
    pub covers_signer: bool,
    /// `true` when the OCSP response signature was verified against the trust policy.
    pub signature_verified: bool,
}

/// Detailed OCSP validation outcome including `producedAt`, `thisUpdate`, and `nextUpdate`
/// freshness timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetailedOcspValidationOutcome {
    /// Core coverage and signature flags.
    pub outcome: OcspValidationOutcome,
    /// `ResponseData.producedAt` UTC Unix seconds.
    pub produced_at_unix: i64,
    /// Matched `SingleResponse.thisUpdate` UTC Unix seconds (when `covers_signer == true`).
    pub this_update_unix: Option<i64>,
    /// Matched `SingleResponse.nextUpdate` UTC Unix seconds (if present).
    pub next_update_unix: Option<i64>,
}

/// Strictly validates an embedded DER-encoded X.509 CRL offline (no network), delegating
/// ASN.1 CRL parsing, critical-extension rejection, `cRLSign` KeyUsage checking, and signature
/// verification to [`corexml_crypto::X509OfflineCrlValidator`].
#[allow(clippy::too_many_arguments)]
pub fn validate_crl_der(
    crl_der: &[u8],
    signer_cert_der: &[u8],
    issuer_certs_der: &[Vec<u8>],
    allowed_digests: &[XmlDigestAlgorithm],
    limits: &XadesLimits,
    rev_trust_policy: Option<&dyn XmlTrustPolicy>,
    require_signature: bool,
    min_rsa_bits: usize,
    eval_time_unix: i64,
) -> Result<CrlValidationOutcome, XmlSecurityError> {
    validate_crl_der_detailed(
        crl_der,
        signer_cert_der,
        issuer_certs_der,
        allowed_digests,
        limits,
        rev_trust_policy,
        require_signature,
        min_rsa_bits,
        eval_time_unix,
    )
    .map(|d| d.outcome)
}

/// Strictly validates an embedded DER-encoded X.509 CRL offline and returns its `thisUpdate` /
/// `nextUpdate` timestamps for ETSI EN 319 132-1 `B-LT` freshness enforcement.
#[allow(clippy::too_many_arguments)]
pub fn validate_crl_der_detailed(
    crl_der: &[u8],
    signer_cert_der: &[u8],
    issuer_certs_der: &[Vec<u8>],
    allowed_digests: &[XmlDigestAlgorithm],
    limits: &XadesLimits,
    rev_trust_policy: Option<&dyn XmlTrustPolicy>,
    require_signature: bool,
    min_rsa_bits: usize,
    eval_time_unix: i64,
) -> Result<DetailedCrlValidationOutcome, XmlSecurityError> {
    if crl_der.is_empty() || crl_der.len() > limits.max_crl_der_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_CRL_SIZE_INVALID",
        ));
    }
    if require_signature && rev_trust_policy.is_none() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_REVOCATION_TRUST_REQUIRED",
        ));
    }

    let signer_cert = load_cert_bounded(signer_cert_der, limits.max_certificate_der_bytes)?;
    let signer_issuer = cert_issuer_der(&signer_cert)?;
    let signer_serial = signer_cert.tbs_certificate.serial_number.as_bytes();

    let parsed = X509OfflineCrlValidator::parse_crl_der(crl_der, limits.max_crl_der_bytes)
        .map_err(map_crl_parse_error)?;

    let inner_digest = digest_for_signature(parsed.signature_algorithm)?;
    if !allowed_digests.contains(&inner_digest) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_CRL_DISALLOWED_ALG",
        ));
    }

    // Evaluate trust policy (`cRLSign` KeyUsage) and verify CRL cryptographic signature
    // BEFORE checking freshness timestamps or revoked status, eliminating pre-auth oracles.
    let mut signature_verified = false;
    if let Some(trust) = rev_trust_policy {
        // Filter embedded issuer certificates: if any matches the CRL issuer subject and carries
        // a KeyUsage extension lacking `cRLSign`, reject fail-closed.
        let mut eligible_issuers = Vec::with_capacity(issuer_certs_der.len());
        for ic_der in issuer_certs_der {
            if let Ok(ic) = load_cert_bounded(ic_der, limits.max_certificate_der_bytes)
                && let Ok(sub_der) = cert_subject_der(&ic)
                && ct_eq(&sub_der, parsed.issuer_der)
                && !X509OfflineCrlValidator::issuer_can_sign_crl(ic_der, false)?
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_CRL_SIGNATURE_INVALID",
                ));
            }
            eligible_issuers.push(ic_der.clone());
        }
        let ki = XmlKeyInfo::from_certificates(eligible_issuers);
        let candidates =
            trust.resolve_verification_keys_for_usage(&ki, X509RequiredKeyUsage::CrlSign)?;
        let mut ok = false;
        for (attempt, key) in candidates.iter().enumerate() {
            if attempt >= limits.max_candidate_verification_attempts {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_XADES_CANDIDATE_KEY_LIMIT",
                ));
            }
            if X509OfflineCrlValidator::verify_crl_signature(&parsed, key, min_rsa_bits).is_ok() {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_XADES_CRL_SIGNATURE_INVALID",
            ));
        }
        signature_verified = true;
    }

    if let Some(nu) = parsed.next_update_unix
        && nu < parsed.this_update_unix
    {
        return Err(bad_der("CXML_XADES_CRL_INVALID_WINDOW"));
    }
    if eval_time_unix < parsed.this_update_unix {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_CRL_NOT_YET_VALID",
        ));
    }
    if let Some(nu) = parsed.next_update_unix
        && eval_time_unix > nu
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_CRL_EXPIRED",
        ));
    }

    let covers_signer = ct_eq(parsed.issuer_der, &signer_issuer);
    if covers_signer && parsed.is_serial_revoked(signer_serial) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_SIGNER_CERT_REVOKED",
        ));
    }

    Ok(DetailedCrlValidationOutcome {
        outcome: CrlValidationOutcome {
            covers_signer,
            signature_verified,
        },
        this_update_unix: parsed.this_update_unix,
        next_update_unix: parsed.next_update_unix,
    })
}

fn map_crl_parse_error(err: XmlSecurityError) -> XmlSecurityError {
    match err.code {
        "CXML_TRUST_CRL_SIZE_INVALID" => XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_CRL_SIZE_INVALID",
        ),
        "CXML_TRUST_CRL_BAD_VERSION" => bad_der("CXML_XADES_CRL_BAD_VERSION"),
        "CXML_TRUST_CRL_ALG_MISMATCH" => XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_CRL_ALG_MISMATCH",
        ),
        "CXML_TRUST_CRL_CRITICAL_EXT" => XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_CRL_UNHANDLED_CRITICAL_EXT",
        ),
        "CXML_TRUST_ALGORITHM_UNSUPPORTED" => XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_CRL_DISALLOWED_ALG",
        ),
        _ => bad_der("CXML_XADES_CRL_MALFORMED_DER"),
    }
}

/// Strictly validates an embedded DER-encoded RFC 6960 OCSP response offline (no network).
#[allow(clippy::too_many_arguments)]
pub fn validate_ocsp_response_der(
    ocsp_der: &[u8],
    signer_cert_der: &[u8],
    issuer_certs_der: &[Vec<u8>],
    allowed_digests: &[XmlDigestAlgorithm],
    limits: &XadesLimits,
    rev_trust_policy: Option<&dyn XmlTrustPolicy>,
    require_signature: bool,
    min_rsa_bits: usize,
    eval_time_unix: i64,
) -> Result<OcspValidationOutcome, XmlSecurityError> {
    validate_ocsp_response_der_detailed(
        ocsp_der,
        signer_cert_der,
        issuer_certs_der,
        allowed_digests,
        limits,
        rev_trust_policy,
        require_signature,
        min_rsa_bits,
        eval_time_unix,
    )
    .map(|d| d.outcome)
}

/// Strictly validates an embedded DER-encoded RFC 6960 OCSP response offline and returns its
/// `producedAt`, `thisUpdate`, and `nextUpdate` timestamps for `B-LT` freshness enforcement.
#[allow(clippy::too_many_arguments)]
pub fn validate_ocsp_response_der_detailed(
    ocsp_der: &[u8],
    signer_cert_der: &[u8],
    issuer_certs_der: &[Vec<u8>],
    allowed_digests: &[XmlDigestAlgorithm],
    limits: &XadesLimits,
    rev_trust_policy: Option<&dyn XmlTrustPolicy>,
    require_signature: bool,
    min_rsa_bits: usize,
    eval_time_unix: i64,
) -> Result<DetailedOcspValidationOutcome, XmlSecurityError> {
    if ocsp_der.is_empty() || ocsp_der.len() > limits.max_ocsp_der_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_OCSP_SIZE_INVALID",
        ));
    }
    if require_signature && rev_trust_policy.is_none() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_REVOCATION_TRUST_REQUIRED",
        ));
    }

    let signer_cert = load_cert_bounded(signer_cert_der, limits.max_certificate_der_bytes)?;
    let signer_issuer_der = cert_issuer_der(&signer_cert)?;
    let signer_serial = signer_cert.tbs_certificate.serial_number.as_bytes();

    let resp_seq = read_single_tlv(ocsp_der, TAG_SEQUENCE)?;
    let resp_ch = read_seq_children(resp_seq.value)?;
    if resp_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let (Some(&status_tlv), Some(&rb_ctx)) = (resp_ch.first(), resp_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    if status_tlv.tag != TAG_ENUMERATED || status_tlv.value != [0] {
        return Err(bad_der("CXML_XADES_OCSP_UNSUCCESSFUL"));
    }
    if rb_ctx.tag != TAG_CTX0_CONSTRUCTED {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let rb_seq = read_single_tlv(rb_ctx.value, TAG_SEQUENCE)?;
    let rb_ch = read_seq_children(rb_seq.value)?;
    if rb_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let (Some(&type_oid_tlv), Some(&basic_octets_tlv)) = (rb_ch.first(), rb_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    if decode_oid_tlv(type_oid_tlv)?.to_string() != BASIC_OCSP_RESPONSE_OID {
        return Err(bad_der("CXML_XADES_OCSP_UNSUPPORTED_TYPE"));
    }
    let basic_der = decode_octets(basic_octets_tlv)?;
    let basic_seq = read_single_tlv(basic_der, TAG_SEQUENCE)?;
    let basic_ch = read_seq_children(basic_seq.value)?;
    if basic_ch.len() < 3 {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let (Some(&tbs_tlv), Some(&sig_alg_tlv), Some(&sig_bits_tlv)) =
        (basic_ch.first(), basic_ch.get(1), basic_ch.get(2))
    else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    let sig_alg = parse_sig_alg_id(sig_alg_tlv, None)?;
    let sig_digest = digest_for_signature(sig_alg)?;
    if !allowed_digests.contains(&sig_digest) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_OCSP_DISALLOWED_ALG",
        ));
    }
    let sig_bytes = decode_bit_string_aligned(sig_bits_tlv)?;

    // Extract optional embedded responder certificate and evaluate trust policy + verify
    // BasicOCSPResponse cryptographic signature BEFORE checking producedAt, SingleResponse
    // freshness, or revoked/unknown status.
    let mut embedded_responder_der: Option<Vec<u8>> = None;
    if let Some(&certs_ctx) = basic_ch.get(3)
        && certs_ctx.tag == TAG_CTX0_CONSTRUCTED
    {
        let seq = read_single_tlv(certs_ctx.value, TAG_SEQUENCE)?;
        if let Some(&c_tlv) = read_seq_children(seq.value)?.first() {
            embedded_responder_der = Some(c_tlv.raw.to_vec());
        }
    }

    let mut signature_verified = false;
    if let Some(trust) = rev_trust_policy {
        let mut verified = false;
        if let Some(ref resp_der) = embedded_responder_der {
            let resp_cert = load_cert_bounded(resp_der, limits.max_certificate_der_bytes)?;
            let ki = XmlKeyInfo::from_certificates(vec![resp_der.clone()]);
            let trusted = trust
                .resolve_verification_keys_for_usage(&ki, X509RequiredKeyUsage::DigitalSignature)?;
            if trusted.is_empty() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_OCSP_SIGNATURE_INVALID",
                ));
            }
            for (attempt, key) in trusted.iter().enumerate() {
                if attempt >= limits.max_candidate_verification_attempts {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_CANDIDATE_KEY_LIMIT",
                    ));
                }
                if verify_raw_signature_with_key(
                    key,
                    sig_alg,
                    min_rsa_bits,
                    tbs_tlv.raw,
                    sig_bytes,
                    true,
                )
                .is_ok()
                {
                    verified = true;
                    break;
                }
            }
            if !verified {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_XADES_OCSP_SIGNATURE_INVALID",
                ));
            }
            let is_ca_self = issuer_certs_der
                .iter()
                .any(|ic| ct_eq(ic.as_slice(), resp_der.as_slice()));
            if !is_ca_self && !cert_has_eku(&resp_cert, OCSP_SIGNING_EKU_OID, false) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_OCSP_MISSING_EKU",
                ));
            }
            let (nb, na) = cert_validity_unix(&resp_cert)?;
            if eval_time_unix < nb || eval_time_unix > na {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_OCSP_CERT_EXPIRED",
                ));
            }
        } else {
            let keys = trust.resolve_verification_keys_for_usage(
                &XmlKeyInfo::default(),
                X509RequiredKeyUsage::DigitalSignature,
            )?;
            for (attempt, k) in keys.iter().enumerate() {
                if attempt >= limits.max_candidate_verification_attempts {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_XADES_CANDIDATE_KEY_LIMIT",
                    ));
                }
                if verify_raw_signature_with_key(
                    k,
                    sig_alg,
                    min_rsa_bits,
                    tbs_tlv.raw,
                    sig_bytes,
                    true,
                )
                .is_ok()
                {
                    verified = true;
                    break;
                }
            }
            if !verified {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_XADES_OCSP_SIGNATURE_INVALID",
                ));
            }
        }
        signature_verified = true;
    }

    let tbs_ch = read_seq_children(tbs_tlv.value)?;
    let mut idx = 0usize;
    if let Some(&first) = tbs_ch.first()
        && first.tag == TAG_CTX0_CONSTRUCTED
    {
        idx += 1;
    }
    let Some(&responder_id_tlv) = tbs_ch.get(idx) else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    idx += 1;
    if responder_id_tlv.tag != TAG_CTX1_CONSTRUCTED && responder_id_tlv.tag != TAG_CTX2_CONSTRUCTED
    {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let Some(&produced_tlv) = tbs_ch.get(idx) else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    idx += 1;
    let produced_at = decode_time_unix(produced_tlv)?;
    if eval_time_unix < produced_at {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_OCSP_NOT_YET_VALID",
        ));
    }
    let Some(&responses_tlv) = tbs_ch.get(idx) else {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    };
    if responses_tlv.tag != TAG_SEQUENCE {
        return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
    }
    let singles = read_seq_children(responses_tlv.value)?;
    if singles.is_empty() {
        return Err(bad_der("CXML_XADES_OCSP_EMPTY_RESPONSES"));
    }

    let mut covers_signer = false;
    let mut matched_this_update: Option<i64> = None;
    let mut matched_next_update: Option<i64> = None;
    for single in singles {
        let s_ch = read_seq_children(single.value)?;
        if s_ch.len() < 3 {
            return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
        }
        let (Some(&cert_id_tlv), Some(&status_tlv), Some(&this_upd_tlv)) =
            (s_ch.first(), s_ch.get(1), s_ch.get(2))
        else {
            return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
        };
        let cid_ch = read_seq_children(cert_id_tlv.value)?;
        if cid_ch.len() != 4 {
            return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
        }
        let (Some(&cid_hash_alg), Some(&cid_name_hash), Some(&cid_key_hash), Some(&cid_serial)) =
            (cid_ch.first(), cid_ch.get(1), cid_ch.get(2), cid_ch.get(3))
        else {
            return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER"));
        };
        let hash_alg = parse_digest_alg_id(cid_hash_alg)?;
        if !allowed_digests.contains(&hash_alg) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_XADES_OCSP_DISALLOWED_ALG",
            ));
        }
        let name_hash = decode_octets(cid_name_hash)?;
        let key_hash = decode_octets(cid_key_hash)?;
        let cid_ser = decode_int_be(cid_serial)?;

        let expected_name_hash = hash_alg.digest_bytes(&signer_issuer_der);
        let issuer_key_match = issuer_certs_der.iter().any(|ic_der| {
            let Ok(ic) = load_cert_bounded(ic_der, limits.max_certificate_der_bytes) else {
                return false;
            };
            let Ok(spki) = ic
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .ok_or(())
            else {
                return false;
            };
            let kh = hash_alg.digest_bytes(spki);
            ct_eq(kh.as_ref(), key_hash)
        });

        let matched = ct_eq(expected_name_hash.as_ref(), name_hash)
            && serial_bytes_eq(&cid_ser, signer_serial)
            && (issuer_certs_der.is_empty() || issuer_key_match);
        if !matched {
            continue;
        }
        covers_signer = true;

        let this_upd = decode_time_unix(this_upd_tlv)?;
        if eval_time_unix < this_upd {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_XADES_OCSP_NOT_YET_VALID",
            ));
        }
        matched_this_update = Some(this_upd);
        if let Some(&nu_ctx) = s_ch.get(3)
            && nu_ctx.tag == TAG_CTX0_CONSTRUCTED
        {
            let nu_tlv = read_single_tlv(nu_ctx.value, TAG_GENERALIZED_TIME)?;
            let next_upd = decode_time_unix(nu_tlv)?;
            if next_upd < this_upd {
                return Err(bad_der("CXML_XADES_OCSP_INVALID_WINDOW"));
            }
            if eval_time_unix > next_upd {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_OCSP_EXPIRED",
                ));
            }
            matched_next_update = Some(next_upd);
        }
        match status_tlv.tag {
            TAG_CTX0_PRIMITIVE => {} // good
            TAG_CTX1_CONSTRUCTED | TAG_CTX1_PRIMITIVE => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_SIGNER_CERT_REVOKED",
                ));
            }
            TAG_CTX2_PRIMITIVE | TAG_CTX2_CONSTRUCTED => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_XADES_OCSP_STATUS_UNKNOWN",
                ));
            }
            _ => return Err(bad_der("CXML_XADES_OCSP_MALFORMED_DER")),
        }
    }

    Ok(DetailedOcspValidationOutcome {
        outcome: OcspValidationOutcome {
            covers_signer,
            signature_verified,
        },
        produced_at_unix: produced_at,
        this_update_unix: matched_this_update,
        next_update_unix: matched_next_update,
    })
}

/// Builds a synthetic DER-encoded X.509 v2 CRL for deterministic offline testing.
pub fn create_synthetic_crl_der(
    issuer_cert_der: &[u8],
    issuer_signer: &dyn XmlDigestSigner,
    this_update_unix: i64,
    next_update_unix: i64,
    revoked_serials: &[&[u8]],
    revocation_time_unix: i64,
) -> Result<Vec<u8>, XmlSecurityError> {
    let issuer_cert = load_cert_bounded(issuer_cert_der, 1024 * 1024)?;
    let issuer_name = cert_subject_der(&issuer_cert)?;
    let sig_alg_id = der_alg_id_sig(issuer_signer.algorithm())?;

    let mut tbs_parts = vec![
        der_int_u64(1), // v2
        sig_alg_id.clone(),
        issuer_name,
        der_generalized_time_unix(this_update_unix)?,
        der_generalized_time_unix(next_update_unix)?,
    ];
    if !revoked_serials.is_empty() {
        let mut entries = Vec::with_capacity(revoked_serials.len());
        for ser in revoked_serials {
            entries.push(der_seq(&[
                der_int_unsigned_be(ser),
                der_generalized_time_unix(revocation_time_unix)?,
            ]));
        }
        tbs_parts.push(der_seq(&entries));
    }
    let tbs_der = der_seq(&tbs_parts);
    let (_, sig_bytes) = sign_cms_der(&tbs_der, issuer_signer)?;
    Ok(der_seq(&[tbs_der, sig_alg_id, der_bit_string(&sig_bytes)]))
}

/// Builds a synthetic DER-encoded RFC 6960 `OCSPResponse` for deterministic offline testing.
#[allow(clippy::too_many_arguments)]
pub fn create_synthetic_ocsp_response_der(
    issuer_cert_der: &[u8],
    signer_cert_der: &[u8],
    responder_cert_der: &[u8],
    responder_signer: &dyn XmlDigestSigner,
    hash_alg: XmlDigestAlgorithm,
    status: OcspCertStatus,
    this_update_unix: i64,
    next_update_unix: i64,
) -> Result<Vec<u8>, XmlSecurityError> {
    let issuer_cert = load_cert_bounded(issuer_cert_der, 1024 * 1024)?;
    let signer_cert = load_cert_bounded(signer_cert_der, 1024 * 1024)?;
    let responder_cert = load_cert_bounded(responder_cert_der, 1024 * 1024)?;

    let signer_issuer = cert_issuer_der(&signer_cert)?;
    let issuer_key_bytes = issuer_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| bad_der("CXML_XADES_INVALID_CERT"))?;
    let name_hash = hash_alg.digest_bytes(&signer_issuer);
    let key_hash = hash_alg.digest_bytes(issuer_key_bytes);

    let cert_id = der_seq(&[
        der_alg_id_digest(hash_alg)?,
        der_octets(name_hash.as_ref()),
        der_octets(key_hash.as_ref()),
        der_int_unsigned_be(signer_cert.tbs_certificate.serial_number.as_bytes()),
    ]);
    let status_tlv = match status {
        OcspCertStatus::Good => vec![TAG_CTX0_PRIMITIVE, 0x00],
        OcspCertStatus::Revoked => {
            der_ctx_constructed(1, &der_generalized_time_unix(this_update_unix)?)
        }
        OcspCertStatus::Unknown => vec![TAG_CTX2_PRIMITIVE, 0x00],
    };
    let single = der_seq(&[
        cert_id,
        status_tlv,
        der_generalized_time_unix(this_update_unix)?,
        der_ctx_constructed(0, &der_generalized_time_unix(next_update_unix)?),
    ]);
    let resp_name = cert_subject_der(&responder_cert)?;
    let tbs = der_seq(&[
        der_ctx_constructed(1, &resp_name),
        der_generalized_time_unix(this_update_unix)?,
        der_seq(&[single]),
    ]);
    let sig_alg_id = der_alg_id_sig(responder_signer.algorithm())?;
    let (_, sig_bytes) = sign_cms_der(&tbs, responder_signer)?;
    let basic_der = der_seq(&[
        tbs,
        sig_alg_id,
        der_bit_string(&sig_bytes),
        der_ctx_constructed(0, &der_seq(&[responder_cert_der.to_vec()])),
    ]);
    let resp_bytes = der_seq(&[
        der_oid_str(BASIC_OCSP_RESPONSE_OID)?,
        der_octets(&basic_der),
    ]);
    let _ = (TAG_NULL, cert_spki_der(&responder_cert)?);
    Ok(der_seq(&[der_enum(0), der_ctx_constructed(0, &resp_bytes)]))
}

#[allow(dead_code)]
fn _keep_tlv_check() -> u8 {
    der_tlv(TAG_NULL, &[]).len() as u8
}
