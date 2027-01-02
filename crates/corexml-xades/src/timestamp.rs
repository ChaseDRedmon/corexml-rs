//! Offline RFC 3161 CMS `ContentInfo`/`SignedData`/`TSTInfo` and RFC 5035 `IssuerSerial`
//! DER codec and strict validator backed by `der`, `x509-cert`, and `aws-lc-rs`.

use corexml_crypto::{
    X509RequiredKeyUsage, XmlDigestAlgorithm, XmlDigestSigner, XmlKeyInfo, XmlSecurityError,
    XmlSecurityFailureKind, XmlTrustPolicy, verify_raw_signature_with_key,
};

use crate::constants::{
    DEFAULT_SYNTHETIC_TSA_POLICY_OID, SIGNED_DATA_OID, TIME_STAMPING_EKU_OID,
    TST_INFO_CONTENT_TYPE_OID, digest_for_signature, digest_len,
};
use crate::der_codec::{
    TAG_CTX0_CONSTRUCTED, TAG_CTX4_CONSTRUCTED, TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE,
    TAG_SET, bad_der, cert_has_eku, cert_issuer_der, cert_validity_unix, ct_eq, decode_int_be,
    decode_octets, decode_oid_tlv, decode_time_unix, der_alg_id_digest, der_alg_id_sig,
    der_ctx_constructed, der_generalized_time_unix, der_int_u64, der_int_unsigned_be, der_octets,
    der_oid_str, der_seq, der_set, load_cert_bounded, parse_digest_alg_id, parse_sig_alg_id,
    read_seq_children, read_single_tlv, serial_bytes_eq, sign_cms_der,
};
use crate::models::{XadesLimits, XadesTimestampInfo};

/// Encodes RFC 5035 `IssuerSerial ::= SEQUENCE { issuer GeneralNames([4] Name), serial INTEGER }`.
pub fn encode_issuer_serial_v2(cert_der: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
    let cert = load_cert_bounded(cert_der, 1024 * 1024)?;
    let issuer_der = cert_issuer_der(&cert)?;
    let serial_bytes = cert.tbs_certificate.serial_number.as_bytes();
    let gen_name = der_ctx_constructed(4, &issuer_der);
    let gen_names = der_seq(&[gen_name]);
    Ok(der_seq(&[gen_names, der_int_unsigned_be(serial_bytes)]))
}

/// Returns `true` when RFC 5035 `IssuerSerial` DER matches `cert_der`'s issuer and serial.
#[must_use]
pub fn verify_issuer_serial_v2_matches(issuer_serial_der: &[u8], cert_der: &[u8]) -> bool {
    let Ok(cert) = load_cert_bounded(cert_der, 1024 * 1024) else {
        return false;
    };
    let Ok(expected_issuer) = cert_issuer_der(&cert) else {
        return false;
    };
    let Ok(seq) = read_single_tlv(issuer_serial_der, TAG_SEQUENCE) else {
        return false;
    };
    let Ok(items) = read_seq_children(seq.value) else {
        return false;
    };
    if items.len() != 2 {
        return false;
    }
    let (Some(&gn_tlv), Some(&serial_tlv)) = (items.first(), items.get(1)) else {
        return false;
    };
    if gn_tlv.tag != TAG_SEQUENCE {
        return false;
    }
    let Ok(gns) = read_seq_children(gn_tlv.value) else {
        return false;
    };
    let Some(&dir_name_ctx) = gns.first() else {
        return false;
    };
    if dir_name_ctx.tag != TAG_CTX4_CONSTRUCTED || gns.len() != 1 {
        return false;
    }
    let Ok(serial_be) = decode_int_be(serial_tlv) else {
        return false;
    };
    ct_eq(dir_name_ctx.value, &expected_issuer)
        && serial_bytes_eq(&serial_be, cert.tbs_certificate.serial_number.as_bytes())
}

/// Builds a deterministic DER-encoded RFC 3161 CMS timestamp token signed by `tsa_signer`.
pub fn create_synthetic_timestamp_token(
    message_imprint: &[u8],
    digest_alg: XmlDigestAlgorithm,
    tsa_signer: &dyn XmlDigestSigner,
    tsa_cert_der: &[u8],
    gen_time_unix: i64,
    serial_bytes: &[u8],
    policy_oid: Option<&str>,
) -> Result<Vec<u8>, XmlSecurityError> {
    if message_imprint.len() != digest_len(digest_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_TST_IMPRINT_LEN",
        ));
    }
    let tsa_cert = load_cert_bounded(tsa_cert_der, 1024 * 1024)?;
    let issuer_der = cert_issuer_der(&tsa_cert)?;
    let tsa_serial = tsa_cert.tbs_certificate.serial_number.as_bytes();
    let policy = policy_oid.unwrap_or(DEFAULT_SYNTHETIC_TSA_POLICY_OID);
    let serial = if serial_bytes.is_empty() {
        &[1u8][..]
    } else {
        serial_bytes
    };

    let msg_imprint_seq = der_seq(&[der_alg_id_digest(digest_alg)?, der_octets(message_imprint)]);
    let tst_info_der = der_seq(&[
        der_int_u64(1),
        der_oid_str(policy)?,
        msg_imprint_seq,
        der_int_unsigned_be(serial),
        der_generalized_time_unix(gen_time_unix)?,
    ]);

    let (sig_alg, sig_bytes) = sign_cms_der(&tst_info_der, tsa_signer)?;
    let sig_digest_alg = digest_for_signature(sig_alg)?;
    let digest_alg_id = der_alg_id_digest(sig_digest_alg)?;

    let issuer_and_serial = der_seq(&[issuer_der, der_int_unsigned_be(tsa_serial)]);
    let signer_info = der_seq(&[
        der_int_u64(1),
        issuer_and_serial,
        digest_alg_id.clone(),
        der_alg_id_sig(sig_alg)?,
        der_octets(&sig_bytes),
    ]);

    let encap_content = der_seq(&[
        der_oid_str(TST_INFO_CONTENT_TYPE_OID)?,
        der_ctx_constructed(0, &der_octets(&tst_info_der)),
    ]);

    let signed_data = der_seq(&[
        der_int_u64(3),
        der_set(&[digest_alg_id]),
        encap_content,
        der_ctx_constructed(0, tsa_cert_der),
        der_set(&[signer_info]),
    ]);

    Ok(der_seq(&[
        der_oid_str(SIGNED_DATA_OID)?,
        der_ctx_constructed(0, &signed_data),
    ]))
}

struct ParsedCmsTimestamp {
    imprint_digest_alg: XmlDigestAlgorithm,
    message_imprint: Vec<u8>,
    gen_time_unix: i64,
    serial_number: Vec<u8>,
    policy_oid: String,
    tst_info_der: Vec<u8>,
    signed_data_digest_alg: XmlDigestAlgorithm,
    signer_digest_alg: XmlDigestAlgorithm,
    signer_sig_alg: corexml_crypto::XmlSignatureAlgorithm,
    signer_issuer_der: Vec<u8>,
    signer_serial_be: Vec<u8>,
    signature_bytes: Vec<u8>,
    tsa_cert_der: Vec<u8>,
}

fn parse_cms_timestamp_core(
    token_der: &[u8],
    limits: &XadesLimits,
) -> Result<ParsedCmsTimestamp, XmlSecurityError> {
    if token_der.is_empty() || token_der.len() > limits.max_timestamp_der_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_TST_SIZE_INVALID",
        ));
    }
    let ci = read_single_tlv(token_der, TAG_SEQUENCE)?;
    let ci_ch = read_seq_children(ci.value)?;
    if ci_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&ct_oid_tlv), Some(&sd_ctx)) = (ci_ch.first(), ci_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if decode_oid_tlv(ct_oid_tlv)?.to_string() != SIGNED_DATA_OID
        || sd_ctx.tag != TAG_CTX0_CONSTRUCTED
    {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let sd = read_single_tlv(sd_ctx.value, TAG_SEQUENCE)?;
    let sd_ch = read_seq_children(sd.value)?;
    // version, digestAlgorithms, encapContentInfo, certificates [0], signerInfos
    if sd_ch.len() < 5 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&dig_set), Some(&encap_tlv)) = (sd_ch.get(1), sd_ch.get(2)) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if dig_set.tag != TAG_SET || encap_tlv.tag != TAG_SEQUENCE {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let dig_items = read_seq_children(dig_set.value)?;
    let Some(&sd_dig_tlv) = dig_items.first() else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if dig_items.len() != 1 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let signed_data_digest_alg = parse_digest_alg_id(sd_dig_tlv)?;

    let encap_ch = read_seq_children(encap_tlv.value)?;
    if encap_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&ec_oid_tlv), Some(&ec_ctx)) = (encap_ch.first(), encap_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if decode_oid_tlv(ec_oid_tlv)?.to_string() != TST_INFO_CONTENT_TYPE_OID
        || ec_ctx.tag != TAG_CTX0_CONSTRUCTED
    {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let tst_octets = read_single_tlv(ec_ctx.value, TAG_OCTET_STRING)?;
    let tst_info_der = decode_octets(tst_octets)?;

    // Parse TSTInfo.
    let tst = read_single_tlv(tst_info_der, TAG_SEQUENCE)?;
    let tst_ch = read_seq_children(tst.value)?;
    if tst_ch.len() < 5 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&ver_tlv), Some(&pol_tlv), Some(&mi_tlv), Some(&ser_tlv), Some(&gt_tlv)) = (
        tst_ch.first(),
        tst_ch.get(1),
        tst_ch.get(2),
        tst_ch.get(3),
        tst_ch.get(4),
    ) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    let ver = decode_int_be(ver_tlv)?;
    if !serial_bytes_eq(&ver, &[1]) {
        return Err(bad_der("CXML_XADES_TST_BAD_VERSION"));
    }
    let policy_oid = decode_oid_tlv(pol_tlv)?.to_string();
    let mi_ch = read_seq_children(mi_tlv.value)?;
    if mi_tlv.tag != TAG_SEQUENCE || mi_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&mi_alg_tlv), Some(&mi_hash_tlv)) = (mi_ch.first(), mi_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    let imprint_digest_alg = parse_digest_alg_id(mi_alg_tlv)?;
    let message_imprint = decode_octets(mi_hash_tlv)?.to_vec();
    if message_imprint.len() != digest_len(imprint_digest_alg) {
        return Err(bad_der("CXML_XADES_TST_IMPRINT_LEN"));
    }
    let serial_number = decode_int_be(ser_tlv)?;
    let gen_time_unix = decode_time_unix(gt_tlv)?;

    // certificates [0] IMPLICIT CertificateSet (require embedded TSA cert).
    let Some(&certs_ctx) = sd_ch.get(3) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if certs_ctx.tag != TAG_CTX0_CONSTRUCTED {
        return Err(bad_der("CXML_XADES_TST_MISSING_CERT"));
    }
    let cert_tlvs = read_seq_children(certs_ctx.value)?;
    let Some(&tsa_cert_tlv) = cert_tlvs.first() else {
        return Err(bad_der("CXML_XADES_TST_MISSING_CERT"));
    };
    let tsa_cert_der = tsa_cert_tlv.raw.to_vec();

    // signerInfos SET (last element).
    let Some(&si_set) = sd_ch.last() else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if si_set.tag != TAG_SET {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let si_items = read_seq_children(si_set.value)?;
    if si_items.len() != 1 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let Some(&si_tlv) = si_items.first() else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    let si_ch = read_seq_children(si_tlv.value)?;
    if si_tlv.tag != TAG_SEQUENCE || si_ch.len() < 5 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (
        Some(&si_ver),
        Some(&sid_tlv),
        Some(&si_dig_tlv),
        Some(&si_sig_alg_tlv),
        Some(&si_sig_tlv),
    ) = (
        si_ch.first(),
        si_ch.get(1),
        si_ch.get(2),
        si_ch.get(3),
        si_ch.get(4),
    )
    else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if !serial_bytes_eq(&decode_int_be(si_ver)?, &[1]) || sid_tlv.tag != TAG_SEQUENCE {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let sid_ch = read_seq_children(sid_tlv.value)?;
    if sid_ch.len() != 2 {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let (Some(&issuer_tlv), Some(&serial_tlv)) = (sid_ch.first(), sid_ch.get(1)) else {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    };
    if issuer_tlv.tag != TAG_SEQUENCE || serial_tlv.tag != TAG_INTEGER {
        return Err(bad_der("CXML_XADES_TST_MALFORMED"));
    }
    let signer_issuer_der = issuer_tlv.raw.to_vec();
    let signer_serial_be = decode_int_be(serial_tlv)?;
    let signer_digest_alg = parse_digest_alg_id(si_dig_tlv)?;
    let signer_sig_alg = parse_sig_alg_id(si_sig_alg_tlv, Some(signer_digest_alg))?;
    let signature_bytes = decode_octets(si_sig_tlv)?.to_vec();

    Ok(ParsedCmsTimestamp {
        imprint_digest_alg,
        message_imprint,
        gen_time_unix,
        serial_number,
        policy_oid,
        tst_info_der: tst_info_der.to_vec(),
        signed_data_digest_alg,
        signer_digest_alg,
        signer_sig_alg,
        signer_issuer_der,
        signer_serial_be,
        signature_bytes,
        tsa_cert_der,
    })
}

/// Parses an RFC 3161 timestamp token DER without trusting or verifying the signer.
pub fn parse_timestamp_token(
    token_der: &[u8],
    limits: &XadesLimits,
) -> Result<XadesTimestampInfo, XmlSecurityError> {
    let parsed = parse_cms_timestamp_core(token_der, limits)?;
    Ok(XadesTimestampInfo {
        digest_algorithm: parsed.imprint_digest_alg,
        message_imprint: parsed.message_imprint,
        gen_time_unix: parsed.gen_time_unix,
        serial_number: parsed.serial_number,
        policy_oid: parsed.policy_oid,
        tsa_certificate_der: parsed.tsa_cert_der,
        token_der: token_der.to_vec(),
    })
}

/// Strictly parses and cryptographically verifies an RFC 3161 timestamp token DER against
/// `expected_imprint`, allowlisted digests, critical `id-kp-timeStamping` EKU, validity window,
/// and caller-supplied TSA trust policy (fail-closed if absent).
pub fn parse_and_validate_timestamp_token(
    token_der: &[u8],
    expected_imprint: &[u8],
    allowed_digests: &[XmlDigestAlgorithm],
    limits: &XadesLimits,
    tsa_trust_policy: Option<&dyn XmlTrustPolicy>,
    min_rsa_bits: usize,
    eval_time_unix: i64,
) -> Result<XadesTimestampInfo, XmlSecurityError> {
    let Some(trust) = tsa_trust_policy else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_TSA_TRUST_REQUIRED",
        ));
    };
    let parsed = parse_cms_timestamp_core(token_der, limits)?;
    if !allowed_digests.contains(&parsed.imprint_digest_alg)
        || !allowed_digests.contains(&parsed.signer_digest_alg)
        || !allowed_digests.contains(&parsed.signed_data_digest_alg)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_TST_DIGEST_DISALLOWED",
        ));
    }
    if parsed.signer_digest_alg != parsed.signed_data_digest_alg {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_XADES_TST_DIGEST_MISMATCH",
        ));
    }

    let tsa_cert = load_cert_bounded(&parsed.tsa_cert_der, limits.max_certificate_der_bytes)?;
    let cert_issuer = cert_issuer_der(&tsa_cert)?;
    if !ct_eq(&cert_issuer, &parsed.signer_issuer_der)
        || !serial_bytes_eq(
            tsa_cert.tbs_certificate.serial_number.as_bytes(),
            &parsed.signer_serial_be,
        )
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_TST_SIGNER_ID_MISMATCH",
        ));
    }

    // 1. Evaluate TSA trust policy FIRST (before verifying signatures or leaking imprint/EKU/window oracles).
    let key_info = XmlKeyInfo::from_certificates(vec![parsed.tsa_cert_der.clone()]);
    let trusted_keys = trust
        .resolve_verification_keys_for_usage(&key_info, X509RequiredKeyUsage::DigitalSignature)?;
    if trusted_keys.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_TSA_UNTRUSTED",
        ));
    }

    // 2. Verify CMS signature against trusted key(s) within candidate verification cap.
    let mut sig_ok = false;
    for (attempt, key) in trusted_keys.iter().enumerate() {
        if attempt >= limits.max_candidate_verification_attempts {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_XADES_CANDIDATE_KEY_LIMIT",
            ));
        }
        if verify_raw_signature_with_key(
            key,
            parsed.signer_sig_alg,
            min_rsa_bits,
            &parsed.tst_info_der,
            &parsed.signature_bytes,
            true,
        )
        .is_ok()
        {
            sig_ok = true;
            break;
        }
    }
    if !sig_ok {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_TST_SIGNATURE_INVALID",
        ));
    }

    // 3. Enforce critical timeStamping EKU, TSA certificate validity window, and message imprint
    //    strictly AFTER trust and signature verification succeed.
    if !cert_has_eku(&tsa_cert, TIME_STAMPING_EKU_OID, true) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_TSA_MISSING_EKU",
        ));
    }

    let (not_before, not_after) = cert_validity_unix(&tsa_cert)?;
    if parsed.gen_time_unix < not_before
        || parsed.gen_time_unix > not_after
        || eval_time_unix < not_before
        || eval_time_unix > not_after
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UntrustedSigner,
            "CXML_XADES_TSA_CERT_EXPIRED",
        ));
    }

    if !ct_eq(expected_imprint, &parsed.message_imprint) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_TST_IMPRINT_MISMATCH",
        ));
    }

    Ok(XadesTimestampInfo {
        digest_algorithm: parsed.imprint_digest_alg,
        message_imprint: parsed.message_imprint,
        gen_time_unix: parsed.gen_time_unix,
        serial_number: parsed.serial_number,
        policy_oid: parsed.policy_oid,
        tsa_certificate_der: parsed.tsa_cert_der,
        token_der: token_der.to_vec(),
    })
}
