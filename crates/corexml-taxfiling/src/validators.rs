//! Streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC v2.0, SAF-T 2.0, and
//! IRS MeF manifests and ZIP submissions.

use std::io::Read;

use corexml_core::XmlAttribute;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader};

use crate::models::{
    CBC_V1_NS, CBC_V2_NS, CRS_V1_NS, CRS_V2_NS, CRS_V3_NS, FATCA_V2_NS, IRS_MEF_NS, SAFT_V2_NS,
    TaxDecimal, TaxDiagnosticSeverity, TaxFilingDiagnostic, TaxFilingFormat,
    TaxFilingValidationOptions, TaxFilingValidationResult,
};
use crate::scanner::{
    DiagCollector, StreamingTaxHandler, find_attr, read_bounded_reader, scan_utf8,
};

/// Streaming validator for OECD Common Reporting Standard v3.0 (`urn:oecd:ties:crs:v3`).
#[derive(Debug, Clone, Copy)]
pub struct CrsV3Validator;

impl CrsV3Validator {
    /// Validates a UTF-8 CRS v3.0 stream, explicitly rejecting legacy v1/v2 versions.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, false)
    }

    /// Validates a UTF-8 CRS v3.0 stream while additionally requiring all normative `MessageSpec`
    /// mandatory fields (`TransmittingCountry`, `ReceivingCountry`, `MessageType`,
    /// `MessageRefId`, `MessageTypeIndic`, `ReportingPeriod`).
    #[must_use]
    pub fn validate_strict(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, true)
    }

    /// Validates a UTF-8 string slice as CRS v3.0 XML.
    #[must_use]
    pub fn validate_str(
        xml: &str,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate(xml.as_bytes(), options)
    }

    /// Reads and validates a CRS v3.0 stream bounded by `options.max_document_bytes`.
    #[must_use]
    pub fn validate_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Crs30, msg);
        }
        match read_bounded_reader(reader, options.max_document_bytes) {
            Ok(bytes) => Self::validate(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::Crs30, msg),
        }
    }

    fn validate_with_mode(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
        strict_mandatory_fields: bool,
    ) -> TaxFilingValidationResult {
        run_oecd(
            utf8_xml,
            options,
            TaxFilingFormat::Crs30,
            "CRS_OECD",
            CRS_V3_NS,
            CRS_V2_NS,
            CRS_V1_NS,
            "CrsBody",
            "CRS",
            "3.",
            "CRS",
            strict_mandatory_fields,
        )
    }
}

/// Streaming validator for IRS FATCA XML Schema v2.0.1 (`urn:oecd:ties:fatca:v2`).
#[derive(Debug, Clone, Copy)]
pub struct FatcaV201Validator;

impl FatcaV201Validator {
    /// Validates a UTF-8 FATCA v2.0.1 stream.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, false)
    }

    /// Validates a UTF-8 FATCA v2.0.1 stream while requiring all normative `MessageSpec` fields.
    #[must_use]
    pub fn validate_strict(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, true)
    }

    /// Validates a UTF-8 string slice as FATCA v2.0.1 XML.
    #[must_use]
    pub fn validate_str(
        xml: &str,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate(xml.as_bytes(), options)
    }

    /// Reads and validates a FATCA v2.0.1 stream bounded by `options.max_document_bytes`.
    #[must_use]
    pub fn validate_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Fatca201, msg);
        }
        match read_bounded_reader(reader, options.max_document_bytes) {
            Ok(bytes) => Self::validate(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::Fatca201, msg),
        }
    }

    fn validate_with_mode(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
        strict_mandatory_fields: bool,
    ) -> TaxFilingValidationResult {
        run_oecd(
            utf8_xml,
            options,
            TaxFilingFormat::Fatca201,
            "FATCA_OECD",
            FATCA_V2_NS,
            "",
            "",
            "FATCA",
            "FATCA",
            "2.",
            "FATCA",
            strict_mandatory_fields,
        )
    }
}

/// Streaming validator for OECD Country-by-Country Reporting v2.0 (`urn:oecd:ties:cbc:v2`).
#[derive(Debug, Clone, Copy)]
pub struct CbcV2Validator;

impl CbcV2Validator {
    /// Validates a UTF-8 CbC v2.0 stream, explicitly rejecting legacy v1.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, false)
    }

    /// Validates a UTF-8 CbC v2.0 stream while requiring all normative `MessageSpec` fields.
    #[must_use]
    pub fn validate_strict(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, true)
    }

    /// Validates a UTF-8 string slice as CbC v2.0 XML.
    #[must_use]
    pub fn validate_str(
        xml: &str,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate(xml.as_bytes(), options)
    }

    /// Reads and validates a CbC v2.0 stream bounded by `options.max_document_bytes`.
    #[must_use]
    pub fn validate_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Cbc20, msg);
        }
        match read_bounded_reader(reader, options.max_document_bytes) {
            Ok(bytes) => Self::validate(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::Cbc20, msg),
        }
    }

    fn validate_with_mode(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
        strict_mandatory_fields: bool,
    ) -> TaxFilingValidationResult {
        run_oecd(
            utf8_xml,
            options,
            TaxFilingFormat::Cbc20,
            "CBC_OECD",
            CBC_V2_NS,
            CBC_V1_NS,
            "",
            "CbcBody",
            "CBC",
            "2.",
            "CBC",
            strict_mandatory_fields,
        )
    }
}

/// Streaming validator for OECD SAF-T v2.00 (`urn:OECD:StandardAuditFile-Tax:2.00`).
#[derive(Debug, Clone, Copy)]
pub struct SaftV2Validator;

impl SaftV2Validator {
    /// Validates a UTF-8 SAF-T 2.00 stream with exact decimal debit/credit ledger reconciliation.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, false)
    }

    /// Validates a UTF-8 SAF-T 2.00 stream requiring `AuditFileVersion`, `GeneralLedgerEntries`,
    /// `TotalDebit`, and `TotalCredit`.
    #[must_use]
    pub fn validate_strict(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_with_mode(utf8_xml, options, true)
    }

    /// Validates a UTF-8 string slice as SAF-T 2.00 XML.
    #[must_use]
    pub fn validate_str(
        xml: &str,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate(xml.as_bytes(), options)
    }

    /// Reads and validates a SAF-T 2.00 stream bounded by `options.max_document_bytes`.
    #[must_use]
    pub fn validate_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Saft20, msg);
        }
        match read_bounded_reader(reader, options.max_document_bytes) {
            Ok(bytes) => Self::validate(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::Saft20, msg),
        }
    }

    fn validate_with_mode(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
        strict_mandatory_fields: bool,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Saft20, msg);
        }
        let mut diag = DiagCollector::new(options.max_diagnostics);
        let mut handler = SaftHandler {
            strict_mandatory_fields,
            ..SaftHandler::default()
        };
        let stats = scan_utf8(utf8_xml, options, &mut handler, &mut diag);
        handler.finalize(&mut diag);

        let mut res =
            TaxFilingValidationResult::build(TaxFilingFormat::Saft20, diag.items, diag.truncated);
        res.schema_version = handler.audit_file_version;
        res.bytes_processed = utf8_xml.len();
        res.elements_processed = stats.elements_processed;
        res.record_count = handler.tx_count;
        res.max_depth_observed = stats.max_depth_observed;
        res.debit_total = Some(handler.debit_sum);
        res.credit_total = Some(handler.credit_sum);
        res
    }
}

/// Streaming validator for IRS Modernized e-File (MeF) manifests and ZIP submission packages.
#[derive(Debug, Clone, Copy)]
pub struct IrsMefValidator;

impl IrsMefValidator {
    /// Validates a UTF-8 `IRSSubmissionManifest` XML document.
    #[must_use]
    pub fn validate_manifest(
        utf8_xml: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::IrsMef, msg);
        }
        let mut diag = DiagCollector::new(options.max_diagnostics);
        let mut handler = MefManifestHandler::default();
        let stats = scan_utf8(utf8_xml, options, &mut handler, &mut diag);
        handler.finalize(&mut diag);

        let mut res =
            TaxFilingValidationResult::build(TaxFilingFormat::IrsMef, diag.items, diag.truncated);
        res.bytes_processed = utf8_xml.len();
        res.elements_processed = stats.elements_processed;
        res.record_count = u64::from(handler.root_ok);
        res.max_depth_observed = stats.max_depth_observed;
        res.submission_id = handler.submission_id;
        res
    }

    /// Validates a UTF-8 string slice as an `IRSSubmissionManifest`.
    #[must_use]
    pub fn validate_manifest_str(
        xml: &str,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        Self::validate_manifest(xml.as_bytes(), options)
    }

    /// Reads and validates an `IRSSubmissionManifest` stream bounded by `options.max_document_bytes`.
    #[must_use]
    pub fn validate_manifest_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::IrsMef, msg);
        }
        match read_bounded_reader(reader, options.max_document_bytes) {
            Ok(bytes) => Self::validate_manifest(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::IrsMef, msg),
        }
    }

    /// Reads and validates an IRS MeF ZIP submission stream bounded by `options.max_zip_total_bytes`.
    #[must_use]
    pub fn validate_zip_reader<R: Read>(
        reader: R,
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::IrsMef, msg);
        }
        let max_bytes = usize::try_from(options.max_zip_total_bytes).unwrap_or(usize::MAX);
        match read_bounded_reader(reader, max_bytes) {
            Ok(bytes) => Self::validate_zip_submission(&bytes, options),
            Err(msg) => stream_read_error(TaxFilingFormat::IrsMef, msg),
        }
    }

    /// Validates an IRS MeF ZIP submission containing `manifest/manifest.xml`, at least one
    /// return XML entry under `xml/`, strict scanning of every `.xml` entry, and bounded
    /// decompression verification of non-XML attachments.
    #[must_use]
    pub fn validate_zip_submission(
        zip_bytes: &[u8],
        options: &TaxFilingValidationOptions,
    ) -> TaxFilingValidationResult {
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::IrsMef, msg);
        }
        let zip_limits = XmlZipPackageLimits {
            max_entries: options.max_zip_entries,
            max_entry_bytes: options.max_zip_entry_bytes,
            max_total_bytes: options.max_zip_total_bytes,
            max_compression_ratio: options.max_zip_compression_ratio,
            allow_directory_entries: true,
            allow_nested_archives: false,
            ..XmlZipPackageLimits::default()
        };
        let mut zr = match XmlZipPackageReader::open(zip_bytes, zip_limits) {
            Ok(z) => z,
            Err(e) => {
                let mut diag = DiagCollector::new(options.max_diagnostics);
                diag.add(
                    "MEF-ZIP-INVALID",
                    TaxDiagnosticSeverity::Error,
                    0,
                    "/",
                    format!("Invalid IRS MeF ZIP package: {e}"),
                );
                return TaxFilingValidationResult::build(
                    TaxFilingFormat::IrsMef,
                    diag.items,
                    diag.truncated,
                );
            }
        };

        let entry_names: Vec<String> = zr.entries().iter().map(|e| e.name.clone()).collect();
        let entry_count = entry_names.len();

        let mut diag = DiagCollector::new(options.max_diagnostics);
        let mut manifest_names: Vec<String> = Vec::new();
        let mut return_xml_count = 0u64;
        let mut all_other_xml: Vec<String> = Vec::new();
        let mut non_xml_entries: Vec<String> = Vec::new();

        for name in &entry_names {
            if !is_safe_mef_zip_path(name) {
                diag.add(
                    "MEF-ZIP-PATH",
                    TaxDiagnosticSeverity::Error,
                    0,
                    name,
                    "Unsafe IRS MeF ZIP entry path.",
                );
                continue;
            }
            if name.ends_with('/') {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            if lower == "manifest/manifest.xml" {
                manifest_names.push(name.clone());
            } else if lower.ends_with(".xml") {
                if lower.starts_with("xml/") {
                    return_xml_count = return_xml_count.saturating_add(1);
                }
                all_other_xml.push(name.clone());
            } else {
                non_xml_entries.push(name.clone());
            }
        }

        let mut submission_id = None;
        let mut total_elems = 0u64;
        let mut max_depth = 0usize;

        if manifest_names.is_empty() {
            diag.add(
                "MEF-MISSING-MANIFEST",
                TaxDiagnosticSeverity::Error,
                0,
                "/manifest/manifest.xml",
                "IRS MeF ZIP package is missing manifest/manifest.xml.",
            );
        } else {
            if manifest_names.len() > 1 {
                diag.add(
                    "MEF-DUP-MANIFEST",
                    TaxDiagnosticSeverity::Error,
                    0,
                    "/manifest/manifest.xml",
                    "IRS MeF ZIP package contains duplicate manifest/manifest.xml entries.",
                );
            }
            if let Some(mname) = manifest_names.first() {
                match zr.read_entry_bytes(mname) {
                    Ok(bytes) => {
                        let m_res = Self::validate_manifest(bytes.as_slice(), options);
                        submission_id = m_res.submission_id;
                        total_elems = total_elems.saturating_add(m_res.elements_processed);
                        max_depth = max_depth.max(m_res.max_depth_observed);
                        for d in m_res.diagnostics {
                            diag.add(d.code, d.severity, d.depth, d.path, d.message);
                        }
                    }
                    Err(e) => diag.add(
                        "MEF-MANIFEST-READ",
                        TaxDiagnosticSeverity::Error,
                        0,
                        mname,
                        format!("Failed to read MeF manifest: {e}"),
                    ),
                }
            }
        }

        if return_xml_count == 0 {
            diag.add(
                "MEF-MISSING-RETURN",
                TaxDiagnosticSeverity::Error,
                0,
                "/xml/",
                "IRS MeF ZIP package must contain at least one return XML file under xml/.",
            );
        }

        for xname in &all_other_xml {
            match zr.read_entry_bytes(xname) {
                Ok(bytes) => {
                    let mut noop = NoopHandler;
                    let stats = scan_utf8(bytes.as_slice(), options, &mut noop, &mut diag);
                    total_elems = total_elems.saturating_add(stats.elements_processed);
                    max_depth = max_depth.max(stats.max_depth_observed);
                }
                Err(e) => diag.add(
                    "MEF-RETURN-READ",
                    TaxDiagnosticSeverity::Error,
                    0,
                    xname,
                    format!("Failed to read MeF XML entry: {e}"),
                ),
            }
        }

        // Stream-read non-XML attachments through the zip reader so decompression bombs hidden in
        // attachments (e.g., PDFs or binary blobs) are caught under zip limits.
        for aname in &non_xml_entries {
            if let Err(e) = zr.read_entry_bytes(aname) {
                diag.add(
                    "MEF-ATTACHMENT-READ",
                    TaxDiagnosticSeverity::Error,
                    0,
                    aname,
                    format!("Failed to verify MeF attachment entry: {e}"),
                );
            }
        }

        let mut res =
            TaxFilingValidationResult::build(TaxFilingFormat::IrsMef, diag.items, diag.truncated);
        res.bytes_processed = zip_bytes.len();
        res.elements_processed = total_elems;
        res.record_count = return_xml_count;
        res.max_depth_observed = max_depth;
        res.submission_id = submission_id;
        res.zip_entry_count = entry_count;
        res
    }
}

fn invalid_opt(format: TaxFilingFormat, msg: &str) -> TaxFilingValidationResult {
    TaxFilingValidationResult::build(
        format,
        vec![TaxFilingDiagnostic::new(
            "OPT-INVALID",
            TaxDiagnosticSeverity::Error,
            0,
            "/",
            msg,
        )],
        false,
    )
}

fn stream_read_error(format: TaxFilingFormat, msg: &str) -> TaxFilingValidationResult {
    TaxFilingValidationResult::build(
        format,
        vec![TaxFilingDiagnostic::new(
            "TAX-SIZE-LIMIT",
            TaxDiagnosticSeverity::Error,
            0,
            "/",
            msg,
        )],
        false,
    )
}

fn is_iso_country_code(v: &str) -> bool {
    v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())
}

fn is_iso_currency_code(v: &str) -> bool {
    v.len() == 3 && v.bytes().all(|b| b.is_ascii_uppercase())
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_iso_date(v: &str) -> bool {
    let b = v.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let Some(year) = v.get(..4).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(month) = v.get(5..7).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(day) = v.get(8..10).and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    year >= 1 && (1..=12).contains(&month) && day >= 1 && day <= days_in_month(year, month)
}

fn is_valid_doc_type_indic(format: TaxFilingFormat, v: &str) -> bool {
    match format {
        TaxFilingFormat::Fatca201 => matches!(
            v,
            "FATCA1"
                | "FATCA2"
                | "FATCA3"
                | "FATCA4"
                | "FATCA11"
                | "FATCA12"
                | "FATCA13"
                | "FATCA14"
        ),
        TaxFilingFormat::Crs30 | TaxFilingFormat::Cbc20 => matches!(
            v,
            "OECD0" | "OECD1" | "OECD2" | "OECD3" | "OECD10" | "OECD11" | "OECD12" | "OECD13"
        ),
        _ => false,
    }
}

fn is_valid_oecd_message_type_indic(format: TaxFilingFormat, v: &str) -> bool {
    match format {
        TaxFilingFormat::Crs30 => matches!(v, "CRS701" | "CRS702" | "CRS703"),
        TaxFilingFormat::Cbc20 => matches!(v, "CBC401" | "CBC402"),
        TaxFilingFormat::Fatca201 => !v.is_empty(),
        _ => false,
    }
}

fn is_safe_mef_zip_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    let trimmed = path.strip_suffix('/').unwrap_or(path);
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn run_oecd(
    utf8_xml: &[u8],
    options: &TaxFilingValidationOptions,
    format: TaxFilingFormat,
    expected_root: &'static str,
    expected_ns: &'static str,
    legacy_ns1: &'static str,
    legacy_ns2: &'static str,
    body_name: &'static str,
    expected_msg_type: &'static str,
    required_ver_prefix: &'static str,
    prefix: &'static str,
    strict_mandatory_fields: bool,
) -> TaxFilingValidationResult {
    if let Err(msg) = options.validate() {
        return invalid_opt(format, msg);
    }
    let mut diag = DiagCollector::new(options.max_diagnostics);
    let mut handler = OecdHandler {
        format,
        expected_root,
        expected_ns,
        legacy_ns1,
        legacy_ns2,
        body_name,
        expected_msg_type,
        required_ver_prefix,
        prefix,
        strict_mandatory_fields,
        schema_version: None,
        root_seen: false,
        root_rejected: false,
        msg_spec_count: 0,
        body_count: 0,
        in_msg_spec: false,
        in_body: false,
        current_leaf: String::new(),
        has_curr_code: false,
        msg_type_seen: false,
        transmitting_country_seen: false,
        receiving_country_seen: false,
        message_ref_id_seen: false,
        message_type_indic_seen: false,
        reporting_period_seen: false,
        in_doc_spec: false,
        doc_spec_depth: 0,
        doc_type_indic_seen: false,
        doc_ref_id_seen: false,
        record_count: 0,
        control_total: TaxDecimal::ZERO,
        has_control_total: false,
    };
    let stats = scan_utf8(utf8_xml, options, &mut handler, &mut diag);
    handler.finalize(&mut diag);

    let mut res = TaxFilingValidationResult::build(format, diag.items, diag.truncated);
    res.schema_version = handler.schema_version;
    res.bytes_processed = utf8_xml.len();
    res.elements_processed = stats.elements_processed;
    res.record_count = handler.record_count;
    res.max_depth_observed = stats.max_depth_observed;
    res.control_total = handler.has_control_total.then_some(handler.control_total);
    res
}

struct OecdHandler {
    format: TaxFilingFormat,
    expected_root: &'static str,
    expected_ns: &'static str,
    legacy_ns1: &'static str,
    legacy_ns2: &'static str,
    body_name: &'static str,
    expected_msg_type: &'static str,
    required_ver_prefix: &'static str,
    prefix: &'static str,
    strict_mandatory_fields: bool,
    schema_version: Option<String>,
    root_seen: bool,
    root_rejected: bool,
    msg_spec_count: usize,
    body_count: usize,
    in_msg_spec: bool,
    in_body: bool,
    current_leaf: String,
    has_curr_code: bool,
    msg_type_seen: bool,
    transmitting_country_seen: bool,
    receiving_country_seen: bool,
    message_ref_id_seen: bool,
    message_type_indic_seen: bool,
    reporting_period_seen: bool,
    in_doc_spec: bool,
    doc_spec_depth: usize,
    doc_type_indic_seen: bool,
    doc_ref_id_seen: bool,
    record_count: u64,
    control_total: TaxDecimal,
    has_control_total: bool,
}

impl OecdHandler {
    fn finalize(&self, diag: &mut DiagCollector) {
        if !self.root_seen {
            diag.add(
                format!("{}-ROOT", self.prefix),
                TaxDiagnosticSeverity::Error,
                0,
                "/",
                "Tax-filing document has no root element.",
            );
            return;
        }
        if self.root_rejected {
            return;
        }
        if self.msg_spec_count == 0 {
            diag.add(
                format!("{}-MISSING-HEADER", self.prefix),
                TaxDiagnosticSeverity::Error,
                1,
                "/MessageSpec",
                "Missing required MessageSpec element.",
            );
        }
        if self.body_count == 0 {
            diag.add(
                format!("{}-MISSING-BODY", self.prefix),
                TaxDiagnosticSeverity::Error,
                1,
                format!("/{}", self.body_name),
                format!("Missing required {} element.", self.body_name),
            );
        }
        if self.strict_mandatory_fields && self.msg_spec_count > 0 {
            let required = [
                ("TransmittingCountry", self.transmitting_country_seen),
                ("ReceivingCountry", self.receiving_country_seen),
                ("MessageType", self.msg_type_seen),
                ("MessageRefId", self.message_ref_id_seen),
                ("ReportingPeriod", self.reporting_period_seen),
            ];
            for (name, seen) in required {
                if !seen {
                    diag.add(
                        format!("{}-MISSING-FIELD", self.prefix),
                        TaxDiagnosticSeverity::Error,
                        2,
                        format!("/MessageSpec/{name}"),
                        format!("Missing required MessageSpec/{name} element."),
                    );
                }
            }
            if matches!(self.format, TaxFilingFormat::Crs30 | TaxFilingFormat::Cbc20)
                && !self.message_type_indic_seen
            {
                diag.add(
                    format!("{}-MISSING-FIELD", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    2,
                    "/MessageSpec/MessageTypeIndic",
                    "Missing required MessageSpec/MessageTypeIndic element.",
                );
            }
        }
    }
}

impl StreamingTaxHandler for OecdHandler {
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        attrs: &[XmlAttribute],
        diag: &mut DiagCollector,
    ) -> bool {
        self.current_leaf = String::new();
        self.has_curr_code = find_attr(attrs, "currCode").is_some_and(is_iso_currency_code);
        if depth == 1 {
            self.root_seen = true;
            let ver = find_attr(attrs, "version");
            self.schema_version = ver.map(str::to_owned);
            let is_legacy = (!self.legacy_ns1.is_empty() && ns == self.legacy_ns1)
                || (!self.legacy_ns2.is_empty() && ns == self.legacy_ns2)
                || (self.format == TaxFilingFormat::Crs30
                    && ver.is_some_and(|v| v.starts_with("1.") || v.starts_with("2.")))
                || (self.format == TaxFilingFormat::Cbc20
                    && ver.is_some_and(|v| v.starts_with("1.")));
            if is_legacy {
                diag.add(
                    format!("{}-LEGACY-VERSION", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/",
                    "Legacy tax-filing namespace or version is explicitly rejected.",
                );
                self.root_rejected = true;
                return false;
            }
            if local != self.expected_root || ns != self.expected_ns {
                diag.add(
                    format!("{}-ROOT", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/",
                    "Unexpected root element or namespace.",
                );
                self.root_rejected = true;
                return false;
            }
            if !ver.is_some_and(|v| v.starts_with(self.required_ver_prefix)) {
                diag.add(
                    format!("{}-VERSION", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/@version",
                    "Missing or invalid schema version attribute.",
                );
            }
            return false;
        }
        if self.root_rejected {
            return false;
        }

        if depth == 2 {
            if local == "MessageSpec" {
                self.msg_spec_count = self.msg_spec_count.saturating_add(1);
                if self.msg_spec_count > 1 {
                    diag.add(
                        format!("{}-DUP-HEADER", self.prefix),
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/MessageSpec",
                        "Duplicate MessageSpec element is not allowed.",
                    );
                }
                self.in_msg_spec = true;
                return false;
            }
            if local == self.body_name {
                self.body_count = self.body_count.saturating_add(1);
                self.in_body = true;
                return false;
            }
            // Skip unknown depth-2 extension subtrees without polluting handler state.
            return true;
        }

        if self.in_msg_spec && depth == 3 {
            self.current_leaf = local.to_owned();
            return false;
        }

        if self.in_body {
            if matches!(local, "AccountReport" | "CbcReports") {
                self.record_count = self.record_count.saturating_add(1);
            } else if local == "DocSpec" && !self.in_doc_spec {
                self.in_doc_spec = true;
                self.doc_spec_depth = depth;
                self.doc_type_indic_seen = false;
                self.doc_ref_id_seen = false;
            } else {
                self.current_leaf = local.to_owned();
                if matches!(local, "AccountBalance" | "PaymentAmnt") && !self.has_curr_code {
                    diag.add(
                        format!("{}-CURR", self.prefix),
                        TaxDiagnosticSeverity::Error,
                        depth,
                        format!("/{local}/@currCode"),
                        "Amount element requires 3-letter uppercase ISO currency currCode attribute.",
                    );
                }
            }
        }
        false
    }

    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector) {
        if self.root_rejected {
            return;
        }
        let val = text.trim();
        if self.in_msg_spec && depth == 3 {
            match self.current_leaf.as_str() {
                "MessageType" => {
                    if self.msg_type_seen {
                        diag.add(
                            format!("{}-DUP-MSGTYPE", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageType",
                            "Duplicate MessageType element.",
                        );
                    }
                    self.msg_type_seen = true;
                    if val != self.expected_msg_type {
                        diag.add(
                            format!("{}-MSGTYPE", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageType",
                            "Unexpected MessageType value.",
                        );
                    }
                }
                "TransmittingCountry" => {
                    if self.transmitting_country_seen {
                        diag.add(
                            format!("{}-DUP-FIELD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/TransmittingCountry",
                            "Duplicate TransmittingCountry element.",
                        );
                    }
                    self.transmitting_country_seen = true;
                    if !is_iso_country_code(val) {
                        diag.add(
                            format!("{}-COUNTRY", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/TransmittingCountry",
                            "TransmittingCountry must be a 2-letter uppercase ISO 3166-1 code.",
                        );
                    }
                }
                "ReceivingCountry" => {
                    if self.receiving_country_seen {
                        diag.add(
                            format!("{}-DUP-FIELD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/ReceivingCountry",
                            "Duplicate ReceivingCountry element.",
                        );
                    }
                    self.receiving_country_seen = true;
                    if !is_iso_country_code(val) {
                        diag.add(
                            format!("{}-COUNTRY", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/ReceivingCountry",
                            "ReceivingCountry must be a 2-letter uppercase ISO 3166-1 code.",
                        );
                    }
                }
                "MessageRefId" => {
                    if self.message_ref_id_seen {
                        diag.add(
                            format!("{}-DUP-FIELD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageRefId",
                            "Duplicate MessageRefId element.",
                        );
                    }
                    self.message_ref_id_seen = true;
                    if val.is_empty() {
                        diag.add(
                            format!("{}-MSG-REF-ID", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageRefId",
                            "MessageRefId must not be empty.",
                        );
                    }
                }
                "ReportingPeriod" => {
                    if self.reporting_period_seen {
                        diag.add(
                            format!("{}-DUP-FIELD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/ReportingPeriod",
                            "Duplicate ReportingPeriod element.",
                        );
                    }
                    self.reporting_period_seen = true;
                    if !is_iso_date(val) {
                        diag.add(
                            format!("{}-REPORTING-PERIOD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/ReportingPeriod",
                            "ReportingPeriod must be a valid ISO YYYY-MM-DD calendar date.",
                        );
                    }
                }
                "MessageTypeIndic" => {
                    if self.message_type_indic_seen {
                        diag.add(
                            format!("{}-DUP-FIELD", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageTypeIndic",
                            "Duplicate MessageTypeIndic element.",
                        );
                    }
                    self.message_type_indic_seen = true;
                    if !is_valid_oecd_message_type_indic(self.format, val) {
                        diag.add(
                            format!("{}-MSGTYPE-INDIC", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/MessageSpec/MessageTypeIndic",
                            "Invalid MessageTypeIndic code.",
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if self.in_doc_spec && depth == self.doc_spec_depth.saturating_add(1) {
            match self.current_leaf.as_str() {
                "DocTypeIndic" => {
                    if self.doc_type_indic_seen {
                        diag.add(
                            format!("{}-DOCSPEC-DUP", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/DocSpec/DocTypeIndic",
                            "Duplicate DocTypeIndic inside DocSpec.",
                        );
                    }
                    self.doc_type_indic_seen = true;
                    if !is_valid_doc_type_indic(self.format, val) {
                        diag.add(
                            format!("{}-DOC-TYPE-INDIC", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/DocSpec/DocTypeIndic",
                            "Invalid DocTypeIndic value.",
                        );
                    }
                }
                "DocRefId" => {
                    if self.doc_ref_id_seen {
                        diag.add(
                            format!("{}-DOCSPEC-DUP", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/DocSpec/DocRefId",
                            "Duplicate DocRefId inside DocSpec.",
                        );
                    }
                    self.doc_ref_id_seen = true;
                    if val.is_empty() {
                        diag.add(
                            format!("{}-DOC-REF-ID", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/DocSpec/DocRefId",
                            "DocRefId must not be empty.",
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if self.in_body
            && matches!(
                self.current_leaf.as_str(),
                "AccountBalance"
                    | "PaymentAmnt"
                    | "Revenues"
                    | "Total"
                    | "ProfitOrLoss"
                    | "TaxPaid"
            )
        {
            if let Some(d) = TaxDecimal::parse(val) {
                if matches!(self.current_leaf.as_str(), "AccountBalance" | "PaymentAmnt") {
                    if let Some(sum) = self.control_total.checked_add(d) {
                        self.control_total = sum;
                        self.has_control_total = true;
                    } else {
                        diag.add(
                            format!("{}-DECIMAL-OVERFLOW", self.prefix),
                            TaxDiagnosticSeverity::Error,
                            depth,
                            format!("/{}", self.current_leaf),
                            "Control total decimal addition overflowed.",
                        );
                    }
                }
            } else {
                diag.add(
                    format!("{}-DECIMAL", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    format!("/{}", self.current_leaf),
                    "Invalid decimal amount.",
                );
            }
        }
    }

    fn on_end(&mut self, _ns: &str, local: &str, depth: usize, diag: &mut DiagCollector) {
        if depth == 2 && local == "MessageSpec" {
            self.in_msg_spec = false;
        } else if depth == 2 && local == self.body_name {
            self.in_body = false;
        } else if self.in_doc_spec && depth == self.doc_spec_depth && local == "DocSpec" {
            if !self.doc_type_indic_seen || !self.doc_ref_id_seen {
                diag.add(
                    format!("{}-DOCSPEC-INCOMPLETE", self.prefix),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/DocSpec",
                    "DocSpec requires both DocTypeIndic and DocRefId.",
                );
            }
            self.in_doc_spec = false;
            self.doc_spec_depth = 0;
        }
        self.current_leaf = String::new();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaftAmountSide {
    Debit,
    Credit,
}

struct SaftHandler {
    strict_mandatory_fields: bool,
    root_ok: bool,
    header_count: usize,
    gl_count: usize,
    in_header: bool,
    in_gl: bool,
    audit_file_version: Option<String>,
    version_seen: bool,
    country_seen: bool,
    currency_seen: bool,
    declared_entries: Option<u64>,
    entries_seen: bool,
    declared_total_debit: Option<TaxDecimal>,
    total_debit_seen: bool,
    declared_total_credit: Option<TaxDecimal>,
    total_credit_seen: bool,
    debit_sum: TaxDecimal,
    credit_sum: TaxDecimal,
    tx_count: u64,
    amount_side: Option<SaftAmountSide>,
    amount_depth: usize,
    current_leaf: String,
}

impl Default for SaftHandler {
    fn default() -> Self {
        Self {
            strict_mandatory_fields: false,
            root_ok: false,
            header_count: 0,
            gl_count: 0,
            in_header: false,
            in_gl: false,
            audit_file_version: None,
            version_seen: false,
            country_seen: false,
            currency_seen: false,
            declared_entries: None,
            entries_seen: false,
            declared_total_debit: None,
            total_debit_seen: false,
            declared_total_credit: None,
            total_credit_seen: false,
            debit_sum: TaxDecimal::ZERO,
            credit_sum: TaxDecimal::ZERO,
            tx_count: 0,
            amount_side: None,
            amount_depth: 0,
            current_leaf: String::new(),
        }
    }
}

impl SaftHandler {
    fn finalize(&self, diag: &mut DiagCollector) {
        if !self.root_ok {
            diag.add(
                "SAFT-ROOT",
                TaxDiagnosticSeverity::Error,
                1,
                "/AuditFile",
                "Expected AuditFile root in SAF-T 2.00 namespace.",
            );
            return;
        }
        if self.header_count == 0 {
            diag.add(
                "SAFT-MISSING-HEADER",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/Header",
                "Missing required SAF-T Header.",
            );
        }
        if self.strict_mandatory_fields {
            if !self.version_seen {
                diag.add(
                    "SAFT-MISSING-FIELD",
                    TaxDiagnosticSeverity::Error,
                    2,
                    "/AuditFile/Header/AuditFileVersion",
                    "Missing required AuditFileVersion element.",
                );
            }
            if self.gl_count == 0 {
                diag.add(
                    "SAFT-MISSING-GL",
                    TaxDiagnosticSeverity::Error,
                    2,
                    "/AuditFile/GeneralLedgerEntries",
                    "Missing required GeneralLedgerEntries section.",
                );
            }
            if !self.total_debit_seen {
                diag.add(
                    "SAFT-MISSING-FIELD",
                    TaxDiagnosticSeverity::Error,
                    3,
                    "/AuditFile/GeneralLedgerEntries/TotalDebit",
                    "Missing required TotalDebit element.",
                );
            }
            if !self.total_credit_seen {
                diag.add(
                    "SAFT-MISSING-FIELD",
                    TaxDiagnosticSeverity::Error,
                    3,
                    "/AuditFile/GeneralLedgerEntries/TotalCredit",
                    "Missing required TotalCredit element.",
                );
            }
        }
        if let Some(expected_entries) = self.declared_entries
            && expected_entries != self.tx_count
        {
            diag.add(
                "SAFT-ENTRIES-MISMATCH",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/GeneralLedgerEntries/NumberOfEntries",
                "Declared NumberOfEntries does not match observed Transaction count.",
            );
        }
        if let Some(decl) = self.declared_total_debit
            && decl != self.debit_sum
        {
            diag.add(
                "SAFT-DEBIT-MISMATCH",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/GeneralLedgerEntries/TotalDebit",
                "Declared TotalDebit does not equal sum of DebitAmount entries.",
            );
        }
        if let Some(decl) = self.declared_total_credit
            && decl != self.credit_sum
        {
            diag.add(
                "SAFT-CREDIT-MISMATCH",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/GeneralLedgerEntries/TotalCredit",
                "Declared TotalCredit does not equal sum of CreditAmount entries.",
            );
        }
        if self.in_gl || self.debit_sum != self.credit_sum {
            diag.add(
                "SAFT-UNBALANCED",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/GeneralLedgerEntries",
                "SAF-T GeneralLedgerEntries total debits do not equal total credits.",
            );
        }
    }

    fn accumulate_amount(
        &mut self,
        side: SaftAmountSide,
        val: &str,
        depth: usize,
        diag: &mut DiagCollector,
    ) {
        let (path, label) = match side {
            SaftAmountSide::Debit => ("/DebitAmount", "DebitAmount"),
            SaftAmountSide::Credit => ("/CreditAmount", "CreditAmount"),
        };
        let Some(d) = TaxDecimal::parse(val) else {
            diag.add(
                "SAFT-DECIMAL",
                TaxDiagnosticSeverity::Error,
                depth,
                path,
                format!("Invalid {label} decimal."),
            );
            return;
        };
        match side {
            SaftAmountSide::Debit => {
                if let Some(sum) = self.debit_sum.checked_add(d) {
                    self.debit_sum = sum;
                } else {
                    diag.add(
                        "SAFT-DECIMAL-OVERFLOW",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        path,
                        "DebitAmount sum overflowed decimal precision.",
                    );
                }
            }
            SaftAmountSide::Credit => {
                if let Some(sum) = self.credit_sum.checked_add(d) {
                    self.credit_sum = sum;
                } else {
                    diag.add(
                        "SAFT-DECIMAL-OVERFLOW",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        path,
                        "CreditAmount sum overflowed decimal precision.",
                    );
                }
            }
        }
    }
}

impl StreamingTaxHandler for SaftHandler {
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        _attrs: &[XmlAttribute],
        diag: &mut DiagCollector,
    ) -> bool {
        if depth == 1 {
            if local == "AuditFile" && ns == SAFT_V2_NS {
                self.root_ok = true;
            } else {
                diag.add(
                    "SAFT-ROOT",
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/",
                    "Unexpected SAF-T root element or namespace.",
                );
            }
            return false;
        }
        if !self.root_ok {
            return false;
        }

        if depth == 2 {
            if local == "Header" {
                self.header_count = self.header_count.saturating_add(1);
                if self.header_count > 1 {
                    diag.add(
                        "SAFT-DUP-HEADER",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/AuditFile/Header",
                        "Duplicate SAF-T Header element.",
                    );
                }
                self.in_header = true;
            } else if local == "GeneralLedgerEntries" {
                self.gl_count = self.gl_count.saturating_add(1);
                if self.gl_count > 1 {
                    diag.add(
                        "SAFT-DUP-GL",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/AuditFile/GeneralLedgerEntries",
                        "Duplicate SAF-T GeneralLedgerEntries element.",
                    );
                }
                self.in_gl = true;
            }
        } else if self.in_gl {
            if local == "Transaction" {
                self.tx_count = self.tx_count.saturating_add(1);
            } else if local == "DebitAmount" {
                self.amount_side = Some(SaftAmountSide::Debit);
                self.amount_depth = depth;
            } else if local == "CreditAmount" {
                self.amount_side = Some(SaftAmountSide::Credit);
                self.amount_depth = depth;
            }
        }
        self.current_leaf = local.to_owned();
        false
    }

    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector) {
        if !self.root_ok {
            return;
        }
        let val = text.trim();
        if self.in_header && depth == 3 {
            match self.current_leaf.as_str() {
                "AuditFileVersion" => {
                    if self.version_seen {
                        diag.add(
                            "SAFT-DUP-FIELD",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/AuditFileVersion",
                            "Duplicate AuditFileVersion element.",
                        );
                    }
                    self.version_seen = true;
                    self.audit_file_version = Some(val.to_owned());
                    if val != "2.00" && val != "2.0" {
                        diag.add(
                            "SAFT-VERSION",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/AuditFileVersion",
                            "AuditFileVersion must be '2.00' or '2.0'.",
                        );
                    }
                }
                "AuditFileCountry" => {
                    if self.country_seen {
                        diag.add(
                            "SAFT-DUP-FIELD",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/AuditFileCountry",
                            "Duplicate AuditFileCountry element.",
                        );
                    }
                    self.country_seen = true;
                    if !is_iso_country_code(val) {
                        diag.add(
                            "SAFT-COUNTRY",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/AuditFileCountry",
                            "AuditFileCountry must be a 2-letter uppercase ISO country code.",
                        );
                    }
                }
                "DefaultCurrencyCode" => {
                    if self.currency_seen {
                        diag.add(
                            "SAFT-DUP-FIELD",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/DefaultCurrencyCode",
                            "Duplicate DefaultCurrencyCode element.",
                        );
                    }
                    self.currency_seen = true;
                    if !is_iso_currency_code(val) {
                        diag.add(
                            "SAFT-CURRENCY",
                            TaxDiagnosticSeverity::Error,
                            depth,
                            "/AuditFile/Header/DefaultCurrencyCode",
                            "DefaultCurrencyCode must be a 3-letter uppercase ISO currency code.",
                        );
                    }
                }
                _ => {}
            }
            return;
        }

        if self.in_gl {
            if depth == 3 {
                match self.current_leaf.as_str() {
                    "NumberOfEntries" => {
                        if self.entries_seen {
                            diag.add(
                                "SAFT-DUP-FIELD",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/NumberOfEntries",
                                "Duplicate NumberOfEntries element.",
                            );
                        }
                        self.entries_seen = true;
                        match val.parse::<u64>() {
                            Ok(n) => self.declared_entries = Some(n),
                            Err(_) => diag.add(
                                "SAFT-ENTRIES-FORMAT",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/NumberOfEntries",
                                "NumberOfEntries must be a non-negative integer.",
                            ),
                        }
                        return;
                    }
                    "TotalDebit" => {
                        if self.total_debit_seen {
                            diag.add(
                                "SAFT-DUP-FIELD",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/TotalDebit",
                                "Duplicate TotalDebit element.",
                            );
                        }
                        self.total_debit_seen = true;
                        if let Some(d) = TaxDecimal::parse(val) {
                            self.declared_total_debit = Some(d);
                        } else {
                            diag.add(
                                "SAFT-DECIMAL",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/TotalDebit",
                                "Invalid TotalDebit decimal.",
                            );
                        }
                        return;
                    }
                    "TotalCredit" => {
                        if self.total_credit_seen {
                            diag.add(
                                "SAFT-DUP-FIELD",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/TotalCredit",
                                "Duplicate TotalCredit element.",
                            );
                        }
                        self.total_credit_seen = true;
                        if let Some(d) = TaxDecimal::parse(val) {
                            self.declared_total_credit = Some(d);
                        } else {
                            diag.add(
                                "SAFT-DECIMAL",
                                TaxDiagnosticSeverity::Error,
                                depth,
                                "/AuditFile/GeneralLedgerEntries/TotalCredit",
                                "Invalid TotalCredit decimal.",
                            );
                        }
                        return;
                    }
                    _ => {}
                }
            }

            // Support both flat <DebitAmount>100.00</DebitAmount> and normative SAF-T 2.0 nested
            // <DebitAmount><Amount>100.00</Amount></DebitAmount> (and CreditAmount).
            if let Some(side) = self.amount_side {
                let is_flat = depth == self.amount_depth
                    && matches!(self.current_leaf.as_str(), "DebitAmount" | "CreditAmount");
                let is_nested =
                    depth == self.amount_depth.saturating_add(1) && self.current_leaf == "Amount";
                if is_flat || is_nested {
                    self.accumulate_amount(side, val, depth, diag);
                }
            }
        }
    }

    fn on_end(&mut self, _ns: &str, local: &str, depth: usize, _diag: &mut DiagCollector) {
        if depth == 2 && local == "Header" {
            self.in_header = false;
        } else if depth == 2 && local == "GeneralLedgerEntries" {
            self.in_gl = false;
        } else if self.amount_side.is_some()
            && depth == self.amount_depth
            && matches!(local, "DebitAmount" | "CreditAmount")
        {
            self.amount_side = None;
            self.amount_depth = 0;
        }
        self.current_leaf = String::new();
    }
}

#[derive(Default)]
struct MefManifestHandler {
    root_ok: bool,
    submission_id: Option<String>,
    submission_id_seen: bool,
    efin: Option<String>,
    efin_seen: bool,
    tax_yr: Option<String>,
    tax_yr_seen: bool,
    gov_cd_seen: bool,
    fed_sub_type_seen: bool,
    sub_type_seen: bool,
    current_leaf: String,
}

impl MefManifestHandler {
    fn finalize(&self, diag: &mut DiagCollector) {
        if !self.root_ok {
            diag.add(
                "MEF-ROOT",
                TaxDiagnosticSeverity::Error,
                1,
                "/IRSSubmissionManifest",
                "Expected IRSSubmissionManifest in IRS e-file namespace.",
            );
            return;
        }
        match &self.submission_id {
            Some(id) if id.len() == 20 && id.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => diag.add(
                "MEF-SUBMISSION-ID",
                TaxDiagnosticSeverity::Error,
                2,
                "/IRSSubmissionManifest/SubmissionId",
                "SubmissionId must be exactly 20 ASCII digits.",
            ),
        }
        match &self.efin {
            Some(e) if e.len() == 6 && e.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => diag.add(
                "MEF-EFIN",
                TaxDiagnosticSeverity::Error,
                2,
                "/IRSSubmissionManifest/EFIN",
                "EFIN must be exactly 6 ASCII digits.",
            ),
        }
        match &self.tax_yr {
            Some(y)
                if y.len() == 4
                    && y.bytes().all(|b| b.is_ascii_digit())
                    && y.as_bytes()
                        .first()
                        .is_some_and(|&b| (b'1'..=b'9').contains(&b)) => {}
            _ => diag.add(
                "MEF-TAXYR",
                TaxDiagnosticSeverity::Error,
                2,
                "/IRSSubmissionManifest/TaxYr",
                "TaxYr must be a 4-digit year starting with 1-9.",
            ),
        }
    }
}

impl StreamingTaxHandler for MefManifestHandler {
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        _attrs: &[XmlAttribute],
        _diag: &mut DiagCollector,
    ) -> bool {
        if depth == 1 && local == "IRSSubmissionManifest" && ns == IRS_MEF_NS {
            self.root_ok = true;
        }
        self.current_leaf = local.to_owned();
        false
    }

    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector) {
        if !self.root_ok || depth != 2 {
            return;
        }
        let v = text.trim();
        match self.current_leaf.as_str() {
            "SubmissionId" => {
                if self.submission_id_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/SubmissionId",
                        "Duplicate SubmissionId element.",
                    );
                }
                self.submission_id_seen = true;
                self.submission_id = Some(v.to_owned());
            }
            "EFIN" => {
                if self.efin_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/EFIN",
                        "Duplicate EFIN element.",
                    );
                }
                self.efin_seen = true;
                self.efin = Some(v.to_owned());
            }
            "TaxYr" => {
                if self.tax_yr_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/TaxYr",
                        "Duplicate TaxYr element.",
                    );
                }
                self.tax_yr_seen = true;
                self.tax_yr = Some(v.to_owned());
            }
            "GovernmentCd" => {
                if self.gov_cd_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/GovernmentCd",
                        "Duplicate GovernmentCd element.",
                    );
                }
                self.gov_cd_seen = true;
                if v.is_empty() {
                    diag.add(
                        "MEF-EMPTY-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/GovernmentCd",
                        "GovernmentCd must not be empty.",
                    );
                }
            }
            "FederalSubmissionTypeCd" => {
                if self.fed_sub_type_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/FederalSubmissionTypeCd",
                        "Duplicate FederalSubmissionTypeCd element.",
                    );
                }
                self.fed_sub_type_seen = true;
                if v.is_empty() {
                    diag.add(
                        "MEF-EMPTY-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/FederalSubmissionTypeCd",
                        "FederalSubmissionTypeCd must not be empty.",
                    );
                }
            }
            "SubmissionTypeCd" => {
                if self.sub_type_seen {
                    diag.add(
                        "MEF-DUP-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/SubmissionTypeCd",
                        "Duplicate SubmissionTypeCd element.",
                    );
                }
                self.sub_type_seen = true;
                if v.is_empty() {
                    diag.add(
                        "MEF-EMPTY-FIELD",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/IRSSubmissionManifest/SubmissionTypeCd",
                        "SubmissionTypeCd must not be empty.",
                    );
                }
            }
            _ => {}
        }
    }

    fn on_end(&mut self, _ns: &str, _local: &str, _depth: usize, _diag: &mut DiagCollector) {
        self.current_leaf = String::new();
    }
}

struct NoopHandler;

impl StreamingTaxHandler for NoopHandler {
    fn on_start(
        &mut self,
        _ns: &str,
        _local: &str,
        _depth: usize,
        _attrs: &[XmlAttribute],
        _diag: &mut DiagCollector,
    ) -> bool {
        false
    }
    fn on_text(&mut self, _text: &str, _depth: usize, _diag: &mut DiagCollector) {}
    fn on_end(&mut self, _ns: &str, _local: &str, _depth: usize, _diag: &mut DiagCollector) {}
}
