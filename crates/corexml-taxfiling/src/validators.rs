//! Streaming validators for OECD CRS v3.0, IRS FATCA v2.0.1, OECD CbC v2.0, SAF-T 2.0, and
//! IRS MeF manifests and ZIP submissions.

use corexml_core::XmlAttribute;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader};

use crate::models::{
    CBC_V1_NS, CBC_V2_NS, CRS_V1_NS, CRS_V2_NS, CRS_V3_NS, FATCA_V2_NS, IRS_MEF_NS, SAFT_V2_NS,
    TaxDecimal, TaxDiagnosticSeverity, TaxFilingFormat, TaxFilingValidationOptions,
    TaxFilingValidationResult,
};
use crate::scanner::{DiagCollector, StreamingTaxHandler, find_attr, scan_utf8};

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
        if let Err(msg) = options.validate() {
            return invalid_opt(TaxFilingFormat::Saft20, msg);
        }
        let mut diag = DiagCollector::new(options.max_diagnostics);
        let mut handler = SaftHandler::default();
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

    /// Validates an IRS MeF ZIP submission containing `manifest/manifest.xml` and at least one
    /// return XML entry under `xml/`.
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
        let manifest_name = entry_names
            .iter()
            .find(|n| n.eq_ignore_ascii_case("manifest/manifest.xml"))
            .cloned();
        let xml_entries: Vec<String> = entry_names
            .iter()
            .filter(|n| {
                let lower = n.to_ascii_lowercase();
                lower.starts_with("xml/") && lower.ends_with(".xml")
            })
            .cloned()
            .collect();

        let mut diag = DiagCollector::new(options.max_diagnostics);
        let mut submission_id = None;
        let mut total_elems = 0u64;
        let mut max_depth = 0usize;

        if let Some(mname) = manifest_name {
            match zr.read_entry_bytes(&mname) {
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
                    &mname,
                    format!("Failed to read MeF manifest: {e}"),
                ),
            }
        } else {
            diag.add(
                "MEF-MISSING-MANIFEST",
                TaxDiagnosticSeverity::Error,
                0,
                "/manifest/manifest.xml",
                "IRS MeF ZIP package is missing manifest/manifest.xml.",
            );
        }

        if xml_entries.is_empty() {
            diag.add(
                "MEF-MISSING-RETURN",
                TaxDiagnosticSeverity::Error,
                0,
                "/xml/",
                "IRS MeF ZIP package must contain at least one return XML file under xml/.",
            );
        } else {
            for xname in &xml_entries {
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
                        format!("Failed to read MeF return XML: {e}"),
                    ),
                }
            }
        }

        let mut res =
            TaxFilingValidationResult::build(TaxFilingFormat::IrsMef, diag.items, diag.truncated);
        res.bytes_processed = zip_bytes.len();
        res.elements_processed = total_elems;
        res.record_count = xml_entries.len() as u64;
        res.max_depth_observed = max_depth;
        res.submission_id = submission_id;
        res.zip_entry_count = entry_count;
        res
    }
}

fn invalid_opt(format: TaxFilingFormat, msg: &str) -> TaxFilingValidationResult {
    TaxFilingValidationResult::build(
        format,
        vec![crate::models::TaxFilingDiagnostic::new(
            "OPT-INVALID",
            TaxDiagnosticSeverity::Error,
            0,
            "/",
            msg,
        )],
        false,
    )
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
        record_count: 0,
        control_total: TaxDecimal::ZERO,
        has_control_total: false,
    };
    let stats = scan_utf8(utf8_xml, options, &mut handler, &mut diag);
    if !handler.root_seen {
        diag.add(
            format!("{prefix}-ROOT"),
            TaxDiagnosticSeverity::Error,
            0,
            "/",
            "Tax-filing document has no root element.",
        );
    } else if !handler.root_rejected {
        if handler.msg_spec_count == 0 {
            diag.add(
                format!("{prefix}-MISSING-HEADER"),
                TaxDiagnosticSeverity::Error,
                1,
                "/MessageSpec",
                "Missing required MessageSpec element.",
            );
        }
        if handler.body_count == 0 {
            diag.add(
                format!("{prefix}-MISSING-BODY"),
                TaxDiagnosticSeverity::Error,
                1,
                format!("/{body_name}"),
                format!("Missing required {body_name} element."),
            );
        }
    }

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
    record_count: u64,
    control_total: TaxDecimal,
    has_control_total: bool,
}

impl StreamingTaxHandler for OecdHandler {
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        attrs: &[XmlAttribute],
        diag: &mut DiagCollector,
    ) {
        self.current_leaf = String::new();
        self.has_curr_code = find_attr(attrs, "currCode").is_some_and(|c| c.len() == 3);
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
                return;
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
                return;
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
        } else if !self.root_rejected {
            if depth == 2 && local == "MessageSpec" {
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
            } else if depth == 2 && local == self.body_name {
                self.body_count = self.body_count.saturating_add(1);
                self.in_body = true;
            } else if self.in_body && matches!(local, "AccountReport" | "CbcReports") {
                self.record_count = self.record_count.saturating_add(1);
            } else {
                self.current_leaf = local.to_owned();
                if self.in_body
                    && matches!(local, "AccountBalance" | "PaymentAmnt")
                    && !self.has_curr_code
                {
                    diag.add(
                        format!("{}-CURR", self.prefix),
                        TaxDiagnosticSeverity::Error,
                        depth,
                        format!("/{local}/@currCode"),
                        "Amount element requires 3-letter currCode attribute.",
                    );
                }
            }
        }
    }

    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector) {
        if self.root_rejected {
            return;
        }
        let val = text.trim();
        if self.in_msg_spec && self.current_leaf == "MessageType" {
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
        } else if self.in_body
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
                if matches!(self.current_leaf.as_str(), "AccountBalance" | "PaymentAmnt")
                    && let Some(sum) = self.control_total.checked_add(d)
                {
                    self.control_total = sum;
                    self.has_control_total = true;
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

    fn on_end(&mut self, _ns: &str, local: &str, depth: usize, _diag: &mut DiagCollector) {
        if depth == 2 && local == "MessageSpec" {
            self.in_msg_spec = false;
        } else if depth == 2 && local == self.body_name {
            self.in_body = false;
        }
        self.current_leaf = String::new();
    }
}

struct SaftHandler {
    root_ok: bool,
    header_seen: bool,
    audit_file_version: Option<String>,
    declared_total_debit: Option<TaxDecimal>,
    declared_total_credit: Option<TaxDecimal>,
    debit_sum: TaxDecimal,
    credit_sum: TaxDecimal,
    tx_count: u64,
    current_leaf: String,
    in_gl: bool,
}

impl Default for SaftHandler {
    fn default() -> Self {
        Self {
            root_ok: false,
            header_seen: false,
            audit_file_version: None,
            declared_total_debit: None,
            declared_total_credit: None,
            debit_sum: TaxDecimal::ZERO,
            credit_sum: TaxDecimal::ZERO,
            tx_count: 0,
            current_leaf: String::new(),
            in_gl: false,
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
        if !self.header_seen {
            diag.add(
                "SAFT-MISSING-HEADER",
                TaxDiagnosticSeverity::Error,
                2,
                "/AuditFile/Header",
                "Missing required SAF-T Header.",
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
}

impl StreamingTaxHandler for SaftHandler {
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        _attrs: &[XmlAttribute],
        diag: &mut DiagCollector,
    ) {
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
        } else if self.root_ok {
            if depth == 2 && local == "Header" {
                self.header_seen = true;
            } else if depth == 2 && local == "GeneralLedgerEntries" {
                self.in_gl = true;
            } else if self.in_gl && local == "Transaction" {
                self.tx_count = self.tx_count.saturating_add(1);
            }
            self.current_leaf = local.to_owned();
        }
    }

    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector) {
        if !self.root_ok {
            return;
        }
        let val = text.trim();
        match self.current_leaf.as_str() {
            "AuditFileVersion" => self.audit_file_version = Some(val.to_owned()),
            "TotalDebit" => self.declared_total_debit = TaxDecimal::parse(val),
            "TotalCredit" => self.declared_total_credit = TaxDecimal::parse(val),
            "DebitAmount" | "Amount" if self.in_gl && self.current_leaf == "DebitAmount" => {
                if let Some(d) = TaxDecimal::parse(val)
                    && let Some(sum) = self.debit_sum.checked_add(d)
                {
                    self.debit_sum = sum;
                } else {
                    diag.add(
                        "SAFT-DECIMAL",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/DebitAmount",
                        "Invalid DebitAmount decimal.",
                    );
                }
            }
            "CreditAmount" if self.in_gl => {
                if let Some(d) = TaxDecimal::parse(val)
                    && let Some(sum) = self.credit_sum.checked_add(d)
                {
                    self.credit_sum = sum;
                } else {
                    diag.add(
                        "SAFT-DECIMAL",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/CreditAmount",
                        "Invalid CreditAmount decimal.",
                    );
                }
            }
            _ => {}
        }
    }

    fn on_end(&mut self, _ns: &str, local: &str, depth: usize, _diag: &mut DiagCollector) {
        if depth == 2 && local == "GeneralLedgerEntries" {
            self.in_gl = false;
        }
        self.current_leaf = String::new();
    }
}

#[derive(Default)]
struct MefManifestHandler {
    root_ok: bool,
    submission_id: Option<String>,
    efin: Option<String>,
    tax_yr: Option<String>,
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
            Some(y) if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) => {}
            _ => diag.add(
                "MEF-TAXYR",
                TaxDiagnosticSeverity::Error,
                2,
                "/IRSSubmissionManifest/TaxYr",
                "TaxYr must be a 4-digit year.",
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
    ) {
        if depth == 1 && local == "IRSSubmissionManifest" && ns == IRS_MEF_NS {
            self.root_ok = true;
        }
        self.current_leaf = local.to_owned();
    }

    fn on_text(&mut self, text: &str, _depth: usize, _diag: &mut DiagCollector) {
        let v = text.trim();
        match self.current_leaf.as_str() {
            "SubmissionId" => self.submission_id = Some(v.to_owned()),
            "EFIN" => self.efin = Some(v.to_owned()),
            "TaxYr" => self.tax_yr = Some(v.to_owned()),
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
    ) {
    }
    fn on_text(&mut self, _text: &str, _depth: usize, _diag: &mut DiagCollector) {}
    fn on_end(&mut self, _ns: &str, _local: &str, _depth: usize, _diag: &mut DiagCollector) {}
}
