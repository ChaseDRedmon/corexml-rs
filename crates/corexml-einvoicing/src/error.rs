//! Normative EN 16931 / UBL / CII / FatturaPA constants, options, findings, and result models.

use corexml_asic::AsicVerificationResult;
use corexml_xades::{XadesVerificationOptions, XadesVerificationResult};
use corexml_xpath2::XmlXPath2Options;
use corexml_zip::XmlZipPackageLimits;

use crate::decimal::EInvoicingDecimal;

/// UBL 2.1 Invoice namespace URI.
pub const UBL_INVOICE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2";
/// UBL 2.1 CreditNote namespace URI.
pub const UBL_CREDIT_NOTE_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2";
/// UBL 2.1 CommonAggregateComponents namespace URI.
pub const UBL_CAC_NS: &str =
    "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2";
/// UBL 2.1 CommonBasicComponents namespace URI.
pub const UBL_CBC_NS: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";
/// UN/CEFACT Cross Industry Invoice D22B root namespace URI.
pub const CII_RSM_NS: &str = "urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100";
/// UN/CEFACT CII ReusableAggregateBusinessInformationEntity namespace URI.
pub const CII_RAM_NS: &str =
    "urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100";
/// UN/CEFACT CII UnqualifiedDataType namespace URI.
pub const CII_UDT_NS: &str = "urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100";
/// UN/CEFACT CII QualifiedDataType namespace URI.
pub const CII_QDT_NS: &str = "urn:un:unece:uncefact:data:standard:QualifiedDataType:100";
/// Italian FatturaPA v1.2.2 namespace URI.
pub const FATTURAPA_12_NS: &str = "http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2";

/// EN 16931 core CustomizationID URI.
pub const EN16931_CUSTOMIZATION_ID: &str = "urn:cen.eu:en16931:2017";
/// Peppol BIS Billing 3.0 CustomizationID URI.
pub const PEPPOL_BIS3_CUSTOMIZATION_ID: &str =
    "urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0";
/// Peppol BIS Billing 3.0 ProfileID URI.
pub const PEPPOL_BIS3_PROFILE_ID: &str = "urn:fdc:peppol.eu:2017:poacc:billing:01:1.0";
/// XRechnung 3.0 CustomizationID URI.
pub const XRECHNUNG_30_CUSTOMIZATION_ID: &str =
    "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0";
/// XRechnung 3.0.2 CustomizationID URI.
pub const XRECHNUNG_302_CUSTOMIZATION_ID: &str =
    "urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0.2";
/// Factur-X / ZUGFeRD EN 16931 guideline URI.
pub const FACTURX_EN16931_GUIDELINE_ID: &str = "urn:cen.eu:en16931:2017";

/// Supported European e-invoicing profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EInvoicingProfile {
    /// EN 16931 core semantic model over UBL 2.1 Invoice/CreditNote or CII D22B.
    En16931,
    /// Peppol BIS Billing 3.0 UBL profile.
    PeppolBis3,
    /// XRechnung 3.0 UBL profile.
    XRechnung30,
    /// XRechnung 3.0.2 UBL profile.
    XRechnung302,
    /// Factur-X / ZUGFeRD CII D22B XML payload layer.
    FacturXCiiD22B,
    /// Italian FatturaPA v1.2.2 XML payload layer.
    FatturaPa122,
}

/// Severity level for an e-invoicing validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EInvoicingSeverity {
    /// Blocking validation failure.
    Error,
    /// Non-blocking warning.
    Warning,
    /// Informational finding.
    Information,
}

/// Single structured validation finding emitted by an e-invoicing validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EInvoicingFinding {
    /// Rule identifier (e.g. `BR-CO-15`, `BR-DE-15`, `FPA-VAT-01`).
    pub rule_id: String,
    /// Finding severity.
    pub severity: EInvoicingSeverity,
    /// Logical element path or XPath location.
    pub location: String,
    /// Non-sensitive diagnostic message.
    pub message: String,
}

impl EInvoicingFinding {
    /// Constructs a new [`EInvoicingFinding`].
    #[must_use]
    pub fn new(
        rule_id: impl Into<String>,
        severity: EInvoicingSeverity,
        location: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            severity,
            location: location.into(),
            message: message.into(),
        }
    }
}

/// Configuration quotas and optional signature verification settings for e-invoicing validation.
#[derive(Debug)]
pub struct EInvoicingValidationOptions {
    /// Maximum accepted UTF-8 input size in bytes (`16 MiB`).
    pub max_input_bytes: usize,
    /// Maximum XML element nesting depth (`64`).
    pub max_depth: usize,
    /// Maximum number of invoice lines inspected (`100_000`).
    pub max_lines: usize,
    /// Maximum number of tax subtotals inspected (`256`).
    pub max_tax_subtotals: usize,
    /// Maximum number of findings retained before truncation (`256`).
    pub max_findings: usize,
    /// Maximum XPath 2.0 evaluation steps permitted for Schematron validation (`2_000_000`).
    pub max_xpath_steps: u64,
    /// Maximum allowed rounding difference when comparing exact decimal totals.
    pub decimal_tolerance: EInvoicingDecimal,
    /// Whether embedded in-process ISO Schematron `xpath2` rules are evaluated (`true`).
    pub validate_schematron: bool,
    /// Optional XPath 2.0 evaluation limits.
    pub xpath2_options: Option<XmlXPath2Options>,
    /// Optional XAdES verification settings used by `validate_signed_xml` / `validate_asic_container`.
    pub xades_options: Option<XadesVerificationOptions>,
    /// ZIP limits used by `validate_asic_container`.
    pub asic_zip_limits: XmlZipPackageLimits,
}

impl Default for EInvoicingValidationOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_lines: 100_000,
            max_tax_subtotals: 256,
            max_findings: 256,
            max_xpath_steps: 2_000_000,
            decimal_tolerance: EInvoicingDecimal::ZERO,
            validate_schematron: true,
            xpath2_options: None,
            xades_options: None,
            asic_zip_limits: XmlZipPackageLimits::default(),
        }
    }
}

impl EInvoicingValidationOptions {
    /// Returns `Err` message if any configured quota is invalid.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.max_input_bytes == 0
            || self.max_depth == 0
            || self.max_lines == 0
            || self.max_tax_subtotals == 0
            || self.max_findings == 0
            || self.max_xpath_steps == 0
        {
            return Err("All e-invoicing quotas must be strictly positive.");
        }
        if self.decimal_tolerance.mantissa < 0 {
            return Err("decimal_tolerance must be non-negative.");
        }
        Ok(())
    }
}

/// Result produced by e-invoicing profile validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EInvoicingValidationResult {
    /// Validated profile.
    pub profile: EInvoicingProfile,
    /// `true` when zero `Error`-severity findings occurred and results were not truncated.
    pub is_valid: bool,
    /// Collected validation findings.
    pub findings: Vec<EInvoicingFinding>,
    /// Number of invoice lines observed.
    pub line_count: usize,
    /// Number of tax subtotals / VAT summary entries observed.
    pub tax_subtotal_count: usize,
    /// Document currency code, if present.
    pub currency_code: Option<String>,
    /// Parsed tax-exclusive amount, if valid decimal.
    pub tax_exclusive_amount: Option<EInvoicingDecimal>,
    /// Parsed total VAT/tax amount, if valid decimal.
    pub tax_amount: Option<EInvoicingDecimal>,
    /// Parsed tax-inclusive amount, if valid decimal.
    pub tax_inclusive_amount: Option<EInvoicingDecimal>,
    /// Parsed payable amount, if valid decimal.
    pub payable_amount: Option<EInvoicingDecimal>,
    /// Verified XAdES result when invoked via signature-verifying entry points.
    pub xades_result: Option<XadesVerificationResult>,
    /// Verified ASiC container result when invoked via container-verifying entry points.
    pub asic_result: Option<AsicVerificationResult>,
    /// Whether findings exceeded `max_findings`.
    pub truncated: bool,
}

impl EInvoicingValidationResult {
    /// Computes `is_valid` and builds a result.
    #[must_use]
    pub fn build(
        profile: EInvoicingProfile,
        findings: Vec<EInvoicingFinding>,
        truncated: bool,
    ) -> Self {
        let is_valid = !truncated
            && !findings
                .iter()
                .any(|f| f.severity == EInvoicingSeverity::Error);
        Self {
            profile,
            is_valid,
            findings,
            line_count: 0,
            tax_subtotal_count: 0,
            currency_code: None,
            tax_exclusive_amount: None,
            tax_amount: None,
            tax_inclusive_amount: None,
            payable_amount: None,
            xades_result: None,
            asic_result: None,
            truncated,
        }
    }
}
