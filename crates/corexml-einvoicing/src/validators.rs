//! EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B, and FatturaPA
//! v1.2.2 validators with optional XAdES and ASiC-S/ASiC-E verification.

use corexml_asic::{AsicVerificationOptions, verify_asic_container};
use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_crypto::XmlTrustPolicy;
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_schematron::{SchematronSeverity, SchematronValidationOptions};
use corexml_xades::{XadesVerificationOptions, verify_xades};
use corexml_zip::XmlZipPackageReader;

use crate::decimal::{EInvoicingDecimal, is_valid_currency_code, is_valid_iso_date};
use crate::error::{
    CII_RAM_NS, CII_RSM_NS, EInvoicingFinding, EInvoicingProfile, EInvoicingSeverity,
    EInvoicingValidationOptions, EInvoicingValidationResult, FATTURAPA_12_NS,
    PEPPOL_BIS3_CUSTOMIZATION_ID, UBL_CAC_NS, UBL_CBC_NS, UBL_CREDIT_NOTE_NS, UBL_INVOICE_NS,
    XRECHNUNG_30_CUSTOMIZATION_ID, XRECHNUNG_302_CUSTOMIZATION_ID,
};
use crate::schematron;

/// Core EN 16931 validator supporting UBL 2.1 Invoice/CreditNote, CII D22B, XAdES, and ASiC.
#[derive(Debug, Clone, Copy)]
pub struct En16931Validator;

impl En16931Validator {
    /// Validates UTF-8 XML against the EN 16931 semantic model.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        validate_core(utf8_xml, EInvoicingProfile::En16931, false, options)
    }

    /// Verifies an enveloped/enveloping XAdES signature and validates the XML invoice.
    #[must_use]
    pub fn validate_signed_xml(
        signed_utf8_xml: &[u8],
        trust_policy: &dyn XmlTrustPolicy,
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        if let Err(msg) = options.validate() {
            return EInvoicingValidationResult::build(
                EInvoicingProfile::En16931,
                vec![EInvoicingFinding::new(
                    "OPT-INVALID",
                    EInvoicingSeverity::Error,
                    "/",
                    msg,
                )],
                false,
            );
        }
        if signed_utf8_xml.len() > options.max_input_bytes {
            return EInvoicingValidationResult::build(
                EInvoicingProfile::En16931,
                vec![EInvoicingFinding::new(
                    "XML-LIMIT",
                    EInvoicingSeverity::Error,
                    "/",
                    "Input size exceeds max_input_bytes.",
                )],
                false,
            );
        }
        let default_xades;
        let xades_opts = match options.xades_options.as_ref() {
            Some(o) => o,
            None => {
                default_xades = XadesVerificationOptions::default();
                &default_xades
            }
        };
        let xades_res = match verify_xades(signed_utf8_xml, trust_policy, xades_opts) {
            Ok(r) => r,
            Err(e) => {
                return EInvoicingValidationResult::build(
                    EInvoicingProfile::En16931,
                    vec![EInvoicingFinding::new(
                        "SIG-VERIFY",
                        EInvoicingSeverity::Error,
                        "/",
                        format!("XAdES signature verification failed: {e}"),
                    )],
                    false,
                );
            }
        };
        let mut res = validate_core(signed_utf8_xml, EInvoicingProfile::En16931, false, options);
        res.xades_result = Some(xades_res);
        res
    }

    /// Verifies an ASiC-S or ASiC-E container and validates its XML invoice payload.
    #[must_use]
    pub fn validate_asic_container(
        asic_bytes: &[u8],
        trust_policy: &dyn XmlTrustPolicy,
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        if let Err(msg) = options.validate() {
            return EInvoicingValidationResult::build(
                EInvoicingProfile::En16931,
                vec![EInvoicingFinding::new(
                    "OPT-INVALID",
                    EInvoicingSeverity::Error,
                    "/",
                    msg,
                )],
                false,
            );
        }
        let default_xades;
        let xades_opts = match options.xades_options.as_ref() {
            Some(o) => o,
            None => {
                default_xades = XadesVerificationOptions::default();
                &default_xades
            }
        };
        let asic_opts = AsicVerificationOptions {
            expected_profile: None,
            zip_limits: options.asic_zip_limits.clone(),
            signer_trust_policy: trust_policy,
            xades_options: xades_opts,
        };
        let asic_res = match verify_asic_container(asic_bytes, &asic_opts) {
            Ok(r) => r,
            Err(e) => {
                return EInvoicingValidationResult::build(
                    EInvoicingProfile::En16931,
                    vec![EInvoicingFinding::new(
                        "ASIC-VERIFY",
                        EInvoicingSeverity::Error,
                        "/",
                        format!("ASiC container verification failed: {e}"),
                    )],
                    false,
                );
            }
        };
        let Some(xml_path) = asic_res
            .payload_paths
            .iter()
            .find(|p| p.to_ascii_lowercase().ends_with(".xml"))
            .cloned()
        else {
            let mut r = EInvoicingValidationResult::build(
                EInvoicingProfile::En16931,
                vec![EInvoicingFinding::new(
                    "ASIC-NO-XML",
                    EInvoicingSeverity::Error,
                    "/",
                    "Verified ASiC container contains no XML invoice entry.",
                )],
                false,
            );
            r.asic_result = Some(asic_res);
            return r;
        };

        let mut zr = match XmlZipPackageReader::open(asic_bytes, options.asic_zip_limits.clone()) {
            Ok(z) => z,
            Err(e) => {
                let mut r = EInvoicingValidationResult::build(
                    EInvoicingProfile::En16931,
                    vec![EInvoicingFinding::new(
                        "ASIC-READ",
                        EInvoicingSeverity::Error,
                        xml_path,
                        format!("Failed to reopen verified ASiC container: {e}"),
                    )],
                    false,
                );
                r.asic_result = Some(asic_res);
                return r;
            }
        };
        let entry_bytes = match zr.read_entry_bytes(&xml_path) {
            Ok(b) => b,
            Err(e) => {
                let mut r = EInvoicingValidationResult::build(
                    EInvoicingProfile::En16931,
                    vec![EInvoicingFinding::new(
                        "ASIC-READ",
                        EInvoicingSeverity::Error,
                        xml_path,
                        format!("Failed to read verified XML entry: {e}"),
                    )],
                    false,
                );
                r.asic_result = Some(asic_res);
                return r;
            }
        };
        let first_sig = asic_res.signatures.first().cloned();
        let mut res = validate_core(
            entry_bytes.as_slice(),
            EInvoicingProfile::En16931,
            false,
            options,
        );
        res.xades_result = first_sig;
        res.asic_result = Some(asic_res);
        res
    }
}

/// Peppol BIS Billing 3.0 UBL validator.
#[derive(Debug, Clone, Copy)]
pub struct PeppolBis3Validator;

impl PeppolBis3Validator {
    /// Validates UTF-8 UBL XML against EN 16931 + Peppol BIS Billing 3.0 rules.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        validate_core(utf8_xml, EInvoicingProfile::PeppolBis3, false, options)
    }
}

/// XRechnung 3.0 / 3.0.2 UBL validator.
#[derive(Debug, Clone, Copy)]
pub struct XRechnungValidator;

impl XRechnungValidator {
    /// Validates UTF-8 UBL XML against EN 16931 + XRechnung 3.0 (or 3.0.2 when `require_302`).
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        require_302: bool,
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        let profile = if require_302 {
            EInvoicingProfile::XRechnung302
        } else {
            EInvoicingProfile::XRechnung30
        };
        validate_core(utf8_xml, profile, require_302, options)
    }
}

/// Factur-X / ZUGFeRD CII D22B XML payload validator.
#[derive(Debug, Clone, Copy)]
pub struct FacturXValidator;

impl FacturXValidator {
    /// Validates UTF-8 UN/CEFACT CII D22B XML against EN 16931 + Factur-X rules.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        validate_core(utf8_xml, EInvoicingProfile::FacturXCiiD22B, false, options)
    }
}

/// Italian FatturaPA v1.2.2 XML payload validator.
#[derive(Debug, Clone, Copy)]
pub struct FatturaPaValidator;

impl FatturaPaValidator {
    /// Validates UTF-8 FatturaPA v1.2.2 XML.
    #[must_use]
    pub fn validate(
        utf8_xml: &[u8],
        options: &EInvoicingValidationOptions,
    ) -> EInvoicingValidationResult {
        validate_core(utf8_xml, EInvoicingProfile::FatturaPa122, false, options)
    }
}

struct Collector {
    findings: Vec<EInvoicingFinding>,
    max_findings: usize,
    truncated: bool,
}

impl Collector {
    fn new(max_findings: usize) -> Self {
        Self {
            findings: Vec::new(),
            max_findings,
            truncated: false,
        }
    }

    fn add(
        &mut self,
        rule_id: impl Into<String>,
        severity: EInvoicingSeverity,
        location: impl Into<String>,
        message: impl Into<String>,
    ) {
        if self.findings.len() >= self.max_findings {
            self.truncated = true;
            return;
        }
        self.findings
            .push(EInvoicingFinding::new(rule_id, severity, location, message));
    }
}

fn validate_core(
    utf8_xml: &[u8],
    profile: EInvoicingProfile,
    require_302: bool,
    options: &EInvoicingValidationOptions,
) -> EInvoicingValidationResult {
    if let Err(msg) = options.validate() {
        return EInvoicingValidationResult::build(
            profile,
            vec![EInvoicingFinding::new(
                "OPT-INVALID",
                EInvoicingSeverity::Error,
                "/",
                msg,
            )],
            false,
        );
    }
    let mut c = Collector::new(options.max_findings);
    if utf8_xml.len() > options.max_input_bytes {
        c.add(
            "XML-LIMIT",
            EInvoicingSeverity::Error,
            "/",
            "Input size exceeds max_input_bytes.",
        );
        return EInvoicingValidationResult::build(profile, c.findings, c.truncated);
    }
    let doc = match XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            max_document_bytes: options.max_input_bytes,
            reader_options: Utf8XmlReaderOptions {
                max_depth: options.max_depth,
                max_document_bytes: options.max_input_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            ..XmlDocumentOptions::default()
        },
    ) {
        Ok(d) => d,
        Err(err) => {
            let code = if err.kind == XmlProcessingFailureKind::DtdProhibited {
                "XML-DTD-PROHIBITED"
            } else {
                "XML-SYNTAX"
            };
            c.add(code, EInvoicingSeverity::Error, "/", err.to_string());
            return EInvoicingValidationResult::build(profile, c.findings, c.truncated);
        }
    };

    let root = doc.root();
    let ns = root.namespace_uri();
    let local = root.local_name();

    if profile == EInvoicingProfile::FatturaPa122 {
        return validate_fatturapa(root, options, c);
    }
    if profile == EInvoicingProfile::FacturXCiiD22B
        || (profile == EInvoicingProfile::En16931 && ns == CII_RSM_NS)
    {
        return validate_cii(&doc, root, profile, options, c);
    }
    let is_invoice = ns == UBL_INVOICE_NS && local == "Invoice";
    let is_credit_note = ns == UBL_CREDIT_NOTE_NS && local == "CreditNote";
    if !is_invoice && !is_credit_note {
        c.add(
            "EN16931-ROOT",
            EInvoicingSeverity::Error,
            format!("/{local}"),
            "Unsupported root element or namespace for e-invoicing profile.",
        );
        return EInvoicingValidationResult::build(profile, c.findings, c.truncated);
    }

    validate_ubl(&doc, root, is_credit_note, profile, require_302, options, c)
}

fn single_child_el<'a>(
    parent: XmlElementView<'a>,
    local: &str,
    ns: &str,
    parent_path: &str,
    dup_rule: &str,
    c: &mut Collector,
) -> Option<XmlElementView<'a>> {
    let mut found = None;
    let mut count = 0usize;
    for ch in parent.child_elements() {
        if ch.local_name() == local && ch.namespace_uri() == ns {
            count = count.saturating_add(1);
            if count == 1 {
                found = Some(ch);
            } else {
                c.add(
                    dup_rule,
                    EInvoicingSeverity::Error,
                    format!("{parent_path}/{local}"),
                    format!("Duplicate '{local}' element is not allowed."),
                );
            }
        }
    }
    found
}

fn single_child_text(
    parent: XmlElementView<'_>,
    local: &str,
    ns: &str,
    parent_path: &str,
    dup_rule: &str,
    c: &mut Collector,
) -> Option<String> {
    single_child_el(parent, local, ns, parent_path, dup_rule, c)
        .map(|el| el.inner_text().as_str().trim().to_owned())
}

fn validate_ubl(
    doc: &XmlDocument,
    root: XmlElementView<'_>,
    is_credit_note: bool,
    profile: EInvoicingProfile,
    require_302: bool,
    options: &EInvoicingValidationOptions,
    mut c: Collector,
) -> EInvoicingValidationResult {
    let root_path = if is_credit_note {
        "/CreditNote"
    } else {
        "/Invoice"
    };
    let cust_id = single_child_text(
        root,
        "CustomizationID",
        UBL_CBC_NS,
        root_path,
        "UBL-DUP-HEADER",
        &mut c,
    );
    let _ = single_child_text(
        root,
        "ProfileID",
        UBL_CBC_NS,
        root_path,
        "UBL-DUP-HEADER",
        &mut c,
    );
    let _ = single_child_text(root, "ID", UBL_CBC_NS, root_path, "UBL-DUP-HEADER", &mut c);
    let issue_date = single_child_text(
        root,
        "IssueDate",
        UBL_CBC_NS,
        root_path,
        "UBL-DUP-HEADER",
        &mut c,
    );
    let _ = single_child_text(
        root,
        if is_credit_note {
            "CreditNoteTypeCode"
        } else {
            "InvoiceTypeCode"
        },
        UBL_CBC_NS,
        root_path,
        "UBL-DUP-HEADER",
        &mut c,
    );
    let currency = single_child_text(
        root,
        "DocumentCurrencyCode",
        UBL_CBC_NS,
        root_path,
        "UBL-DUP-HEADER",
        &mut c,
    );

    if let Some(d) = &issue_date
        && !is_valid_iso_date(d)
    {
        c.add(
            "BR-03",
            EInvoicingSeverity::Error,
            format!("{root_path}/IssueDate"),
            "IssueDate is not a valid ISO calendar date.",
        );
    }
    if let Some(ccy) = &currency
        && !is_valid_currency_code(ccy)
    {
        c.add(
            "BR-05",
            EInvoicingSeverity::Error,
            format!("{root_path}/DocumentCurrencyCode"),
            "DocumentCurrencyCode must be 3 uppercase ASCII letters.",
        );
    }

    if profile == EInvoicingProfile::PeppolBis3
        && cust_id.as_deref() != Some(PEPPOL_BIS3_CUSTOMIZATION_ID)
    {
        c.add(
            "PEPPOL-EN16931-R004",
            EInvoicingSeverity::Error,
            format!("{root_path}/CustomizationID"),
            "CustomizationID must match Peppol BIS Billing 3.0.",
        );
    }
    if matches!(
        profile,
        EInvoicingProfile::XRechnung30 | EInvoicingProfile::XRechnung302
    ) {
        let ok = if require_302 {
            cust_id.as_deref() == Some(XRECHNUNG_302_CUSTOMIZATION_ID)
        } else {
            matches!(
                cust_id.as_deref(),
                Some(XRECHNUNG_30_CUSTOMIZATION_ID | XRECHNUNG_302_CUSTOMIZATION_ID)
            )
        };
        if !ok {
            c.add(
                "BR-DE-21",
                EInvoicingSeverity::Error,
                format!("{root_path}/CustomizationID"),
                "CustomizationID does not match expected XRechnung 3.0/3.0.2 identifier.",
            );
        }
    }

    let line_tag = if is_credit_note {
        "CreditNoteLine"
    } else {
        "InvoiceLine"
    };
    let mut line_count = 0usize;
    let mut line_sum = EInvoicingDecimal::ZERO;
    for ch in root.child_elements() {
        if ch.namespace_uri() == UBL_CAC_NS && ch.local_name() == line_tag {
            line_count = line_count.saturating_add(1);
            if line_count > options.max_lines {
                c.add(
                    "EN16931-LINE-LIMIT",
                    EInvoicingSeverity::Error,
                    root_path,
                    "Invoice exceeded max_lines.",
                );
                break;
            }
            if let Some(ext_txt) = single_child_text(
                ch,
                "LineExtensionAmount",
                UBL_CBC_NS,
                &format!("{root_path}/{line_tag}[{line_count}]"),
                "UBL-DUP-LINE",
                &mut c,
            ) && let Some(v) = EInvoicingDecimal::parse(&ext_txt)
                && let Some(sum) = line_sum.checked_add(v)
            {
                line_sum = sum;
            }
        }
    }

    let mut tax_subtotal_count = 0usize;
    let mut tax_amount = None;
    let mut tax_subtotal_sum = EInvoicingDecimal::ZERO;
    let mut saw_subtotal = false;
    if let Some(tax_total) = single_child_el(
        root,
        "TaxTotal",
        UBL_CAC_NS,
        root_path,
        "UBL-DUP-TAXTOTAL",
        &mut c,
    ) {
        if let Some(t) = single_child_text(
            tax_total,
            "TaxAmount",
            UBL_CBC_NS,
            &format!("{root_path}/TaxTotal"),
            "UBL-DUP-TAXAMOUNT",
            &mut c,
        ) {
            tax_amount = EInvoicingDecimal::parse(&t);
        }
        for sub in tax_total.child_elements() {
            if sub.namespace_uri() != UBL_CAC_NS || sub.local_name() != "TaxSubtotal" {
                continue;
            }
            tax_subtotal_count = tax_subtotal_count.saturating_add(1);
            if tax_subtotal_count > options.max_tax_subtotals {
                c.add(
                    "EN16931-TAX-LIMIT",
                    EInvoicingSeverity::Error,
                    format!("{root_path}/TaxTotal"),
                    "Invoice exceeded max_tax_subtotals.",
                );
                break;
            }
            saw_subtotal = true;
            let taxable = single_child_text(
                sub,
                "TaxableAmount",
                UBL_CBC_NS,
                &format!("{root_path}/TaxTotal/TaxSubtotal[{tax_subtotal_count}]"),
                "UBL-DUP-TAXSUB",
                &mut c,
            )
            .and_then(|s| EInvoicingDecimal::parse(&s));
            let sub_tax = single_child_text(
                sub,
                "TaxAmount",
                UBL_CBC_NS,
                &format!("{root_path}/TaxTotal/TaxSubtotal[{tax_subtotal_count}]"),
                "UBL-DUP-TAXSUB",
                &mut c,
            )
            .and_then(|s| EInvoicingDecimal::parse(&s));
            if let Some(st) = sub_tax
                && let Some(sum) = tax_subtotal_sum.checked_add(st)
            {
                tax_subtotal_sum = sum;
            }
            if let Some(cat) = sub.first_child_element("TaxCategory", UBL_CAC_NS) {
                let pct = cat
                    .first_child_element("Percent", UBL_CBC_NS)
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                let cat_id = cat
                    .first_child_element("ID", UBL_CBC_NS)
                    .map(|e| e.inner_text().as_str().trim().to_owned());
                if let (Some(tx), Some(p), Some(st)) = (taxable, pct, sub_tax)
                    && let Some(expected) =
                        EInvoicingDecimal::compute_vat_round_half_to_even_2(tx, p)
                    && expected
                        .abs_diff(st)
                        .is_some_and(|diff| diff > options.decimal_tolerance)
                {
                    c.add(
                        "BR-CO-17",
                        EInvoicingSeverity::Error,
                        format!("{root_path}/TaxTotal/TaxSubtotal[{tax_subtotal_count}]"),
                        "TaxSubtotal TaxAmount does not match TaxableAmount * Percent / 100.",
                    );
                }
                if matches!(cat_id.as_deref(), Some("Z" | "E"))
                    && sub_tax.is_some_and(|st| st != EInvoicingDecimal::ZERO)
                {
                    c.add(
                        "BR-Z-09",
                        EInvoicingSeverity::Error,
                        format!("{root_path}/TaxTotal/TaxSubtotal[{tax_subtotal_count}]"),
                        "Zero-rated/exempt VAT category must carry zero TaxAmount.",
                    );
                }
            }
        }
    }

    if saw_subtotal
        && let Some(total_tax) = tax_amount
        && total_tax
            .abs_diff(tax_subtotal_sum)
            .is_some_and(|diff| diff > options.decimal_tolerance)
    {
        c.add(
            "BR-CO-14",
            EInvoicingSeverity::Error,
            format!("{root_path}/TaxTotal/TaxAmount"),
            "TaxTotal/TaxAmount does not equal sum of TaxSubtotal/TaxAmount values.",
        );
    }

    let mut tax_exclusive = None;
    let mut tax_inclusive = None;
    let mut payable = None;
    if let Some(lmt) = single_child_el(
        root,
        "LegalMonetaryTotal",
        UBL_CAC_NS,
        root_path,
        "UBL-DUP-LMT",
        &mut c,
    ) {
        let lmt_path = format!("{root_path}/LegalMonetaryTotal");
        let line_ext = single_child_text(
            lmt,
            "LineExtensionAmount",
            UBL_CBC_NS,
            &lmt_path,
            "UBL-DUP-LMT",
            &mut c,
        )
        .and_then(|s| EInvoicingDecimal::parse(&s));
        tax_exclusive = single_child_text(
            lmt,
            "TaxExclusiveAmount",
            UBL_CBC_NS,
            &lmt_path,
            "UBL-DUP-LMT",
            &mut c,
        )
        .and_then(|s| EInvoicingDecimal::parse(&s));
        tax_inclusive = single_child_text(
            lmt,
            "TaxInclusiveAmount",
            UBL_CBC_NS,
            &lmt_path,
            "UBL-DUP-LMT",
            &mut c,
        )
        .and_then(|s| EInvoicingDecimal::parse(&s));
        payable = single_child_text(
            lmt,
            "PayableAmount",
            UBL_CBC_NS,
            &lmt_path,
            "UBL-DUP-LMT",
            &mut c,
        )
        .and_then(|s| EInvoicingDecimal::parse(&s));
        if let Some(le) = line_ext
            && le
                .abs_diff(line_sum)
                .is_some_and(|diff| diff > options.decimal_tolerance)
        {
            c.add(
                "BR-CO-10",
                EInvoicingSeverity::Error,
                format!("{lmt_path}/LineExtensionAmount"),
                "LineExtensionAmount does not equal sum of invoice line net amounts.",
            );
        }
        if let (Some(excl), Some(vat), Some(incl)) = (tax_exclusive, tax_amount, tax_inclusive)
            && let Some(expected) = excl.checked_add(vat)
            && expected
                .abs_diff(incl)
                .is_some_and(|diff| diff > options.decimal_tolerance)
        {
            c.add(
                "BR-CO-15",
                EInvoicingSeverity::Error,
                format!("{lmt_path}/TaxInclusiveAmount"),
                "TaxInclusiveAmount must equal TaxExclusiveAmount + TaxAmount.",
            );
        }
    }

    if options.validate_schematron {
        run_schematron(
            schematron::ubl_core_schema(options.xpath2_options),
            doc,
            options,
            &mut c,
        );
        if profile == EInvoicingProfile::PeppolBis3 {
            run_schematron(
                schematron::peppol_bis3_schema(options.xpath2_options),
                doc,
                options,
                &mut c,
            );
        } else if matches!(
            profile,
            EInvoicingProfile::XRechnung30 | EInvoicingProfile::XRechnung302
        ) {
            run_schematron(
                schematron::xrechnung_schema(options.xpath2_options),
                doc,
                options,
                &mut c,
            );
        }
    }

    let mut res = EInvoicingValidationResult::build(profile, c.findings, c.truncated);
    res.line_count = line_count;
    res.tax_subtotal_count = tax_subtotal_count;
    res.currency_code = currency;
    res.tax_exclusive_amount = tax_exclusive;
    res.tax_amount = tax_amount;
    res.tax_inclusive_amount = tax_inclusive;
    res.payable_amount = payable;
    res
}

fn validate_cii(
    doc: &XmlDocument,
    root: XmlElementView<'_>,
    profile: EInvoicingProfile,
    options: &EInvoicingValidationOptions,
    mut c: Collector,
) -> EInvoicingValidationResult {
    if root.namespace_uri() != CII_RSM_NS || root.local_name() != "CrossIndustryInvoice" {
        c.add(
            "CII-ROOT",
            EInvoicingSeverity::Error,
            format!("/{}", root.local_name()),
            "Expected rsm:CrossIndustryInvoice root element.",
        );
        return EInvoicingValidationResult::build(profile, c.findings, c.truncated);
    }

    let mut line_count = 0usize;
    let mut tax_subtotal_count = 0usize;
    let mut currency = None;
    let mut tax_exclusive = None;
    let mut tax_amount = None;
    let mut tax_inclusive = None;
    let mut payable = None;

    if let Some(tx) = root.first_child_element("SupplyChainTradeTransaction", CII_RSM_NS) {
        for ch in tx.child_elements() {
            if ch.namespace_uri() == CII_RAM_NS
                && ch.local_name() == "IncludedSupplyChainTradeLineItem"
            {
                line_count = line_count.saturating_add(1);
                if line_count > options.max_lines {
                    c.add(
                        "EN16931-LINE-LIMIT",
                        EInvoicingSeverity::Error,
                        "/CrossIndustryInvoice",
                        "CII invoice exceeded max_lines.",
                    );
                    break;
                }
            }
        }
        if let Some(settle) = tx.first_child_element("ApplicableHeaderTradeSettlement", CII_RAM_NS)
        {
            currency = settle
                .first_child_element("InvoiceCurrencyCode", CII_RAM_NS)
                .map(|e| e.inner_text().as_str().trim().to_owned());
            for ch in settle.child_elements() {
                if ch.namespace_uri() == CII_RAM_NS && ch.local_name() == "ApplicableTradeTax" {
                    tax_subtotal_count = tax_subtotal_count.saturating_add(1);
                }
            }
            if let Some(ms) = settle.first_child_element(
                "SpecifiedTradeSettlementHeaderMonetarySummation",
                CII_RAM_NS,
            ) {
                tax_exclusive = ms
                    .first_child_element("TaxBasisTotalAmount", CII_RAM_NS)
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                tax_amount = ms
                    .first_child_element("TaxTotalAmount", CII_RAM_NS)
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                tax_inclusive = ms
                    .first_child_element("GrandTotalAmount", CII_RAM_NS)
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                payable = ms
                    .first_child_element("DuePayableAmount", CII_RAM_NS)
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                if let (Some(excl), Some(vat), Some(incl)) =
                    (tax_exclusive, tax_amount, tax_inclusive)
                    && let Some(expected) = excl.checked_add(vat)
                    && expected
                        .abs_diff(incl)
                        .is_some_and(|diff| diff > options.decimal_tolerance)
                {
                    c.add(
                        "BR-CO-15",
                        EInvoicingSeverity::Error,
                        "/CrossIndustryInvoice/GrandTotalAmount",
                        "GrandTotalAmount must equal TaxBasisTotalAmount + TaxTotalAmount.",
                    );
                }
            }
        }
    }

    if options.validate_schematron {
        run_schematron(
            schematron::facturx_cii_schema(options.xpath2_options),
            doc,
            options,
            &mut c,
        );
    }

    let mut res = EInvoicingValidationResult::build(profile, c.findings, c.truncated);
    res.line_count = line_count;
    res.tax_subtotal_count = tax_subtotal_count;
    res.currency_code = currency;
    res.tax_exclusive_amount = tax_exclusive;
    res.tax_amount = tax_amount;
    res.tax_inclusive_amount = tax_inclusive;
    res.payable_amount = payable;
    res
}

fn validate_fatturapa(
    root: XmlElementView<'_>,
    options: &EInvoicingValidationOptions,
    mut c: Collector,
) -> EInvoicingValidationResult {
    if root.namespace_uri() != FATTURAPA_12_NS || root.local_name() != "FatturaElettronica" {
        c.add(
            "FPA-ROOT",
            EInvoicingSeverity::Error,
            format!("/{}", root.local_name()),
            "Expected FatturaElettronica root in FatturaPA v1.2 namespace.",
        );
        return EInvoicingValidationResult::build(
            EInvoicingProfile::FatturaPa122,
            c.findings,
            c.truncated,
        );
    }
    if root
        .first_child_element("FatturaElettronicaHeader", "")
        .is_none()
    {
        c.add(
            "FPA-HDR",
            EInvoicingSeverity::Error,
            "/FatturaElettronica",
            "Missing FatturaElettronicaHeader.",
        );
    }
    let Some(body) = root.first_child_element("FatturaElettronicaBody", "") else {
        c.add(
            "FPA-BODY",
            EInvoicingSeverity::Error,
            "/FatturaElettronica",
            "Missing FatturaElettronicaBody.",
        );
        return EInvoicingValidationResult::build(
            EInvoicingProfile::FatturaPa122,
            c.findings,
            c.truncated,
        );
    };
    let mut currency = None;
    let mut total_doc = None;
    if let Some(dg) = body.first_child_element("DatiGenerali", "")
        && let Some(dgd) = dg.first_child_element("DatiGeneraliDocumento", "")
    {
        currency = dgd
            .first_child_element("Divisa", "")
            .map(|e| e.inner_text().as_str().trim().to_owned());
        total_doc = dgd
            .first_child_element("ImportoTotaleDocumento", "")
            .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
    }
    let mut line_count = 0usize;
    let mut tax_count = 0usize;
    let mut taxable_sum = EInvoicingDecimal::ZERO;
    let mut tax_sum = EInvoicingDecimal::ZERO;
    if let Some(dbs) = body.first_child_element("DatiBeniServizi", "") {
        for ch in dbs.child_elements() {
            if ch.local_name() == "DettaglioLinee" {
                line_count = line_count.saturating_add(1);
            } else if ch.local_name() == "DatiRiepilogo" {
                tax_count = tax_count.saturating_add(1);
                let rate = ch
                    .first_child_element("AliquotaIVA", "")
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                let taxable = ch
                    .first_child_element("ImponibileImporto", "")
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                let imposta = ch
                    .first_child_element("Imposta", "")
                    .and_then(|e| EInvoicingDecimal::parse(e.inner_text().as_str()));
                if let Some(t) = taxable
                    && let Some(s) = taxable_sum.checked_add(t)
                {
                    taxable_sum = s;
                }
                if let Some(im) = imposta
                    && let Some(s) = tax_sum.checked_add(im)
                {
                    tax_sum = s;
                }
                if let (Some(tx), Some(r), Some(im)) = (taxable, rate, imposta)
                    && let Some(expected) =
                        EInvoicingDecimal::compute_vat_round_half_to_even_2(tx, r)
                    && expected
                        .abs_diff(im)
                        .is_some_and(|diff| diff > options.decimal_tolerance)
                {
                    c.add(
                        "FPA-VAT-01",
                        EInvoicingSeverity::Error,
                        format!(
                            "/FatturaElettronicaBody/DatiBeniServizi/DatiRiepilogo[{tax_count}]"
                        ),
                        "Imposta does not match ImponibileImporto * AliquotaIVA / 100.",
                    );
                }
            }
        }
    }
    let mut res =
        EInvoicingValidationResult::build(EInvoicingProfile::FatturaPa122, c.findings, c.truncated);
    res.line_count = line_count;
    res.tax_subtotal_count = tax_count;
    res.currency_code = currency;
    res.tax_exclusive_amount = Some(taxable_sum);
    res.tax_amount = Some(tax_sum);
    res.tax_inclusive_amount = total_doc;
    res.payable_amount = total_doc;
    res
}

fn run_schematron(
    schema_res: Result<std::sync::Arc<corexml_schematron::SchematronSchema>, String>,
    doc: &XmlDocument,
    options: &EInvoicingValidationOptions,
    c: &mut Collector,
) {
    let schema = match schema_res {
        Ok(s) => s,
        Err(msg) => {
            c.add(
                "SCH-COMPILE",
                EInvoicingSeverity::Error,
                "/",
                format!("Failed to compile embedded Schematron rules: {msg}"),
            );
            return;
        }
    };
    let val_opts = SchematronValidationOptions {
        max_findings: options.max_findings,
        ..SchematronValidationOptions::default()
    };
    let report = match schema.validate_document(doc, &val_opts) {
        Ok(r) => r,
        Err(e) => {
            c.add(
                "SCH-EVAL",
                EInvoicingSeverity::Error,
                "/",
                format!("Failed to evaluate Schematron rules: {e}"),
            );
            return;
        }
    };
    for f in report.findings {
        let sev = match f.severity {
            SchematronSeverity::Error => EInvoicingSeverity::Error,
            SchematronSeverity::Warning => EInvoicingSeverity::Warning,
            SchematronSeverity::Information => EInvoicingSeverity::Information,
        };
        let rule_id = f
            .assertion_id
            .or(f.rule_id)
            .unwrap_or_else(|| "SCH".to_owned());
        c.add(rule_id, sev, f.location, f.message);
    }
}
