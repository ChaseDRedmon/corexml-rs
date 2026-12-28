//! Zero-`unsafe` EN 16931, Peppol BIS Billing 3.0, XRechnung 3.0/3.0.2, Factur-X CII D22B, and
//! FatturaPA v1.2.2 e-invoicing validator backed by `corexml-schematron`, `corexml-xpath2`,
//! `corexml-xades`, and `corexml-asic` ported from `CoreXml.EInvoicing`.

#![forbid(unsafe_code)]

pub mod decimal;
pub mod error;
pub mod schematron;
pub mod validators;

pub use decimal::{EInvoicingDecimal, is_valid_currency_code, is_valid_iso_date};
pub use error::{
    CII_QDT_NS, CII_RAM_NS, CII_RSM_NS, CII_UDT_NS, EInvoicingFinding, EInvoicingProfile,
    EInvoicingSeverity, EInvoicingValidationOptions, EInvoicingValidationResult,
    EN16931_CUSTOMIZATION_ID, FACTURX_EN16931_GUIDELINE_ID, FATTURAPA_12_NS,
    PEPPOL_BIS3_CUSTOMIZATION_ID, PEPPOL_BIS3_PROFILE_ID, UBL_CAC_NS, UBL_CBC_NS,
    UBL_CREDIT_NOTE_NS, UBL_INVOICE_NS, XRECHNUNG_30_CUSTOMIZATION_ID,
    XRECHNUNG_302_CUSTOMIZATION_ID,
};
pub use validators::{
    En16931Validator, FacturXValidator, FatturaPaValidator, PeppolBis3Validator, XRechnungValidator,
};
