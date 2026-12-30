//! M25 depth, negative, and arithmetic/quota tests for `corexml-einvoicing`.

use corexml_einvoicing::{
    EInvoicingValidationOptions, En16931Validator, FacturXValidator, FatturaPaValidator,
    PeppolBis3Validator, XRechnungValidator,
};

#[test]
fn rejects_cii_and_fatturapa_arithmetic_mismatches_and_missing_xrechnung_fields() {
    let opts = EInvoicingValidationOptions::default();

    // CII GrandTotalAmount mismatch (200 + 38 != 999).
    let bad_cii = br#"<rsm:CrossIndustryInvoice
        xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
        xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100">
      <rsm:ExchangedDocumentContext>
        <ram:GuidelineSpecifiedDocumentContextParameter><ram:ID>urn:cen.eu:en16931:2017</ram:ID></ram:GuidelineSpecifiedDocumentContextParameter>
      </rsm:ExchangedDocumentContext>
      <rsm:ExchangedDocument><ram:ID>C1</ram:ID><ram:TypeCode>380</ram:TypeCode></rsm:ExchangedDocument>
      <rsm:SupplyChainTradeTransaction>
        <ram:IncludedSupplyChainTradeLineItem>
          <ram:SpecifiedLineTradeSettlement><ram:SpecifiedTradeSettlementLineMonetarySummation><ram:LineTotalAmount>200.00</ram:LineTotalAmount></ram:SpecifiedTradeSettlementLineMonetarySummation></ram:SpecifiedLineTradeSettlement>
        </ram:IncludedSupplyChainTradeLineItem>
        <ram:ApplicableHeaderTradeSettlement>
          <ram:InvoiceCurrencyCode>EUR</ram:InvoiceCurrencyCode>
          <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
            <ram:LineTotalAmount>200.00</ram:LineTotalAmount>
            <ram:TaxBasisTotalAmount>200.00</ram:TaxBasisTotalAmount>
            <ram:TaxTotalAmount>38.00</ram:TaxTotalAmount>
            <ram:GrandTotalAmount>999.00</ram:GrandTotalAmount>
            <ram:DuePayableAmount>999.00</ram:DuePayableAmount>
          </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        </ram:ApplicableHeaderTradeSettlement>
      </rsm:SupplyChainTradeTransaction>
    </rsm:CrossIndustryInvoice>"#;
    let cii_res = FacturXValidator::validate(bad_cii, &opts);
    assert!(!cii_res.is_valid);

    // FatturaPA with DTD and with wrong root rejected.
    assert!(!FatturaPaValidator::validate(b"<!DOCTYPE x><x/>", &opts).is_valid);
    assert!(!FatturaPaValidator::validate(b"<NotFattura/>", &opts).is_valid);

    // XRechnung without BuyerReference (Leitweg-ID) fails validation.
    let no_buyer_ref = br#"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
        xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
        xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
      <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0.2</cbc:CustomizationID>
      <cbc:ID>XR-NO-REF</cbc:ID>
      <cbc:IssueDate>2026-05-01</cbc:IssueDate>
      <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
      <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
    </Invoice>"#;
    assert!(!XRechnungValidator::validate(no_buyer_ref, true, &opts).is_valid);
    assert!(!PeppolBis3Validator::validate(no_buyer_ref, &opts).is_valid);

    // Tight document byte quota fails closed.
    let tight = EInvoicingValidationOptions {
        max_input_bytes: 16,
        ..EInvoicingValidationOptions::default()
    };
    assert!(!En16931Validator::validate(no_buyer_ref, &tight).is_valid);
}
