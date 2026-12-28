//! Integration tests for `corexml-einvoicing`.

use corexml_asic::{AsicDataObject, create_asic_e};
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlDigestAlgorithm, XmlDigestSigner,
    XmlPublicKey, XmlSignatureAlgorithm,
};
use corexml_einvoicing::{
    EInvoicingSeverity, EInvoicingValidationOptions, En16931Validator, FacturXValidator,
    FatturaPaValidator, PeppolBis3Validator, XRechnungValidator,
};
use corexml_xades::{XadesLevel, XadesSigningOptions, sign_xades};
use corexml_zip::XmlZipPackageLimits;
use der::Encode;
use der::asn1::ObjectIdentifier;

const VALID_UBL_EN16931: &[u8] = br#"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
    xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
    xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017</cbc:CustomizationID>
  <cbc:ID>INV-2026-001</cbc:ID>
  <cbc:IssueDate>2026-05-01</cbc:IssueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
  <cac:AccountingSupplierParty><cac:Party><cac:PartyName><cbc:Name>Seller GmbH</cbc:Name></cac:PartyName></cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party><cac:PartyName><cbc:Name>Buyer AG</cbc:Name></cac:PartyName></cac:Party></cac:AccountingCustomerParty>
  <cac:TaxTotal>
    <cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
    <cac:TaxSubtotal>
      <cbc:TaxableAmount currencyID="EUR">100.00</cbc:TaxableAmount>
      <cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
      <cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent></cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="EUR">100.00</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="EUR">119.00</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="EUR">119.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  <cac:InvoiceLine>
    <cbc:ID>1</cbc:ID>
    <cbc:InvoicedQuantity unitCode="EA">1</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
  </cac:InvoiceLine>
</Invoice>"#;

const VALID_XRECHNUNG_302: &[u8] = br##"<Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"
    xmlns:cac="urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2"
    xmlns:cbc="urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2">
  <cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:xeinkauf.de:kosit:xrechnung_3.0.2</cbc:CustomizationID>
  <cbc:ProfileID>urn:fdc:peppol.eu:2017:poacc:billing:01:1.0</cbc:ProfileID>
  <cbc:ID>XR-001</cbc:ID>
  <cbc:IssueDate>2026-05-01</cbc:IssueDate>
  <cbc:InvoiceTypeCode>380</cbc:InvoiceTypeCode>
  <cbc:DocumentCurrencyCode>EUR</cbc:DocumentCurrencyCode>
  <cbc:BuyerReference>991-12345-67</cbc:BuyerReference>
  <cac:AccountingSupplierParty><cac:Party>
    <cbc:EndpointID schemeID="EM">s@example.invalid</cbc:EndpointID>
    <cac:PartyName><cbc:Name>Seller GmbH</cbc:Name></cac:PartyName>
    <cac:Contact><cbc:Name>Jane Doe</cbc:Name><cbc:Telephone>+49-30-5550100</cbc:Telephone><cbc:ElectronicMail>jane@example.invalid</cbc:ElectronicMail></cac:Contact>
  </cac:Party></cac:AccountingSupplierParty>
  <cac:AccountingCustomerParty><cac:Party>
    <cbc:EndpointID schemeID="EM">b@example.invalid</cbc:EndpointID>
    <cac:PartyName><cbc:Name>Buyer AG</cbc:Name></cac:PartyName>
  </cac:Party></cac:AccountingCustomerParty>
  <cac:PaymentMeans><cbc:PaymentMeansCode>58</cbc:PaymentMeansCode></cac:PaymentMeans>
  <cac:TaxTotal>
    <cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
    <cac:TaxSubtotal>
      <cbc:TaxableAmount currencyID="EUR">100.00</cbc:TaxableAmount>
      <cbc:TaxAmount currencyID="EUR">19.00</cbc:TaxAmount>
      <cac:TaxCategory><cbc:ID>S</cbc:ID><cbc:Percent>19</cbc:Percent></cac:TaxCategory>
    </cac:TaxSubtotal>
  </cac:TaxTotal>
  <cac:LegalMonetaryTotal>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
    <cbc:TaxExclusiveAmount currencyID="EUR">100.00</cbc:TaxExclusiveAmount>
    <cbc:TaxInclusiveAmount currencyID="EUR">119.00</cbc:TaxInclusiveAmount>
    <cbc:PayableAmount currencyID="EUR">119.00</cbc:PayableAmount>
  </cac:LegalMonetaryTotal>
  <cac:InvoiceLine>
    <cbc:ID>1</cbc:ID>
    <cbc:InvoicedQuantity unitCode="EA">1</cbc:InvoicedQuantity>
    <cbc:LineExtensionAmount currencyID="EUR">100.00</cbc:LineExtensionAmount>
  </cac:InvoiceLine>
</Invoice>"##;

const VALID_CII_D22B: &[u8] = br#"<rsm:CrossIndustryInvoice
    xmlns:rsm="urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100"
    xmlns:ram="urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100"
    xmlns:udt="urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100">
  <rsm:ExchangedDocumentContext>
    <ram:GuidelineSpecifiedDocumentContextParameter><ram:ID>urn:cen.eu:en16931:2017</ram:ID></ram:GuidelineSpecifiedDocumentContextParameter>
  </rsm:ExchangedDocumentContext>
  <rsm:ExchangedDocument>
    <ram:ID>CII-001</ram:ID>
    <ram:TypeCode>380</ram:TypeCode>
  </rsm:ExchangedDocument>
  <rsm:SupplyChainTradeTransaction>
    <ram:IncludedSupplyChainTradeLineItem>
      <ram:SpecifiedLineTradeSettlement>
        <ram:SpecifiedTradeSettlementLineMonetarySummation>
          <ram:LineTotalAmount>200.00</ram:LineTotalAmount>
        </ram:SpecifiedTradeSettlementLineMonetarySummation>
      </ram:SpecifiedLineTradeSettlement>
    </ram:IncludedSupplyChainTradeLineItem>
    <ram:ApplicableHeaderTradeSettlement>
      <ram:InvoiceCurrencyCode>EUR</ram:InvoiceCurrencyCode>
      <ram:ApplicableTradeTax><ram:RateApplicablePercent>19</ram:RateApplicablePercent></ram:ApplicableTradeTax>
      <ram:SpecifiedTradeSettlementHeaderMonetarySummation>
        <ram:LineTotalAmount>200.00</ram:LineTotalAmount>
        <ram:TaxBasisTotalAmount>200.00</ram:TaxBasisTotalAmount>
        <ram:TaxTotalAmount>38.00</ram:TaxTotalAmount>
        <ram:GrandTotalAmount>238.00</ram:GrandTotalAmount>
        <ram:DuePayableAmount>238.00</ram:DuePayableAmount>
      </ram:SpecifiedTradeSettlementHeaderMonetarySummation>
    </ram:ApplicableHeaderTradeSettlement>
  </rsm:SupplyChainTradeTransaction>
</rsm:CrossIndustryInvoice>"#;

const VALID_FATTURAPA: &[u8] = br#"<p:FatturaElettronica xmlns:p="http://ivaservizi.agenziaentrate.gov.it/docs/xsd/fatture/v1.2" versione="FPR12">
  <FatturaElettronicaHeader/>
  <FatturaElettronicaBody>
    <DatiGenerali><DatiGeneraliDocumento><Divisa>EUR</Divisa><ImportoTotaleDocumento>122.00</ImportoTotaleDocumento></DatiGeneraliDocumento></DatiGenerali>
    <DatiBeniServizi>
      <DettaglioLinee><NumeroLinea>1</NumeroLinea></DettaglioLinee>
      <DatiRiepilogo><AliquotaIVA>22.00</AliquotaIVA><ImponibileImporto>100.00</ImponibileImporto><Imposta>22.00</Imposta></DatiRiepilogo>
    </DatiBeniServizi>
  </FatturaElettronicaBody>
</p:FatturaElettronica>"#;

fn self_signed_ec_cert_der(signer: &AwsLcEcdsaSigner) -> Vec<u8> {
    let der_tlv = |tag: u8, body: &[u8]| {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    };
    let seq = |parts: &[Vec<u8>]| {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        der_tlv(0x30, &b)
    };
    let oid = |s: &str| {
        ObjectIdentifier::new(s)
            .ok()
            .and_then(|o| o.to_der().ok())
            .unwrap_or_default()
    };
    let XmlPublicKey::Ecdsa {
        uncompressed_point, ..
    } = signer.public_key()
    else {
        return Vec::new();
    };
    let mut pk_bs = vec![0u8];
    pk_bs.extend_from_slice(&uncompressed_point);
    let spki = seq(&[
        seq(&[oid("1.2.840.10045.2.1"), oid("1.3.132.0.34")]),
        der_tlv(0x03, &pk_bs),
    ]);
    let name = seq(&[der_tlv(
        0x31,
        &seq(&[oid("2.5.4.3"), der_tlv(0x0C, b"EInvoicing Test Signer")]),
    )]);
    let validity = seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"350101000000Z"),
    ]);
    let sig_alg = seq(&[oid("1.2.840.10045.4.3.3")]);
    let tbs = seq(&[
        der_tlv(0xA0, &der_tlv(0x02, &[2])),
        der_tlv(0x02, &[1]),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
    ]);
    let dig = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA384, &tbs);
    let sig_bytes = signer
        .sign_signed_info(corexml_crypto::XmlSigningInput {
            algorithm: XmlSignatureAlgorithm::EcdsaP384Sha384,
            canonical_signed_info: &tbs,
            digest: dig.as_ref(),
        })
        .ok();
    let raw = sig_bytes.as_deref().unwrap_or(&[]);
    let half = raw.len() / 2;
    let der_int = |bytes: &[u8]| {
        let trimmed = bytes
            .iter()
            .position(|&b| b != 0)
            .and_then(|i| bytes.get(i..))
            .unwrap_or(&[0]);
        let mut body = Vec::with_capacity(trimmed.len().saturating_add(1));
        if trimmed.first().is_some_and(|&b| b & 0x80 != 0) {
            body.push(0);
        }
        body.extend_from_slice(trimmed);
        der_tlv(0x02, &body)
    };
    let sig_der = seq(&[
        der_int(raw.get(..half).unwrap_or(&[])),
        der_int(raw.get(half..).unwrap_or(&[])),
    ]);
    let mut sig_bs = vec![0u8];
    sig_bs.extend_from_slice(&sig_der);
    seq(&[tbs, sig_alg, der_tlv(0x03, &sig_bs)])
}

#[test]
fn validates_en16931_peppol_xrechnung_facturx_and_fatturapa() {
    let opts = EInvoicingValidationOptions::default();

    let en = En16931Validator::validate(VALID_UBL_EN16931, &opts);
    assert!(en.is_valid, "{:?}", en.findings);
    assert_eq!(en.line_count, 1);
    assert_eq!(en.tax_subtotal_count, 1);

    let xr = XRechnungValidator::validate(VALID_XRECHNUNG_302, true, &opts);
    assert!(xr.is_valid, "{:?}", xr.findings);

    let peppol_xml = std::str::from_utf8(VALID_XRECHNUNG_302)
        .unwrap_or("")
        .replace(
            "urn:xeinkauf.de:kosit:xrechnung_3.0.2",
            "urn:fdc:peppol.eu:2017:poacc:billing:3.0",
        );
    let pep = PeppolBis3Validator::validate(peppol_xml.as_bytes(), &opts);
    assert!(pep.is_valid, "{:?}", pep.findings);

    let fx = FacturXValidator::validate(VALID_CII_D22B, &opts);
    assert!(fx.is_valid, "{:?}", fx.findings);

    let fpa = FatturaPaValidator::validate(VALID_FATTURAPA, &opts);
    assert!(fpa.is_valid, "{:?}", fpa.findings);

    // Reject arithmetic mismatch (BR-CO-15) and DTD.
    let bad_total = std::str::from_utf8(VALID_UBL_EN16931)
        .unwrap_or("")
        .replace("119.00", "999.00");
    let bad = En16931Validator::validate(bad_total.as_bytes(), &opts);
    assert!(!bad.is_valid);
    assert!(bad.findings.iter().any(|f| f.rule_id == "BR-CO-15"));

    let dtd = En16931Validator::validate(b"<!DOCTYPE Invoice><Invoice/>", &opts);
    assert!(!dtd.is_valid);
    assert!(
        dtd.findings
            .iter()
            .any(|f| f.rule_id == "XML-DTD-PROHIBITED" && f.severity == EInvoicingSeverity::Error)
    );
}

#[test]
fn validates_xades_signed_invoice_and_asic_e_container() {
    let signer_res = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None);
    assert!(signer_res.is_ok());
    let Ok(signer) = signer_res else { return };
    let cert_der = self_signed_ec_cert_der(&signer);
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key().clone()]);

    let sign_opts = XadesSigningOptions {
        level: XadesLevel::BaselineB,
        digest_algorithm: XmlDigestAlgorithm::Sha384,
        ..XadesSigningOptions::default()
    };
    let signed = sign_xades(VALID_UBL_EN16931, &signer, &cert_der, &sign_opts);
    assert!(signed.is_ok(), "{signed:?}");
    let Ok(signed) = signed else { return };

    let inv_opts = EInvoicingValidationOptions::default();
    let x_res = En16931Validator::validate_signed_xml(signed.as_slice(), &trust, &inv_opts);
    assert!(x_res.is_valid, "{:?}", x_res.findings);
    assert!(x_res.xades_result.is_some());

    let asic = create_asic_e(
        &[AsicDataObject {
            entry_path: "invoice.xml".to_owned(),
            media_type: "application/xml".to_owned(),
            content: VALID_UBL_EN16931.to_vec(),
        }],
        &signer,
        &cert_der,
        &sign_opts,
        XmlZipPackageLimits::default(),
    );
    assert!(asic.is_ok(), "{asic:?}");
    let Ok(asic) = asic else { return };

    let a_res = En16931Validator::validate_asic_container(asic.as_slice(), &trust, &inv_opts);
    assert!(a_res.is_valid, "{:?}", a_res.findings);
    assert!(a_res.asic_result.is_some());
}
