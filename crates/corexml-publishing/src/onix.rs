//! Streaming ONIX 3.0 / 3.1 XML feed reader (reference tags & core short tags) with EDItEUR
//! Codelist 196 (EAA / accessibility) evaluation.

use std::io::Read;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{PublishingError, PublishingFailureKind};

const KNOWN_LIST196: &[&str] = &[
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15",
    "16", "17", "18", "19", "20", "21", "22", "24", "25", "26", "29", "30", "31", "32", "34", "36",
    "37", "38", "39", "40", "51", "52", "75", "76", "77", "80", "81", "82", "84", "85", "86", "90",
    "91", "92", "93", "94", "95", "96", "97", "98", "99",
];

const CONFORMANCE_LIST196: &[&str] = &[
    "01", "02", "03", "04", "05", "06", "07", "08", "75", "76", "77", "80", "81", "82",
];

const CERTIFIER_LIST196: &[&str] = &["93", "94", "95", "96", "97", "98", "99"];

/// Options controlling [`OnixFeedReader`] quotas and Codelist 196 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixFeedReaderOptions {
    /// Maximum UTF-8 feed bytes accepted (default 64 MiB).
    pub max_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum `<Product>` records permitted (`0` = unlimited).
    pub max_products: u64,
    /// Maximum text bytes retained per field (default 4,096).
    pub max_field_length: usize,
    /// Maximum identifiers or features retained per `<Product>` (default 128).
    pub max_items_per_product: usize,
    /// Evaluate EDItEUR Codelist 196 EAA baseline accessibility checks per product.
    pub validate_accessibility_list196: bool,
}

impl Default for OnixFeedReaderOptions {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_products: 0,
            max_field_length: 4_096,
            max_items_per_product: 128,
            validate_accessibility_list196: true,
        }
    }
}

/// Parsed ONIX 3.0/3.1 `<Header>` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OnixHeader {
    /// Sender name (`SenderName` / `x298`).
    pub sender_name: Option<String>,
    /// Contact name (`ContactName` / `x299`).
    pub contact_name: Option<String>,
    /// Email address (`EmailAddress` / `j272`).
    pub email_address: Option<String>,
    /// Sent date/time (`SentDateTime` / `x307`).
    pub sent_date_time: Option<String>,
    /// Default language of text (`DefaultLanguageOfText` / `m184`).
    pub default_language_of_text: Option<String>,
    /// Default currency code (`DefaultCurrencyCode` / `m186`).
    pub default_currency_code: Option<String>,
}

/// Single `<ProductIdentifier>` (e.g., ISBN-13 type `15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductIdentifier {
    /// Identifier type code (`ProductIDType` / `b221`).
    pub id_type: String,
    /// Identifier value (`IDValue` / `b244`).
    pub id_value: String,
}

/// Single `<ProductFormFeature>` (e.g., Codelist 196 type `09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductFormFeature {
    /// Feature type code (`ProductFormFeatureType` / `b334`).
    pub feature_type: String,
    /// Feature value (`ProductFormFeatureValue` / `b335`).
    pub feature_value: Option<String>,
    /// Feature description (`ProductFormFeatureDescription` / `b336`).
    pub feature_description: Option<String>,
}

/// Evaluated EDItEUR ONIX Codelist 196 (EAA / Accessibility) summary for a product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixAccessibilitySummary {
    /// Whether any List 196 (`09`) features were declared.
    pub has_list196_features: bool,
    /// Observed List 196 codes.
    pub list196_codes: Vec<String>,
    /// Whether an accessibility summary text (`00` with non-empty description) was present.
    pub has_accessibility_summary: bool,
    /// Whether the product is marked inaccessible (`09` with value `09`).
    pub is_marked_inaccessible: bool,
    /// Whether a conformance claim code (`01..=08`, `75..=82`) was declared.
    pub has_conformance_claim: bool,
    /// Whether certification or testing metadata (`93..=99`) was declared.
    pub has_certification_or_testing: bool,
    /// `true` when the product meets baseline EU EAA expectations.
    pub meets_eaa_baseline: bool,
    /// Human-readable accessibility issues.
    pub issues: Vec<String>,
}

/// Single parsed ONIX 3.0/3.1 `<Product>` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductRecord {
    /// Record reference (`RecordReference` / `a001`).
    pub record_reference: String,
    /// Notification type (`NotificationType` / `a002`).
    pub notification_type: Option<String>,
    /// Product composition (`ProductComposition` / `x314` / `b333`).
    pub product_composition: Option<String>,
    /// Product form (`ProductForm` / `b012`).
    pub product_form: Option<String>,
    /// Primary title text (`TitleText` / `b203`).
    pub title: Option<String>,
    /// Publishing status (`PublishingStatus` / `b394`).
    pub publishing_status: Option<String>,
    /// Parsed product identifiers.
    pub identifiers: Vec<OnixProductIdentifier>,
    /// Parsed product form features.
    pub form_features: Vec<OnixProductFormFeature>,
    /// Evaluated Codelist 196 summary when enabled.
    pub accessibility: Option<OnixAccessibilitySummary>,
}

/// Summary returned by [`OnixFeedReader::read_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixFeedSummary {
    /// Optional ONIX `release` attribute (e.g., `"3.0"` or `"3.1"`).
    pub release: Option<String>,
    /// Parsed `<Header>`, if present.
    pub header: Option<OnixHeader>,
    /// Parsed `<Product>` records.
    pub products: Vec<OnixProductRecord>,
}

/// Streaming ONIX 3.0 / 3.1 reader built on `corexml-core::Utf8XmlReader`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OnixFeedReader;

impl OnixFeedReader {
    /// Returns `true` when `code` is a known EDItEUR ONIX Codelist 196 code.
    #[must_use]
    pub fn is_known_list196_code(code: &str) -> bool {
        KNOWN_LIST196.contains(&code)
    }

    /// Parses an ONIX 3.0/3.1 UTF-8 XML feed in streaming fashion, enforcing DTD refusal,
    /// duplicate `<Header>` / single-field rejection, and bounded per-record quotas.
    pub fn read_all(
        utf8_xml: &[u8],
        options: &OnixFeedReaderOptions,
    ) -> Result<OnixFeedSummary, PublishingError> {
        let mut products = Vec::new();
        let (release, header) = Self::read_streaming(utf8_xml, options, |rec| {
            products.push(rec);
            Ok(())
        })?;
        Ok(OnixFeedSummary {
            release,
            header,
            products,
        })
    }

    /// Parses an ONIX 3.0/3.1 feed from a UTF-8 string slice.
    pub fn read_str(
        xml: &str,
        options: &OnixFeedReaderOptions,
    ) -> Result<OnixFeedSummary, PublishingError> {
        Self::read_all(xml.as_bytes(), options)
    }

    /// Reads an ONIX 3.0/3.1 feed from any [`Read`] stream bounded by `options.max_bytes`.
    pub fn read_reader<R: Read>(
        mut reader: R,
        options: &OnixFeedReaderOptions,
    ) -> Result<OnixFeedSummary, PublishingError> {
        if options.max_bytes == 0 {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidProfile,
                "OnixFeedReaderOptions max_bytes must be positive.",
                None,
            ));
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = reader.read(&mut chunk).map_err(|_| {
                PublishingError::new(
                    PublishingFailureKind::InvalidXml,
                    "Failed to read ONIX input stream.",
                    None,
                )
            })?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > options.max_bytes {
                return Err(PublishingError::new(
                    PublishingFailureKind::LimitExceeded,
                    "ONIX feed exceeds max_bytes.",
                    None,
                ));
            }
            if let Some(s) = chunk.get(..n) {
                buf.extend_from_slice(s);
            }
        }
        Self::read_all(&buf, options)
    }

    /// Streams `<Product>` records from UTF-8 ONIX XML invoking `on_product` for each record.
    pub fn read_streaming<F>(
        utf8_xml: &[u8],
        options: &OnixFeedReaderOptions,
        mut on_product: F,
    ) -> Result<(Option<String>, Option<OnixHeader>), PublishingError>
    where
        F: FnMut(OnixProductRecord) -> Result<(), PublishingError>,
    {
        if options.max_bytes == 0
            || options.max_depth == 0
            || options.max_field_length == 0
            || options.max_items_per_product == 0
        {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidProfile,
                "OnixFeedReaderOptions quotas must be positive.",
                None,
            ));
        }
        if utf8_xml.len() > options.max_bytes {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "ONIX feed exceeds max_bytes.",
                None,
            ));
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;

        let mut seen_root = false;
        let mut release: Option<String> = None;
        let mut saw_header = false;
        let mut header: Option<OnixHeader> = None;
        let mut cur_header: Option<PendingHeader> = None;
        let mut cur_product: Option<PendingProduct> = None;
        let mut cur_id: Option<PendingIdentifier> = None;
        let mut cur_feat: Option<PendingFeature> = None;
        let mut section = ProductSection::None;
        let mut in_sender = false;
        let mut in_title_detail = false;
        let mut in_title_element = false;
        let mut depth = 0usize;
        let mut skip_until_depth: Option<usize> = None;
        let mut text_buf = String::new();
        let mut product_count = 0u64;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    depth = depth.saturating_add(1);
                    if skip_until_depth.is_some() {
                        continue;
                    }
                    if !seen_root {
                        seen_root = true;
                        if local_name != "ONIXMessage" && local_name != "ONIXmessage" {
                            return Err(PublishingError::new(
                                PublishingFailureKind::InvalidXml,
                                "ONIX root element must be ONIXMessage.",
                                Some(local_name),
                            ));
                        }
                        if let Some(rel) = unprefixed_attr(&attributes, "release") {
                            if rel != "3.0" && rel != "3.1" {
                                return Err(PublishingError::new(
                                    PublishingFailureKind::InvalidProfile,
                                    format!(
                                        "Unsupported ONIX release '{rel}'. Expected '3.0' or '3.1'."
                                    ),
                                    Some(rel.to_owned()),
                                ));
                            }
                            release = Some(rel.to_owned());
                        }
                        continue;
                    }
                    text_buf = String::new();

                    if depth == 2 {
                        match local_name.as_str() {
                            "Header" | "header" => {
                                if saw_header {
                                    return Err(PublishingError::new(
                                        PublishingFailureKind::DuplicateDefinition,
                                        "ONIX feed contains duplicate <Header> elements.",
                                        Some(local_name),
                                    ));
                                }
                                saw_header = true;
                                cur_header = Some(PendingHeader::default());
                            }
                            "Product" | "product" => {
                                product_count = product_count.saturating_add(1);
                                if options.max_products > 0 && product_count > options.max_products
                                {
                                    return Err(PublishingError::new(
                                        PublishingFailureKind::LimitExceeded,
                                        "ONIX feed exceeded max_products.",
                                        None,
                                    ));
                                }
                                cur_product = Some(PendingProduct::default());
                                section = ProductSection::None;
                            }
                            _ => skip_until_depth = Some(depth),
                        }
                        continue;
                    }

                    if let Some(hdr) = &mut cur_header {
                        if depth == 3 {
                            match local_name.as_str() {
                                "Sender" | "sender" => {
                                    ensure_not_dup(&mut hdr.seen_sender, "Sender")?;
                                    in_sender = true;
                                }
                                "SentDateTime" | "x307" => {
                                    ensure_not_dup(&mut hdr.seen_sent_date_time, "SentDateTime")?;
                                }
                                "DefaultLanguageOfText" | "m184" => {
                                    ensure_not_dup(
                                        &mut hdr.seen_default_lang,
                                        "DefaultLanguageOfText",
                                    )?;
                                }
                                "DefaultCurrencyCode" | "m186" => {
                                    ensure_not_dup(
                                        &mut hdr.seen_default_ccy,
                                        "DefaultCurrencyCode",
                                    )?;
                                }
                                _ => skip_until_depth = Some(depth),
                            }
                        } else if depth == 4 && in_sender {
                            match local_name.as_str() {
                                "SenderName" | "x298" => {
                                    ensure_not_dup(&mut hdr.seen_sender_name, "SenderName")?;
                                }
                                "ContactName" | "x299" => {
                                    ensure_not_dup(&mut hdr.seen_contact_name, "ContactName")?;
                                }
                                "EmailAddress" | "j272" => {
                                    ensure_not_dup(&mut hdr.seen_email, "EmailAddress")?;
                                }
                                _ => skip_until_depth = Some(depth),
                            }
                        } else {
                            skip_until_depth = Some(depth);
                        }
                        continue;
                    }

                    if let Some(p) = &mut cur_product {
                        if depth == 3 {
                            match local_name.as_str() {
                                "RecordReference" | "a001" => {
                                    ensure_not_dup(&mut p.seen_record_ref, "RecordReference")?;
                                }
                                "NotificationType" | "a002" => {
                                    ensure_not_dup(&mut p.seen_notif_type, "NotificationType")?;
                                }
                                "ProductIdentifier" | "productidentifier" => {
                                    cur_id = Some(PendingIdentifier::default());
                                }
                                "DescriptiveDetail" | "descriptivedetail" => {
                                    ensure_not_dup(&mut p.seen_desc_detail, "DescriptiveDetail")?;
                                    section = ProductSection::DescriptiveDetail;
                                }
                                "PublishingDetail" | "publishingdetail" => {
                                    ensure_not_dup(&mut p.seen_pub_detail, "PublishingDetail")?;
                                    section = ProductSection::PublishingDetail;
                                }
                                // Short-tag direct children compatibility under <product>.
                                "ProductComposition" | "x314" | "b333" => {
                                    ensure_not_dup(&mut p.seen_composition, "ProductComposition")?;
                                }
                                "ProductForm" | "b012" => {
                                    ensure_not_dup(&mut p.seen_product_form, "ProductForm")?;
                                }
                                "TitleText" | "b203" => {}
                                "PublishingStatus" | "b394" => {
                                    ensure_not_dup(&mut p.seen_pub_status, "PublishingStatus")?;
                                }
                                _ => skip_until_depth = Some(depth),
                            }
                        } else if let Some(id_state) = &mut cur_id {
                            if depth == 4 {
                                match local_name.as_str() {
                                    "ProductIDType" | "b221" => {
                                        ensure_not_dup(&mut id_state.seen_type, "ProductIDType")?;
                                    }
                                    "IDValue" | "b244" => {
                                        ensure_not_dup(&mut id_state.seen_value, "IDValue")?;
                                    }
                                    _ => skip_until_depth = Some(depth),
                                }
                            } else {
                                skip_until_depth = Some(depth);
                            }
                        } else if section == ProductSection::DescriptiveDetail {
                            if let Some(feat_state) = &mut cur_feat {
                                if depth == 5 {
                                    match local_name.as_str() {
                                        "ProductFormFeatureType" | "b334" => {
                                            ensure_not_dup(
                                                &mut feat_state.seen_type,
                                                "ProductFormFeatureType",
                                            )?;
                                        }
                                        "ProductFormFeatureValue" | "b335" => {
                                            ensure_not_dup(
                                                &mut feat_state.seen_value,
                                                "ProductFormFeatureValue",
                                            )?;
                                        }
                                        "ProductFormFeatureDescription" | "b336" => {
                                            ensure_not_dup(
                                                &mut feat_state.seen_desc,
                                                "ProductFormFeatureDescription",
                                            )?;
                                        }
                                        _ => skip_until_depth = Some(depth),
                                    }
                                } else {
                                    skip_until_depth = Some(depth);
                                }
                            } else if depth == 4 {
                                match local_name.as_str() {
                                    "ProductComposition" | "x314" | "b333" => {
                                        ensure_not_dup(
                                            &mut p.seen_composition,
                                            "ProductComposition",
                                        )?;
                                    }
                                    "ProductForm" | "b012" => {
                                        ensure_not_dup(&mut p.seen_product_form, "ProductForm")?;
                                    }
                                    "TitleDetail" | "titledetail" => in_title_detail = true,
                                    "ProductFormFeature" | "productformfeature" => {
                                        cur_feat = Some(PendingFeature::default());
                                    }
                                    _ => skip_until_depth = Some(depth),
                                }
                            } else if depth == 5
                                && in_title_detail
                                && matches!(local_name.as_str(), "TitleElement" | "titleelement")
                            {
                                in_title_element = true;
                            } else if depth == 6
                                && in_title_element
                                && matches!(local_name.as_str(), "TitleText" | "b203")
                            {
                                // Leaf text captured below.
                            } else {
                                skip_until_depth = Some(depth);
                            }
                        } else if section == ProductSection::PublishingDetail {
                            if depth == 4
                                && matches!(local_name.as_str(), "PublishingStatus" | "b394")
                            {
                                ensure_not_dup(&mut p.seen_pub_status, "PublishingStatus")?;
                            } else {
                                skip_until_depth = Some(depth);
                            }
                        } else {
                            skip_until_depth = Some(depth);
                        }
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if skip_until_depth.is_some() {
                        continue;
                    }
                    if text_buf.len() < options.max_field_length {
                        let rem = options.max_field_length.saturating_sub(text_buf.len());
                        let s = t.as_str();
                        let take = s.len().min(rem);
                        // Ensure UTF-8 char boundary on truncation.
                        let mut end = take;
                        while end > 0 && !s.is_char_boundary(end) {
                            end = end.saturating_sub(1);
                        }
                        if let Some(slice) = s.get(..end) {
                            text_buf.push_str(slice);
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    if let Some(skip_d) = skip_until_depth {
                        if depth == skip_d {
                            skip_until_depth = None;
                        }
                        depth = depth.saturating_sub(1);
                        continue;
                    }

                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();

                    if let Some(hdr) = &mut cur_header {
                        if depth == 4 && in_sender {
                            match local_name.as_str() {
                                "SenderName" | "x298" if !val.is_empty() => {
                                    hdr.inner.sender_name = Some(val);
                                }
                                "ContactName" | "x299" if !val.is_empty() => {
                                    hdr.inner.contact_name = Some(val);
                                }
                                "EmailAddress" | "j272" if !val.is_empty() => {
                                    hdr.inner.email_address = Some(val);
                                }
                                _ => {}
                            }
                        } else if depth == 3 {
                            match local_name.as_str() {
                                "Sender" | "sender" => in_sender = false,
                                "SentDateTime" | "x307" => {
                                    if !is_valid_onix_date_or_datetime(&val) {
                                        return Err(PublishingError::new(
                                            PublishingFailureKind::InvalidProfile,
                                            format!("Invalid ONIX SentDateTime value '{val}'."),
                                            Some("Header/SentDateTime".to_owned()),
                                        ));
                                    }
                                    hdr.inner.sent_date_time = Some(val);
                                }
                                "DefaultLanguageOfText" | "m184" if !val.is_empty() => {
                                    hdr.inner.default_language_of_text = Some(val);
                                }
                                "DefaultCurrencyCode" | "m186" if !val.is_empty() => {
                                    hdr.inner.default_currency_code = Some(val);
                                }
                                _ => {}
                            }
                        } else if depth == 2 && matches!(local_name.as_str(), "Header" | "header") {
                            header = cur_header.take().map(|h| h.inner);
                        }
                        depth = depth.saturating_sub(1);
                        continue;
                    }

                    if let Some(id_state) = &mut cur_id {
                        if depth == 4 {
                            match local_name.as_str() {
                                "ProductIDType" | "b221" => id_state.id_type = Some(val),
                                "IDValue" | "b244" => id_state.id_value = Some(val),
                                _ => {}
                            }
                        } else if depth == 3
                            && matches!(
                                local_name.as_str(),
                                "ProductIdentifier" | "productidentifier"
                            )
                            && let Some(done) = cur_id.take()
                        {
                            let id_type = done
                                .id_type
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    PublishingError::new(
                                        PublishingFailureKind::InvalidProfile,
                                        "ONIX <ProductIdentifier> is missing non-empty <ProductIDType>.",
                                        None,
                                    )
                                })?;
                            let id_value =
                                done.id_value.filter(|s| !s.is_empty()).ok_or_else(|| {
                                    PublishingError::new(
                                        PublishingFailureKind::InvalidProfile,
                                        "ONIX <ProductIdentifier> is missing non-empty <IDValue>.",
                                        None,
                                    )
                                })?;
                            if let Some(p) = &mut cur_product
                                && p.identifiers.len() < options.max_items_per_product
                            {
                                p.identifiers
                                    .push(OnixProductIdentifier { id_type, id_value });
                            }
                        }
                        depth = depth.saturating_sub(1);
                        continue;
                    }

                    if let Some(feat_state) = &mut cur_feat {
                        if depth == 5 {
                            match local_name.as_str() {
                                "ProductFormFeatureType" | "b334" => {
                                    feat_state.feature_type = Some(val);
                                }
                                "ProductFormFeatureValue" | "b335" if !val.is_empty() => {
                                    feat_state.feature_value = Some(val);
                                }
                                "ProductFormFeatureDescription" | "b336" if !val.is_empty() => {
                                    feat_state.feature_description = Some(val);
                                }
                                _ => {}
                            }
                        } else if depth == 4
                            && matches!(
                                local_name.as_str(),
                                "ProductFormFeature" | "productformfeature"
                            )
                            && let Some(done) = cur_feat.take()
                        {
                            let feature_type = done
                                .feature_type
                                .filter(|s| !s.is_empty())
                                .ok_or_else(|| {
                                    PublishingError::new(
                                        PublishingFailureKind::InvalidProfile,
                                        "ONIX <ProductFormFeature> is missing non-empty <ProductFormFeatureType>.",
                                        None,
                                    )
                                })?;
                            if let Some(p) = &mut cur_product
                                && p.form_features.len() < options.max_items_per_product
                            {
                                p.form_features.push(OnixProductFormFeature {
                                    feature_type,
                                    feature_value: done.feature_value,
                                    feature_description: done.feature_description,
                                });
                            }
                        }
                        depth = depth.saturating_sub(1);
                        continue;
                    }

                    if let Some(p) = &mut cur_product {
                        if depth == 6
                            && in_title_element
                            && matches!(local_name.as_str(), "TitleText" | "b203")
                            && p.title.is_none()
                            && !val.is_empty()
                        {
                            p.title = Some(val);
                        } else if depth == 5
                            && in_title_detail
                            && matches!(local_name.as_str(), "TitleElement" | "titleelement")
                        {
                            in_title_element = false;
                        } else if depth == 4 {
                            match (section, local_name.as_str()) {
                                (
                                    ProductSection::DescriptiveDetail,
                                    "ProductComposition" | "x314" | "b333",
                                ) if !val.is_empty() => p.product_composition = Some(val),
                                (ProductSection::DescriptiveDetail, "ProductForm" | "b012")
                                    if !val.is_empty() =>
                                {
                                    p.product_form = Some(val);
                                }
                                (
                                    ProductSection::DescriptiveDetail,
                                    "TitleDetail" | "titledetail",
                                ) => in_title_detail = false,
                                (ProductSection::PublishingDetail, "PublishingStatus" | "b394")
                                    if !val.is_empty() =>
                                {
                                    p.publishing_status = Some(val)
                                }
                                _ => {}
                            }
                        } else if depth == 3 {
                            match local_name.as_str() {
                                "RecordReference" | "a001" => p.record_reference = val,
                                "NotificationType" | "a002" if !val.is_empty() => {
                                    p.notification_type = Some(val);
                                }
                                "DescriptiveDetail" | "descriptivedetail" | "PublishingDetail"
                                | "publishingdetail" => {
                                    section = ProductSection::None;
                                }
                                "ProductComposition" | "x314" | "b333" if !val.is_empty() => {
                                    p.product_composition = Some(val);
                                }
                                "ProductForm" | "b012" if !val.is_empty() => {
                                    p.product_form = Some(val);
                                }
                                "TitleText" | "b203" if p.title.is_none() && !val.is_empty() => {
                                    p.title = Some(val);
                                }
                                "PublishingStatus" | "b394" if !val.is_empty() => {
                                    p.publishing_status = Some(val);
                                }
                                _ => {}
                            }
                        } else if depth == 2
                            && matches!(local_name.as_str(), "Product" | "product")
                            && let Some(done) = cur_product.take()
                        {
                            if !done.seen_record_ref || done.record_reference.trim().is_empty() {
                                return Err(PublishingError::new(
                                    PublishingFailureKind::InvalidProfile,
                                    "ONIX <Product> is missing a non-empty <RecordReference>.",
                                    None,
                                ));
                            }
                            let accessibility = options
                                .validate_accessibility_list196
                                .then(|| evaluate_list196(&done.form_features));
                            on_product(OnixProductRecord {
                                record_reference: done.record_reference,
                                notification_type: done.notification_type,
                                product_composition: done.product_composition,
                                product_form: done.product_form,
                                title: done.title,
                                publishing_status: done.publishing_status,
                                identifiers: done.identifiers,
                                form_features: done.form_features,
                                accessibility,
                            })?;
                            section = ProductSection::None;
                        }
                    }

                    depth = depth.saturating_sub(1);
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }

        if !seen_root {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidXml,
                "ONIX feed is empty.",
                None,
            ));
        }
        Ok((release, header))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProductSection {
    None,
    DescriptiveDetail,
    PublishingDetail,
}

#[derive(Default)]
struct PendingHeader {
    inner: OnixHeader,
    seen_sender: bool,
    seen_sender_name: bool,
    seen_contact_name: bool,
    seen_email: bool,
    seen_sent_date_time: bool,
    seen_default_lang: bool,
    seen_default_ccy: bool,
}

#[derive(Default)]
struct PendingIdentifier {
    id_type: Option<String>,
    id_value: Option<String>,
    seen_type: bool,
    seen_value: bool,
}

#[derive(Default)]
struct PendingFeature {
    feature_type: Option<String>,
    feature_value: Option<String>,
    feature_description: Option<String>,
    seen_type: bool,
    seen_value: bool,
    seen_desc: bool,
}

#[derive(Default)]
struct PendingProduct {
    record_reference: String,
    notification_type: Option<String>,
    product_composition: Option<String>,
    product_form: Option<String>,
    title: Option<String>,
    publishing_status: Option<String>,
    identifiers: Vec<OnixProductIdentifier>,
    form_features: Vec<OnixProductFormFeature>,
    seen_record_ref: bool,
    seen_notif_type: bool,
    seen_desc_detail: bool,
    seen_pub_detail: bool,
    seen_composition: bool,
    seen_product_form: bool,
    seen_pub_status: bool,
}

fn ensure_not_dup(seen: &mut bool, name: &str) -> Result<(), PublishingError> {
    if *seen {
        return Err(PublishingError::new(
            PublishingFailureKind::DuplicateDefinition,
            format!("Duplicate ONIX <{name}> element is prohibited."),
            Some(name.to_owned()),
        ));
    }
    *seen = true;
    Ok(())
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

fn parse_u32_slice(s: &str, range: std::ops::Range<usize>) -> Option<u32> {
    let sub = s.get(range)?;
    if !sub.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    sub.parse().ok()
}

fn is_valid_onix_date_or_datetime(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 8 {
        return false;
    }
    if bytes.len() >= 10 && bytes.get(4) == Some(&b'-') && bytes.get(7) == Some(&b'-') {
        let Some(year) = parse_u32_slice(value, 0..4) else {
            return false;
        };
        let Some(month) = parse_u32_slice(value, 5..7) else {
            return false;
        };
        let Some(day) = parse_u32_slice(value, 8..10) else {
            return false;
        };
        if year < 1 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
            return false;
        }
        if bytes.len() == 10 {
            return true;
        }
        if bytes.len() < 16 || bytes.get(10) != Some(&b'T') || bytes.get(13) != Some(&b':') {
            return false;
        }
        let Some(hour) = parse_u32_slice(value, 11..13) else {
            return false;
        };
        let Some(min) = parse_u32_slice(value, 14..16) else {
            return false;
        };
        if hour > 23 || min > 59 {
            return false;
        }
        let mut pos = 16usize;
        if bytes.get(pos) == Some(&b':') {
            let Some(sec) = parse_u32_slice(value, pos + 1..pos + 3) else {
                return false;
            };
            if sec > 59 {
                return false;
            }
            pos = pos.saturating_add(3);
        }
        if pos == bytes.len() {
            return true;
        }
        if bytes.get(pos) == Some(&b'Z') {
            return pos + 1 == bytes.len();
        }
        if matches!(bytes.get(pos), Some(b'+' | b'-'))
            && pos + 6 == bytes.len()
            && bytes.get(pos + 3) == Some(&b':')
        {
            let Some(oh) = parse_u32_slice(value, pos + 1..pos + 3) else {
                return false;
            };
            let Some(om) = parse_u32_slice(value, pos + 4..pos + 6) else {
                return false;
            };
            return oh <= 14 && om <= 59 && (oh < 14 || om == 0);
        }
        return false;
    }

    // Compact form: YYYYMMDD[Thhmm[ss][Z|+-hhmm]]
    let Some(year) = parse_u32_slice(value, 0..4) else {
        return false;
    };
    let Some(month) = parse_u32_slice(value, 4..6) else {
        return false;
    };
    let Some(day) = parse_u32_slice(value, 6..8) else {
        return false;
    };
    if year < 1 || !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return false;
    }
    if bytes.len() == 8 {
        return true;
    }
    if bytes.len() < 13 || bytes.get(8) != Some(&b'T') {
        return false;
    }
    let Some(hour) = parse_u32_slice(value, 9..11) else {
        return false;
    };
    let Some(min) = parse_u32_slice(value, 11..13) else {
        return false;
    };
    if hour > 23 || min > 59 {
        return false;
    }
    let mut pos = 13usize;
    if bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        let Some(sec) = parse_u32_slice(value, pos..pos + 2) else {
            return false;
        };
        if sec > 59 {
            return false;
        }
        pos = pos.saturating_add(2);
    }
    if pos == bytes.len() {
        return true;
    }
    if bytes.get(pos) == Some(&b'Z') {
        return pos + 1 == bytes.len();
    }
    if matches!(bytes.get(pos), Some(b'+' | b'-')) && pos + 5 == bytes.len() {
        let Some(oh) = parse_u32_slice(value, pos + 1..pos + 3) else {
            return false;
        };
        let Some(om) = parse_u32_slice(value, pos + 3..pos + 5) else {
            return false;
        };
        return oh <= 14 && om <= 59 && (oh < 14 || om == 0);
    }
    false
}

fn evaluate_list196(features: &[OnixProductFormFeature]) -> OnixAccessibilitySummary {
    let mut codes = Vec::new();
    let mut has_summary = false;
    let mut marked_inaccessible = false;
    let mut has_conformance = false;
    let mut has_cert = false;
    let mut has_unknown = false;
    let mut issues = Vec::new();

    for feat in features {
        if feat.feature_type != "09" {
            continue;
        }
        let code = feat.feature_value.as_deref().unwrap_or("");
        codes.push(code.to_owned());
        if !KNOWN_LIST196.contains(&code) {
            has_unknown = true;
            issues.push(format!("Unknown EDItEUR Codelist 196 code '{code}'."));
        }
        if code == "00"
            && feat
                .feature_description
                .as_deref()
                .is_some_and(|d| !d.trim().is_empty())
        {
            has_summary = true;
        } else if code == "09" {
            marked_inaccessible = true;
        } else if CONFORMANCE_LIST196.contains(&code) {
            has_conformance = true;
        } else if CERTIFIER_LIST196.contains(&code) {
            has_cert = true;
        }
    }

    let has_list196 = !codes.is_empty();
    if !has_list196 {
        issues.push("Missing ONIX Codelist 196 accessibility metadata.".to_owned());
    } else if marked_inaccessible {
        issues.push("Product is marked inaccessible (Codelist 196 code '09').".to_owned());
    } else if !has_conformance {
        issues.push("Missing Codelist 196 conformance claim.".to_owned());
    }

    let meets = has_list196 && !marked_inaccessible && has_conformance && !has_unknown;
    OnixAccessibilitySummary {
        has_list196_features: has_list196,
        list196_codes: codes,
        has_accessibility_summary: has_summary,
        is_marked_inaccessible: marked_inaccessible,
        has_conformance_claim: has_conformance,
        has_certification_or_testing: has_cert,
        meets_eaa_baseline: meets,
        issues,
    }
}

fn unprefixed_attr<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str())
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> PublishingError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => PublishingFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            PublishingFailureKind::LimitExceeded
        }
        _ => PublishingFailureKind::InvalidXml,
    };
    PublishingError::new(kind, err.to_string(), None)
}
