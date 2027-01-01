#![forbid(unsafe_code)]

use std::error::Error;

use corexml_core::{
    Utf8TokenReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlToken,
};
use corexml_dom::{XmlDocument, XmlDocumentNode, XmlDocumentOptions};
use corexml_serialization::{
    XmlDeserialize, XmlSerialize, XmlSerializerOptions, from_xml_bytes, to_xml_bytes,
};

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Order", namespace = "urn:orders")]
struct Order {
    #[xml(attr, rename = "id")]
    id: u32,
    #[xml(rename = "Product", namespace = "urn:orders")]
    product: String,
    #[xml(rename = "Quantity", namespace = "urn:orders")]
    quantity: u32,
}

fn main() -> Result<(), Box<dyn Error>> {
    // 1. Tier-1 zero-reflection derive round-trip
    let order = Order {
        id: 42,
        product: "Tea & Coffee".to_owned(),
        quantity: 3,
    };
    let opts = XmlSerializerOptions::default();
    let wire = to_xml_bytes(&order, &opts)?;
    let decoded: Order = from_xml_bytes(wire.as_slice(), &opts)?;
    assert_eq!(decoded, order);
    println!(
        "[basic-derive] Tier-1 XML: {}",
        std::str::from_utf8(wire.as_slice())?
    );

    // 2. Breakout-safe Utf8XmlWriter + zero-copy Utf8TokenReader
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    writer.write_start_element_ns(None, "Audit", Some("urn:audit"))?;
    writer.write_attribute("status", "ok")?;
    writer.write_text("Synthesized <safe> payload & verified")?;
    writer.write_end_element()?;
    let emitted = writer.finish()?;

    let mut reader = Utf8TokenReader::new(emitted.as_slice(), Utf8XmlReaderOptions::default())?;
    let mut element_count = 0usize;
    while let Some(tok) = reader.read_token()? {
        if matches!(tok, XmlToken::StartElement { .. }) {
            element_count += 1;
        }
    }
    assert_eq!(element_count, 1);

    // 3. Read-only row-arena XmlDocument + mutable XmlDocumentNode
    let dom = XmlDocument::parse(wire.as_slice(), XmlDocumentOptions::default())?;
    let product_text = dom
        .root()
        .first_child_element("Product", "urn:orders")
        .map(|e| e.inner_text().as_str().to_owned())
        .ok_or("missing Product element")?;
    assert_eq!(product_text, "Tea & Coffee");

    let mut mutable = XmlDocumentNode::parse(wire.as_slice(), XmlDocumentOptions::default())?;
    if let Some(root) = mutable.root.as_mut() {
        root.try_set_attribute(None, "processed", None, "true")?;
    }
    let updated = mutable.to_utf8_xml(Utf8XmlWriterOptions::default())?;
    println!(
        "[basic-derive] Mutable DOM: {}",
        std::str::from_utf8(updated.as_slice())?
    );
    println!("PASS corexml-basic-derive");
    Ok(())
}
