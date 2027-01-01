use std::hint::black_box;
use std::time::Instant;

use corexml_core::parse_xsd_datetime;
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_serialization::{
    XmlDeserialize, XmlSerializerOptions, XmlSerialize, XsdDateTime, from_xml_bytes,
    serde_from_xml_bytes, serde_to_xml_bytes, to_xml_bytes,
};
use serde::{Deserialize, Serialize};

const WARMUP_BATCHES: usize = 10;
const TIMED_BATCHES: usize = 25;

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize, Serialize, Deserialize)]
#[xml(root = "Flat")]
struct Flat {
    #[xml(rename = "Id")]
    #[serde(rename = "Id")]
    id: i32,
    #[xml(rename = "Name")]
    #[serde(rename = "Name")]
    name: String,
    #[xml(rename = "Active")]
    #[serde(rename = "Active")]
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize, Serialize, Deserialize)]
#[xml(root = "AttrItem")]
struct AttrItem {
    #[xml(attr, rename = "Id")]
    #[serde(rename = "@Id")]
    id: String,
    #[xml(attr, rename = "Count")]
    #[serde(rename = "@Count")]
    count: i32,
    #[xml(rename = "Name")]
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Debug, Clone, PartialEq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Item")]
struct Item {
    #[xml(rename = "Sku")]
    sku: i32,
    #[xml(rename = "Price")]
    price: f64,
    #[xml(rename = "Code")]
    code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Address")]
struct Address {
    #[xml(rename = "Street")]
    street: String,
    #[xml(rename = "City")]
    city: String,
    #[xml(rename = "Zip")]
    zip: String,
}

#[derive(Debug, Clone, PartialEq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Order")]
struct Order {
    #[xml(rename = "Id")]
    id: i32,
    #[xml(rename = "Name")]
    name: String,
    #[xml(rename = "Total")]
    total: String,
    #[xml(rename = "Weight")]
    weight: f64,
    #[xml(rename = "Active")]
    active: bool,
    #[xml(rename = "CreatedAt")]
    created_at: XsdDateTime,
    #[xml(rename = "Tags", item = "Item")]
    tags: Vec<String>,
    #[xml(rename = "Items", item = "Item")]
    items: Vec<Item>,
    #[xml(rename = "Address")]
    address: Address,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SerdeTags {
    #[serde(rename = "Item")]
    items: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SerdeItem {
    #[serde(rename = "Sku")]
    sku: i32,
    #[serde(rename = "Price")]
    price: f64,
    #[serde(rename = "Code")]
    code: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SerdeItems {
    #[serde(rename = "Item")]
    items: Vec<SerdeItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SerdeAddress {
    #[serde(rename = "Street")]
    street: String,
    #[serde(rename = "City")]
    city: String,
    #[serde(rename = "Zip")]
    zip: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct SerdeOrder {
    #[serde(rename = "Id")]
    id: i32,
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Total")]
    total: String,
    #[serde(rename = "Weight")]
    weight: f64,
    #[serde(rename = "Active")]
    active: bool,
    #[serde(rename = "CreatedAt")]
    created_at: String,
    #[serde(rename = "Tags")]
    tags: SerdeTags,
    #[serde(rename = "Items")]
    items: SerdeItems,
    #[serde(rename = "Address")]
    address: SerdeAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize, Serialize, Deserialize)]
#[xml(root = "TextPayload")]
struct TextPayload {
    #[xml(rename = "Value")]
    #[serde(rename = "Value")]
    value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "record", namespace = "urn:root")]
struct DefaultNamespaceItem {
    #[xml(rename = "Id", namespace = "urn:root")]
    id: i32,
    #[xml(rename = "Name", namespace = "urn:root")]
    name: String,
    #[xml(rename = "Active", namespace = "urn:root")]
    active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "record", namespace = "urn:root")]
struct MixedNamespaceItem {
    #[xml(attr, rename = "id")]
    id: i32,
    #[xml(rename = "Same", namespace = "urn:root")]
    same: i32,
    #[xml(rename = "Other", namespace = "urn:other")]
    other: String,
    #[xml(rename = "Plain", namespace = "")]
    plain: bool,
    #[xml(rename = "Again", namespace = "urn:root")]
    again: String,
}

#[derive(Debug, PartialEq, Eq)]
struct DomRow {
    name: String,
    namespace_uri: String,
    id: Option<String>,
    text: String,
}

fn build_order(items: usize) -> (Order, SerdeOrder, Vec<u8>) {
    let large = items == 256;
    let created_at = parse_xsd_datetime("2025-01-15T10:30:00Z").expect("valid timestamp");
    let mut order_items = Vec::with_capacity(items);
    let mut serde_items = Vec::with_capacity(items);
    let mut xml = String::from(
        "<Order><Id>42</Id><Name>Order Co</Name><Total>123.45</Total><Weight>1.5</Weight><Active>true</Active><CreatedAt>2025-01-15T10:30:00Z</CreatedAt><Tags><Item>alpha</Item><Item>beta</Item><Item>gamma</Item></Tags><Items>",
    );
    for i in 1..=items {
        if large {
            let code = format!("part-{i:05}&Ω");
            let price = i as f64 + 0.5;
            order_items.push(Item {
                sku: i as i32,
                price,
                code: code.clone(),
            });
            serde_items.push(SerdeItem {
                sku: i as i32,
                price,
                code,
            });
            xml.push_str(&format!(
                "<Item><Sku>{i}</Sku><Price>{i}.5</Price><Code>part-{i:05}&amp;Ω</Code></Item>"
            ));
        } else {
            let code = ((b'A' + (i as u8 - 1)) as char).to_string();
            let price_str = format!("{}.99", i * 10 - 1);
            let price: f64 = price_str.parse().expect("valid price");
            order_items.push(Item {
                sku: i as i32,
                price,
                code: code.clone(),
            });
            serde_items.push(SerdeItem {
                sku: i as i32,
                price,
                code: code.clone(),
            });
            xml.push_str(&format!(
                "<Item><Sku>{i}</Sku><Price>{price_str}</Price><Code>{code}</Code></Item>"
            ));
        }
    }
    xml.push_str("</Items><Address><Street>1 Main St</Street><City>Springfield</City><Zip>12345</Zip></Address></Order>");
    let wire = xml.into_bytes();
    if large {
        assert_eq!(wire.len(), 19814, "Nested(256) byte length mismatch");
    }
    let tags = vec!["alpha".to_owned(), "beta".to_owned(), "gamma".to_owned()];
    let order = Order {
        id: 42,
        name: "Order Co".to_owned(),
        total: "123.45".to_owned(),
        weight: 1.5,
        active: true,
        created_at,
        tags: tags.clone(),
        items: order_items,
        address: Address {
            street: "1 Main St".to_owned(),
            city: "Springfield".to_owned(),
            zip: "12345".to_owned(),
        },
    };
    let sorder = SerdeOrder {
        id: 42,
        name: "Order Co".to_owned(),
        total: "123.45".to_owned(),
        weight: 1.5,
        active: true,
        created_at: "2025-01-15T10:30:00Z".to_owned(),
        tags: SerdeTags { items: tags },
        items: SerdeItems { items: serde_items },
        address: SerdeAddress {
            street: "1 Main St".to_owned(),
            city: "Springfield".to_owned(),
            zip: "12345".to_owned(),
        },
    };
    (order, sorder, wire)
}

fn read_dom(wire: &[u8], items: usize, opts: XmlDocumentOptions) -> Vec<DomRow> {
    let doc = XmlDocument::parse(wire, opts).expect("dom parse");
    let mut rows = Vec::with_capacity(items);
    for el in doc.root().child_elements() {
        rows.push(DomRow {
            name: el.local_name().to_owned(),
            namespace_uri: el.namespace_uri().to_owned(),
            id: el.attribute("id", "urn:dom").map(str::to_owned),
            text: el.inner_text().as_str().to_owned(),
        });
    }
    rows
}

fn measure<T>(
    bench: &str,
    op: &str,
    mode: &str,
    wire_bytes: usize,
    inner_iters: usize,
    mut f: impl FnMut() -> T,
) {
    for _ in 0..WARMUP_BATCHES {
        for _ in 0..inner_iters {
            black_box(f());
        }
    }
    let mut ns_samples = Vec::with_capacity(TIMED_BATCHES);
    for _ in 0..TIMED_BATCHES {
        let t0 = Instant::now();
        for _ in 0..inner_iters {
            black_box(f());
        }
        ns_samples.push(t0.elapsed().as_nanos() as f64 / inner_iters as f64);
    }
    ns_samples.sort_by(|a, b| a.total_cmp(b));
    let min_ns = ns_samples[0];
    let med_ns = ns_samples[TIMED_BATCHES / 2];
    let p95_idx = ((0.95 * TIMED_BATCHES as f64).ceil() as usize)
        .saturating_sub(1)
        .min(TIMED_BATCHES - 1);
    let p95_ns = ns_samples[p95_idx];
    println!(
        "{{\"lang\":\"rust\",\"engine\":\"corexml-rs\",\"bench\":\"{bench}\",\"op\":\"{op}\",\"mode\":\"{mode}\",\"wire_bytes\":{wire_bytes},\"inner_iters\":{inner_iters},\"min_ns\":{min_ns:.2},\"median_ns\":{med_ns:.2},\"p95_ns\":{p95_ns:.2}}}"
    );
}

pub fn run_micro(verify_only: bool) {
    let opts = XmlSerializerOptions::default();
    let opts_no_zero = XmlSerializerOptions {
        zero_buffers_on_drop: false,
        ..XmlSerializerOptions::default()
    };

    // 1. Flat (69 B)
    let flat = Flat {
        id: 42,
        name: "Ω & Co".to_owned(),
        active: true,
    };
    let flat_wire = b"<Flat><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>";
    let flat_written = to_xml_bytes(&flat, &opts).expect("flat write");
    assert_eq!(flat_written.as_slice(), flat_wire.as_slice());
    assert_eq!(from_xml_bytes::<Flat>(flat_wire, &opts).expect("flat read"), flat);
    let flat_serde_opts = XmlSerializerOptions {
        root_name: Some("Flat".to_owned()),
        ..opts.clone()
    };
    let flat_serde_written = serde_to_xml_bytes(&flat, &flat_serde_opts).expect("flat serde write");
    assert_eq!(flat_serde_written.as_slice(), flat_wire.as_slice());
    assert_eq!(
        serde_from_xml_bytes::<Flat>(flat_wire, &flat_serde_opts).expect("flat serde read"),
        flat
    );

    if !verify_only {
        measure("Flat", "Read", "derive", flat_wire.len(), 5000, || {
            from_xml_bytes::<Flat>(flat_wire, &opts).expect("flat read")
        });
        measure("Flat", "Write", "derive", flat_wire.len(), 5000, || {
            to_xml_bytes(&flat, &opts).expect("flat write")
        });
        measure("Flat", "Read", "derive_no_zero", flat_wire.len(), 5000, || {
            from_xml_bytes::<Flat>(flat_wire, &opts_no_zero).expect("flat read")
        });
        measure("Flat", "Write", "derive_no_zero", flat_wire.len(), 5000, || {
            to_xml_bytes(&flat, &opts_no_zero).expect("flat write")
        });
        measure("Flat", "Read", "serde_bridge", flat_wire.len(), 5000, || {
            serde_from_xml_bytes::<Flat>(flat_wire, &flat_serde_opts).expect("flat serde read")
        });
        measure("Flat", "Write", "serde_bridge", flat_wire.len(), 5000, || {
            serde_to_xml_bytes(&flat, &flat_serde_opts).expect("flat serde write")
        });
    }

    // 2. FlatProlog (107 B)
    let flat_prolog_wire = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><Flat><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>";
    assert_eq!(
        from_xml_bytes::<Flat>(flat_prolog_wire, &opts).expect("flat prolog read"),
        flat
    );
    if !verify_only {
        measure("FlatProlog", "Read", "derive", flat_prolog_wire.len(), 5000, || {
            from_xml_bytes::<Flat>(flat_prolog_wire, &opts).expect("flat prolog read")
        });
        measure("FlatProlog", "Read", "serde_bridge", flat_prolog_wire.len(), 5000, || {
            serde_from_xml_bytes::<Flat>(flat_prolog_wire, &flat_serde_opts)
                .expect("flat prolog serde read")
        });
    }

    // 3. FlatXmlSpaceFallback (90 B)
    let flat_space_wire = b"<Flat xml:space=\"preserve\"><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></Flat>";
    assert_eq!(
        from_xml_bytes::<Flat>(flat_space_wire, &opts).expect("flat xml:space read"),
        flat
    );
    if !verify_only {
        measure("FlatXmlSpaceFallback", "Read", "derive", flat_space_wire.len(), 5000, || {
            from_xml_bytes::<Flat>(flat_space_wire, &opts).expect("flat space read")
        });
        measure("FlatXmlSpaceFallback", "Read", "serde_bridge", flat_space_wire.len(), 5000, || {
            serde_from_xml_bytes::<Flat>(flat_space_wire, &flat_serde_opts)
                .expect("flat space serde read")
        });
    }

    // 4. Attribute (65 B)
    let attr = AttrItem {
        id: "a<b".to_owned(),
        count: 3,
        name: "W & D".to_owned(),
    };
    let attr_wire = b"<AttrItem Id=\"a&lt;b\" Count=\"3\"><Name>W &amp; D</Name></AttrItem>";
    assert_eq!(to_xml_bytes(&attr, &opts).expect("attr write").as_slice(), attr_wire.as_slice());
    assert_eq!(from_xml_bytes::<AttrItem>(attr_wire, &opts).expect("attr read"), attr);
    let attr_serde_opts = XmlSerializerOptions {
        root_name: Some("AttrItem".to_owned()),
        ..opts.clone()
    };
    assert_eq!(
        serde_from_xml_bytes::<AttrItem>(attr_wire, &attr_serde_opts).expect("attr serde read"),
        attr
    );
    if !verify_only {
        measure("Attribute", "Read", "derive", attr_wire.len(), 5000, || {
            from_xml_bytes::<AttrItem>(attr_wire, &opts).expect("attr read")
        });
        measure("Attribute", "Write", "derive", attr_wire.len(), 5000, || {
            to_xml_bytes(&attr, &opts).expect("attr write")
        });
        measure("Attribute", "Read", "serde_bridge", attr_wire.len(), 5000, || {
            serde_from_xml_bytes::<AttrItem>(attr_wire, &attr_serde_opts).expect("attr serde read")
        });
        measure("Attribute", "Write", "serde_bridge", attr_wire.len(), 5000, || {
            serde_to_xml_bytes(&attr, &attr_serde_opts).expect("attr serde write")
        });
    }

    // 5. Nested (3, 10, 256)
    let order_serde_opts = XmlSerializerOptions {
        root_name: Some("Order".to_owned()),
        ..opts.clone()
    };
    for items in [3usize, 10, 256] {
        let (order, sorder, wire) = build_order(items);
        let rt_d = from_xml_bytes::<Order>(&wire, &opts).expect("order derive read");
        assert_eq!(rt_d.items.len(), items);
        let wr_d = to_xml_bytes(&order, &opts).expect("order derive write");
        assert_eq!(wr_d.as_slice(), wire.as_slice());
        let rt_s = serde_from_xml_bytes::<SerdeOrder>(&wire, &order_serde_opts)
            .expect("order serde read");
        assert_eq!(rt_s.items.items.len(), items);
        if !verify_only {
            let inner = if items == 256 {
                200
            } else if items == 10 {
                1000
            } else {
                2000
            };
            let name = format!("Nested({items})");
            measure(&name, "Read", "derive", wire.len(), inner, || {
                from_xml_bytes::<Order>(&wire, &opts).expect("order read")
            });
            measure(&name, "Write", "derive", wire.len(), inner, || {
                to_xml_bytes(&order, &opts).expect("order write")
            });
            if items == 256 {
                measure(&name, "Read", "derive_no_zero", wire.len(), inner, || {
                    from_xml_bytes::<Order>(&wire, &opts_no_zero).expect("order read")
                });
                measure(&name, "Write", "derive_no_zero", wire.len(), inner, || {
                    to_xml_bytes(&order, &opts_no_zero).expect("order write")
                });
            }
            measure(&name, "Read", "serde_bridge", wire.len(), inner, || {
                serde_from_xml_bytes::<SerdeOrder>(&wire, &order_serde_opts)
                    .expect("order serde read")
            });
            measure(&name, "Write", "serde_bridge", wire.len(), inner, || {
                serde_to_xml_bytes(&sorder, &order_serde_opts).expect("order serde write")
            });
        }
    }

    // 6. LongText (Plain, Escaped, Unicode)
    let lt_serde_opts = XmlSerializerOptions {
        root_name: Some("TextPayload".to_owned()),
        ..opts.clone()
    };
    for shape in ["Plain", "Escaped", "Unicode"] {
        let (val, xml) = match shape {
            "Plain" => ("a".repeat(10_000), "a".repeat(10_000)),
            "Escaped" => ("a&<z".repeat(2_500), "a&amp;&lt;z".repeat(2_500)),
            "Unicode" => ("Ω😀x".repeat(2_500), "Ω😀x".repeat(2_500)),
            _ => unreachable!(),
        };
        let payload = TextPayload { value: val.clone() };
        let wire = format!("<TextPayload><Value>{xml}</Value></TextPayload>").into_bytes();
        assert_eq!(to_xml_bytes(&payload, &opts).expect("lt write").as_slice(), wire.as_slice());
        assert_eq!(from_xml_bytes::<TextPayload>(&wire, &opts).expect("lt read").value, val);
        if !verify_only {
            let name = format!("LongText({shape})");
            measure(&name, "Read", "derive", wire.len(), 400, || {
                from_xml_bytes::<TextPayload>(&wire, &opts).expect("lt read")
            });
            measure(&name, "Write", "derive", wire.len(), 400, || {
                to_xml_bytes(&payload, &opts).expect("lt write")
            });
            measure(&name, "Read", "serde_bridge", wire.len(), 400, || {
                serde_from_xml_bytes::<TextPayload>(&wire, &lt_serde_opts).expect("lt serde read")
            });
            measure(&name, "Write", "serde_bridge", wire.len(), 400, || {
                serde_to_xml_bytes(&payload, &lt_serde_opts).expect("lt serde write")
            });
        }
    }

    // 7. DefaultNamespace & MixedNamespace
    let def_ns = DefaultNamespaceItem {
        id: 42,
        name: "Ω & Co".to_owned(),
        active: true,
    };
    let def_wire = b"<record xmlns=\"urn:root\"><Id>42</Id><Name>\xCE\xA9 &amp; Co</Name><Active>true</Active></record>";
    assert_eq!(to_xml_bytes(&def_ns, &opts).expect("defns write").as_slice(), def_wire.as_slice());
    assert_eq!(
        from_xml_bytes::<DefaultNamespaceItem>(def_wire, &opts).expect("defns read"),
        def_ns
    );
    if !verify_only {
        measure("DefaultNamespace", "Read", "derive", def_wire.len(), 3000, || {
            from_xml_bytes::<DefaultNamespaceItem>(def_wire, &opts).expect("defns read")
        });
        measure("DefaultNamespace", "Write", "derive", def_wire.len(), 3000, || {
            to_xml_bytes(&def_ns, &opts).expect("defns write")
        });
    }

    let mix_ns = MixedNamespaceItem {
        id: 7,
        same: 42,
        other: "W & D".to_owned(),
        plain: false,
        again: "last".to_owned(),
    };
    let mix_wire = b"<record id=\"7\" xmlns=\"urn:root\"><Same>42</Same><Other xmlns=\"urn:other\">W &amp; D</Other><Plain xmlns=\"\">false</Plain><Again>last</Again></record>";
    let mix_wire_written = b"<record xmlns=\"urn:root\" id=\"7\"><Same>42</Same><Other xmlns=\"urn:other\">W &amp; D</Other><Plain xmlns=\"\">false</Plain><Again>last</Again></record>";
    let mix_out = to_xml_bytes(&mix_ns, &opts).expect("mixns write");
    assert_eq!(mix_out.as_slice(), mix_wire_written.as_slice());
    assert_eq!(from_xml_bytes::<MixedNamespaceItem>(mix_wire, &opts).expect("mixns read"), mix_ns);
    assert_eq!(
        from_xml_bytes::<MixedNamespaceItem>(mix_out.as_slice(), &opts).expect("mixns rt"),
        mix_ns
    );
    if !verify_only {
        measure("MixedNamespace", "Read", "derive", mix_wire.len(), 2500, || {
            from_xml_bytes::<MixedNamespaceItem>(mix_wire, &opts).expect("mixns read")
        });
        measure("MixedNamespace", "Write", "derive", mix_wire.len(), 2500, || {
            to_xml_bytes(&mix_ns, &opts).expect("mixns write")
        });
    }

    // 8. XmlDom (1, 128)
    let dom_item = "<p:item p:id='x&amp;y'>before <b>Ω</b> &amp; after</p:item>";
    for items in [1usize, 128] {
        let wire = format!("<root xmlns:p='urn:dom'>{}</root>", dom_item.repeat(items)).into_bytes();
        let dom_opts = XmlDocumentOptions::default();
        let check = read_dom(&wire, items, dom_opts);
        assert_eq!(check.len(), items);
        assert_eq!(
            check[0],
            DomRow {
                name: "item".to_owned(),
                namespace_uri: "urn:dom".to_owned(),
                id: Some("x&y".to_owned()),
                text: "before Ω & after".to_owned(),
            }
        );
        if !verify_only {
            let inner = if items == 128 { 200 } else { 2000 };
            measure(&format!("XmlDom({items})"), "Read", "dom", wire.len(), inner, || {
                read_dom(&wire, items, dom_opts)
            });
        }
    }
}
