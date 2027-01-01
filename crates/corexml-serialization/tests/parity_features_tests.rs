//! Integration tests for Issue #35 (`[M19] Derive & Serializer Feature Parity`):
//! `z:Id`/`z:Ref` object graphs (`XmlRef`), `#[xml(choice)]`, `#[xml(any_element)]`/`#[xml(any_attr)]`,
//! `#[xml(xmlns)]`, and `XmlCustomSerializable` / `CustomXml` / `#[xml(custom)]`.

use corexml_serialization::{
    ChildEvent, CustomXml, StartTagInfo, XmlAnyAttribute, XmlAnyElement, XmlAnyNode,
    XmlCustomSerializable, XmlDeserialize, XmlNamespaceBag, XmlReadSession, XmlRef, XmlSerialize,
    XmlSerializerError, XmlSerializerErrorKind, XmlSerializerOptions, XmlUnmappedMemberHandling,
    XmlWriteSession, from_xml_str, scrubbed_string, to_xml_string,
};

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Person")]
struct Person {
    #[xml(rename = "Name")]
    name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Team")]
struct Team {
    #[xml(rename = "Lead")]
    lead: XmlRef<Person>,
    #[xml(rename = "Backup")]
    backup: XmlRef<Person>,
    #[xml(rename = "Member")]
    members: Vec<XmlRef<Person>>,
}

#[test]
fn z_ref_preserves_shared_object_identity_and_enforces_negative_guards() {
    let alice = XmlRef::new(Person {
        name: "Alice".to_owned(),
    });
    let bob = XmlRef::new(Person {
        name: "Bob".to_owned(),
    });
    let team = Team {
        lead: alice.clone(),
        backup: alice.clone(),
        members: vec![bob, alice],
    };

    let ref_opts = XmlSerializerOptions {
        preserve_references: true,
        ..XmlSerializerOptions::default()
    };
    let xml = to_xml_string(&team, &ref_opts);
    assert!(xml.is_ok(), "{xml:?}");
    let Ok(xml_str) = xml else { return };
    let text = xml_str.as_str();
    assert!(text.contains(r#"z:Id="i1""#), "{text}");
    assert!(text.contains(r#"z:Ref="i1""#), "{text}");
    assert!(text.contains(r#"z:Id="i2""#), "{text}");

    let decoded: Result<Team, _> = from_xml_str(text, &ref_opts);
    assert!(decoded.is_ok(), "{decoded:?}");
    let Ok(decoded) = decoded else { return };
    assert_eq!(decoded, team);
    assert!(XmlRef::ptr_eq(&decoded.lead, &decoded.backup));
    if let Some(last_member) = decoded.members.get(1) {
        assert!(XmlRef::ptr_eq(&decoded.lead, last_member));
    }

    // Default preserve_references = false emits zero z:Id / z:Ref attributes.
    let plain_xml = to_xml_string(&team, &XmlSerializerOptions::default());
    assert!(plain_xml.is_ok(), "{plain_xml:?}");
    if let Ok(s) = plain_xml {
        assert!(!s.as_str().contains("z:Id"), "{}", s.as_str());
        assert!(!s.as_str().contains("z:Ref"), "{}", s.as_str());
    }

    // Negative: duplicate z:Id rejected.
    let dup_id = r#"<Team xmlns:z="http://schemas.microsoft.com/2003/10/Serialization/">
        <Lead z:Id="i1"><Name>A</Name></Lead>
        <Backup z:Id="i1"><Name>B</Name></Backup>
    </Team>"#;
    assert_eq!(
        from_xml_str::<Team>(dup_id, &ref_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::ReferenceError)
    );

    // Negative: unresolved z:Ref rejected.
    let missing_ref = r#"<Team xmlns:z="http://schemas.microsoft.com/2003/10/Serialization/">
        <Lead z:Id="i1"><Name>A</Name></Lead>
        <Backup z:Ref="i999"/>
    </Team>"#;
    assert_eq!(
        from_xml_str::<Team>(missing_ref, &ref_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::ReferenceError)
    );

    // Negative: non-empty z:Ref element rejected.
    let nonempty_ref = r#"<Team xmlns:z="http://schemas.microsoft.com/2003/10/Serialization/">
        <Lead z:Id="i1"><Name>A</Name></Lead>
        <Backup z:Ref="i1"><Name>Smuggled</Name></Backup>
    </Team>"#;
    assert_eq!(
        from_xml_str::<Team>(nonempty_ref, &ref_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::ReferenceError)
    );

    // Negative: simultaneous z:Id and z:Ref rejected.
    let both_attrs = r#"<Team xmlns:z="http://schemas.microsoft.com/2003/10/Serialization/">
        <Lead z:Id="i1" z:Ref="i1"><Name>A</Name></Lead>
        <Backup z:Ref="i1"/>
    </Team>"#;
    assert_eq!(
        from_xml_str::<Team>(both_attrs, &ref_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::ReferenceError)
    );

    // Negative: max_references cap enforced on write and read.
    let tight_opts = XmlSerializerOptions {
        preserve_references: true,
        max_references: 1,
        ..XmlSerializerOptions::default()
    };
    assert_eq!(
        to_xml_string(&team, &tight_opts).err().map(|e| e.kind),
        Some(XmlSerializerErrorKind::LimitExceeded)
    );
    assert_eq!(
        from_xml_str::<Team>(text, &tight_opts)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::LimitExceeded)
    );
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(choice)]
enum Block {
    #[xml(rename = "Para")]
    Paragraph(String),
    #[xml(rename = "Count")]
    Count(i32),
    #[xml(rename = "Break")]
    LineBreak,
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Article")]
struct Article {
    #[xml(choice)]
    lead: Block,
    #[xml(choice)]
    blocks: Vec<Block>,
}

#[test]
fn choice_contracts_roundtrip_single_and_ordered_heterogeneous_sequences() {
    let article = Article {
        lead: Block::Paragraph("Intro".to_owned()),
        blocks: vec![
            Block::Count(10),
            Block::LineBreak,
            Block::Paragraph("Body".to_owned()),
        ],
    };

    let xml = to_xml_string(&article, &XmlSerializerOptions::default());
    assert!(xml.is_ok(), "{xml:?}");
    let Ok(xml_str) = xml else { return };
    let text = xml_str.as_str();
    assert!(
        text.contains("<Para>Intro</Para><Count>10</Count><Break></Break><Para>Body</Para>")
            || text.contains("<Para>Intro</Para><Count>10</Count><Break/><Para>Body</Para>"),
        "{text}"
    );

    // For a struct having both a single choice and a vec choice of the SAME enum, first match fills
    // `lead` (with reject_duplicate_elements = false or distinct enums). Verify a clean single-choice
    // struct and a vec-choice struct separately for deterministic round-trip!
    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "Flow")]
    struct Flow {
        #[xml(choice)]
        items: Vec<Block>,
    }

    let flow = Flow {
        items: vec![
            Block::Paragraph("First".to_owned()),
            Block::LineBreak,
            Block::Count(7),
            Block::Paragraph("Last".to_owned()),
        ],
    };
    let flow_xml = to_xml_string(&flow, &XmlSerializerOptions::default());
    assert!(flow_xml.is_ok(), "{flow_xml:?}");
    let Ok(flow_str) = flow_xml else { return };
    let parsed_flow: Result<Flow, _> =
        from_xml_str(flow_str.as_str(), &XmlSerializerOptions::default());
    assert_eq!(parsed_flow, Ok(flow));

    #[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
    #[xml(root = "SingleChoice")]
    struct SingleChoice {
        #[xml(choice)]
        primary: Block,
    }

    let single = SingleChoice {
        primary: Block::Count(99),
    };
    let single_xml = to_xml_string(&single, &XmlSerializerOptions::default());
    assert!(single_xml.is_ok(), "{single_xml:?}");
    let Ok(single_str) = single_xml else { return };
    let parsed_single: Result<SingleChoice, _> =
        from_xml_str(single_str.as_str(), &XmlSerializerOptions::default());
    assert_eq!(parsed_single, Ok(single));

    // Duplicate single choice element rejected when reject_duplicate_elements = true.
    let dup_choice = "<SingleChoice><Count>1</Count><Para>two</Para></SingleChoice>";
    assert_eq!(
        from_xml_str::<SingleChoice>(dup_choice, &XmlSerializerOptions::default())
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::DuplicateMember)
    );
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Extensible", deny_unknown)]
struct Extensible {
    #[xml(xmlns)]
    namespaces: XmlNamespaceBag,
    #[xml(attr)]
    id: String,
    #[xml(any_attr)]
    extra_attrs: Vec<XmlAnyAttribute>,
    #[xml(rename = "Known")]
    known: String,
    #[xml(any_element)]
    extra_elements: Vec<XmlAnyElement>,
}

#[test]
fn wildcard_catchalls_and_namespace_bag_roundtrip_even_with_deny_unknown() {
    let input = r#"<Extensible xmlns:ext="urn:example:ext" id="e1" ext:flag="on" custom="val"><Known>Core</Known><ext:Blob level="2"><Nested>Hi</Nested></ext:Blob></Extensible>"#;
    let strict_opts = XmlSerializerOptions {
        unmapped_member_handling: XmlUnmappedMemberHandling::Disallow,
        ..XmlSerializerOptions::default()
    };

    let parsed: Result<Extensible, _> = from_xml_str(input, &strict_opts);
    assert!(parsed.is_ok(), "{parsed:?}");
    let Ok(ext) = parsed else { return };

    assert_eq!(ext.id, "e1");
    assert_eq!(ext.known, "Core");
    assert_eq!(ext.namespaces.get(Some("ext")), Some("urn:example:ext"));
    assert_eq!(ext.extra_attrs.len(), 2);
    assert_eq!(ext.extra_elements.len(), 1);
    if let Some(el) = ext.extra_elements.first() {
        assert_eq!(el.local_name, "Blob");
        assert_eq!(el.namespace_uri.as_deref(), Some("urn:example:ext"));
        assert_eq!(el.attributes.len(), 1);
        assert_eq!(el.children.len(), 1);
        if let Some(XmlAnyNode::Element(nested)) = el.children.first() {
            assert_eq!(nested.local_name, "Nested");
        }
    }

    let emitted = to_xml_string(&ext, &strict_opts);
    assert!(emitted.is_ok(), "{emitted:?}");
    let Ok(emitted_str) = emitted else { return };
    let reparsed: Result<Extensible, _> = from_xml_str(emitted_str.as_str(), &strict_opts);
    assert_eq!(reparsed, Ok(ext));

    // Quota enforcement on wildcard catch-all collection length.
    let tiny_coll = XmlSerializerOptions {
        max_collection_items: 1,
        ..strict_opts
    };
    assert_eq!(
        from_xml_str::<Extensible>(input, &tiny_coll)
            .err()
            .map(|e| e.kind),
        Some(XmlSerializerErrorKind::LimitExceeded)
    );
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CustomKeyValue {
    key: String,
    payload: String,
}

impl XmlCustomSerializable for CustomKeyValue {
    fn xml_root_name() -> Option<&'static str> {
        Some("CustomKV")
    }

    fn write_xml_custom(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerializerError> {
        writer.write_attribute("key", &self.key)?;
        writer.write_cdata(&self.payload)?;
        Ok(())
    }

    fn read_xml_custom(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError> {
        let key = start
            .attributes
            .iter()
            .find(|a| a.local_name == "key" && a.namespace_uri.is_none())
            .map(|a| a.value.as_str().to_owned())
            .ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::MissingRequiredMember,
                    "Missing required key attribute.",
                )
            })?;
        let mut payload = String::new();
        while let Some(ev) = session.next_child_or_text()? {
            match ev {
                ChildEvent::Text(t) => payload.push_str(t.as_str()),
                ChildEvent::StartElement(_) => {
                    return Err(XmlSerializerError::new(
                        XmlSerializerErrorKind::UnexpectedElement,
                        "Unexpected nested element in CustomKV.",
                    ));
                }
                ChildEvent::EndElement => break,
            }
        }
        Ok(Self { key, payload })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, XmlSerialize, XmlDeserialize)]
#[xml(root = "Envelope")]
struct EnvelopeWithCustom {
    #[xml(custom, rename = "Secret")]
    secret: CustomKeyValue,
    #[xml(rename = "Wrapped")]
    wrapped: CustomXml<CustomKeyValue>,
}

#[test]
fn custom_streaming_hook_roundtrips_and_enforces_quotas() {
    let env = EnvelopeWithCustom {
        secret: CustomKeyValue {
            key: "k1".to_owned(),
            payload: "<raw & data>".to_owned(),
        },
        wrapped: CustomXml(CustomKeyValue {
            key: "k2".to_owned(),
            payload: "value-2".to_owned(),
        }),
    };

    let xml = to_xml_string(&env, &XmlSerializerOptions::default());
    assert!(xml.is_ok(), "{xml:?}");
    let Ok(xml_str) = xml else { return };
    assert!(
        xml_str.as_str().contains("<![CDATA[<raw & data>]]>"),
        "{}",
        xml_str.as_str()
    );

    let parsed: Result<EnvelopeWithCustom, _> =
        from_xml_str(xml_str.as_str(), &XmlSerializerOptions::default());
    assert_eq!(parsed, Ok(env));

    // Quotas still enforced on CustomXml write/read.
    let tiny_text = XmlSerializerOptions {
        max_text_bytes: 4,
        ..XmlSerializerOptions::default()
    };
    let big = CustomXml(CustomKeyValue {
        key: "k".to_owned(),
        payload: "0123456789".to_owned(),
    });
    assert_eq!(
        to_xml_string(&big, &tiny_text).err().map(|e| e.kind),
        Some(XmlSerializerErrorKind::LimitExceeded)
    );

    // Ensure scrubbed_string helper still works cleanly for callers.
    assert_eq!(scrubbed_string("ok").as_str(), "ok");
}
