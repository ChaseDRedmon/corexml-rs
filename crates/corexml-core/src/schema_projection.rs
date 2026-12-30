//! Finite single-namespace XSD 1.0 write-contract projection ported from C#
//! `CoreXml.Schema.XmlSchemaProjection`.

use std::collections::HashSet;

use crate::buffer::ScrubbedString;
use crate::chars::is_ncname_4e;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};

/// W3C XML Schema 1.0 namespace URI emitted by [`XmlSchemaProjection::export`].
pub const SCHEMA_PROJECTION_XSD_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// Maximum permitted XSD output size in UTF-8 bytes (`64 KiB`).
pub const SCHEMA_PROJECTION_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Maximum permitted member count on a projected contract (`64`).
pub const SCHEMA_PROJECTION_MAX_MEMBERS: usize = 64;

/// Maximum permitted XML NCName length in bytes (`256`).
pub const SCHEMA_PROJECTION_MAX_NAME_LEN: usize = 256;

const UNSUPPORTED_PROJECTION_MESSAGE: &str =
    "The supplied write contract is outside the finite XML schema projection profile.";

/// Supported XSD 1.0 scalar primitive types for [`XmlSchemaProjection`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSchemaProjectionType {
    /// `xs:string`
    String,
    /// `xs:boolean`
    Boolean,
    /// `xs:int`
    Int,
}

impl XmlSchemaProjectionType {
    /// Returns the qualified XSD 1.0 built-in type name (`xs:string`, `xs:boolean`, or `xs:int`).
    #[must_use]
    pub const fn xsd_type_name(self) -> &'static str {
        match self {
            Self::String => "xs:string",
            Self::Boolean => "xs:boolean",
            Self::Int => "xs:int",
        }
    }
}

/// Wire placement of a projected contract member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlSchemaProjectionMemberKind {
    /// Child element inside `<xs:sequence>`.
    Element,
    /// Attribute on the root `<xs:complexType>`.
    Attribute,
}

/// Single element or attribute member inside an [`XmlSchemaProjectionContract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSchemaProjectionMember {
    /// Unqualified XML NCName (Fourth Edition).
    pub name: String,
    /// Namespace URI (must be empty in the finite projection profile).
    pub namespace_uri: String,
    /// Member wire placement.
    pub kind: XmlSchemaProjectionMemberKind,
    /// XSD 1.0 primitive type.
    pub scalar_type: XmlSchemaProjectionType,
    /// Whether the member is required (`minOccurs="1"` / `use="required"`).
    pub required: bool,
    /// Whether the element may emit `xsi:nil="true"`.
    pub nillable: bool,
    /// Whether the element may be conditionally omitted (`minOccurs="0"` when not required).
    pub conditional: bool,
    /// Whether the member is statically omitted when writing (unless `required`).
    pub omitted: bool,
}

impl XmlSchemaProjectionMember {
    /// Creates a required, non-nillable unqualified element member.
    #[must_use]
    pub fn element(name: impl Into<String>, scalar_type: XmlSchemaProjectionType) -> Self {
        Self {
            name: name.into(),
            namespace_uri: String::new(),
            kind: XmlSchemaProjectionMemberKind::Element,
            scalar_type,
            required: true,
            nillable: false,
            conditional: false,
            omitted: false,
        }
    }

    /// Creates an optional unqualified attribute member.
    #[must_use]
    pub fn attribute(name: impl Into<String>, scalar_type: XmlSchemaProjectionType) -> Self {
        Self {
            name: name.into(),
            namespace_uri: String::new(),
            kind: XmlSchemaProjectionMemberKind::Attribute,
            scalar_type,
            required: false,
            nillable: false,
            conditional: false,
            omitted: false,
        }
    }

    /// Sets `required` on this member.
    #[must_use]
    pub const fn with_required(mut self, required: bool) -> Self {
        self.required = required;
        self
    }

    /// Sets `nillable` on this member.
    #[must_use]
    pub const fn with_nillable(mut self, nillable: bool) -> Self {
        self.nillable = nillable;
        self
    }

    /// Sets `conditional` on this member.
    #[must_use]
    pub const fn with_conditional(mut self, conditional: bool) -> Self {
        self.conditional = conditional;
        self
    }

    /// Sets `omitted` on this member.
    #[must_use]
    pub const fn with_omitted(mut self, omitted: bool) -> Self {
        self.omitted = omitted;
        self
    }

    /// Sets an explicit namespace URI on this member.
    #[must_use]
    pub fn with_namespace_uri(mut self, namespace_uri: impl Into<String>) -> Self {
        self.namespace_uri = namespace_uri.into();
        self
    }
}

/// Finite flat-struct write contract supplied to [`XmlSchemaProjection::export`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSchemaProjectionContract {
    /// Root element local name (Fourth Edition NCName).
    pub root_name: String,
    /// Root element namespace URI (must be empty in this profile).
    pub root_namespace: String,
    /// Ordered member definitions.
    pub members: Vec<XmlSchemaProjectionMember>,
    /// True if the type uses polymorphic dispatch (rejected by this finite profile).
    pub is_polymorphic: bool,
    /// True if the type declares open-content / overflow members (rejected by this profile).
    pub has_overflow_members: bool,
}

impl XmlSchemaProjectionContract {
    /// Creates a new unqualified contract with the given root element name.
    #[must_use]
    pub fn new(root_name: impl Into<String>) -> Self {
        Self {
            root_name: root_name.into(),
            root_namespace: String::new(),
            members: Vec::new(),
            is_polymorphic: false,
            has_overflow_members: false,
        }
    }

    /// Appends a member and returns `self`.
    #[must_use]
    pub fn with_member(mut self, member: XmlSchemaProjectionMember) -> Self {
        self.members.push(member);
        self
    }
}

/// Options governing [`XmlSchemaProjection::export`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlSchemaProjectionOptions {
    /// Maximum serialization nesting depth (default `64`).
    pub max_depth: usize,
    /// True if reference-cycle ignoring is enabled (rejected by this profile).
    pub ignore_reference_cycles: bool,
    /// True if reference preservation (`z:Ref`) is enabled (rejected by this profile).
    pub preserve_references: bool,
    /// True if custom converters are registered (rejected by this profile).
    pub has_custom_converters: bool,
}

impl Default for XmlSchemaProjectionOptions {
    fn default() -> Self {
        Self {
            max_depth: 64,
            ignore_reference_cycles: false,
            preserve_references: false,
            has_custom_converters: false,
        }
    }
}

/// Projects a finite flat-struct write contract into an owned, bounded XSD 1.0 schema string.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlSchemaProjection;

impl XmlSchemaProjection {
    /// Exports an empty-namespace flat-struct write contract over `xs:string`, `xs:boolean`, and
    /// `xs:int` elements and attributes into a zero-on-drop [`ScrubbedString`].
    pub fn export(
        contract: &XmlSchemaProjectionContract,
        options: &XmlSchemaProjectionOptions,
    ) -> Result<ScrubbedString, XmlProcessingError> {
        if options.has_custom_converters
            || options.ignore_reference_cycles
            || options.preserve_references
            || contract.is_polymorphic
            || contract.has_overflow_members
            || !contract.root_namespace.is_empty()
            || contract.members.len() > SCHEMA_PROJECTION_MAX_MEMBERS
        {
            return Err(unsupported());
        }

        verify_name(&contract.root_name)?;

        let mut element_names: HashSet<&str> = HashSet::new();
        let mut attribute_names: HashSet<&str> = HashSet::new();

        for member in &contract.members {
            verify_name(&member.name)?;
            if !member.namespace_uri.is_empty() {
                return Err(unsupported());
            }
            let unique = match member.kind {
                XmlSchemaProjectionMemberKind::Element => {
                    element_names.insert(member.name.as_str())
                }
                XmlSchemaProjectionMemberKind::Attribute => {
                    attribute_names.insert(member.name.as_str())
                }
            };
            if !unique {
                return Err(unsupported());
            }
            if member.kind == XmlSchemaProjectionMemberKind::Element
                && options.max_depth < 2
                && (member.required || !member.omitted)
            {
                return Err(unsupported());
            }
        }

        let mut out = ScrubbedString::with_capacity(512);
        push_bounded(
            &mut out,
            "<xs:schema elementFormDefault=\"unqualified\" attributeFormDefault=\"unqualified\" xmlns:xs=\"",
        )?;
        push_bounded(&mut out, SCHEMA_PROJECTION_XSD_NS)?;
        push_bounded(&mut out, "\"><xs:element name=\"")?;
        push_bounded(&mut out, &contract.root_name)?;
        push_bounded(&mut out, "\"><xs:complexType><xs:sequence")?;

        let mut has_elements = false;
        for member in &contract.members {
            if member.kind != XmlSchemaProjectionMemberKind::Element || is_omitted(member) {
                continue;
            }
            let conditional = !member.required && member.conditional;
            let nillable = member.nillable && (member.required || !member.conditional);
            if !has_elements {
                push_bounded(&mut out, ">")?;
                has_elements = true;
            }
            push_bounded(&mut out, "<xs:element name=\"")?;
            push_bounded(&mut out, &member.name)?;
            push_bounded(&mut out, "\" type=\"")?;
            push_bounded(&mut out, member.scalar_type.xsd_type_name())?;
            push_bounded(&mut out, "\" minOccurs=\"")?;
            push_bounded(&mut out, if conditional { "0" } else { "1" })?;
            push_bounded(&mut out, "\" nillable=\"")?;
            push_bounded(&mut out, if nillable { "true" } else { "false" })?;
            push_bounded(&mut out, "\" />")?;
        }

        push_bounded(
            &mut out,
            if has_elements {
                "</xs:sequence>"
            } else {
                " />"
            },
        )?;

        for member in &contract.members {
            if member.kind != XmlSchemaProjectionMemberKind::Attribute || is_omitted(member) {
                continue;
            }
            push_bounded(&mut out, "<xs:attribute name=\"")?;
            push_bounded(&mut out, &member.name)?;
            push_bounded(&mut out, "\" type=\"")?;
            push_bounded(&mut out, member.scalar_type.xsd_type_name())?;
            push_bounded(&mut out, "\" use=\"")?;
            push_bounded(
                &mut out,
                if member.required {
                    "required"
                } else {
                    "optional"
                },
            )?;
            push_bounded(&mut out, "\" />")?;
        }

        push_bounded(&mut out, "</xs:complexType></xs:element></xs:schema>")?;
        Ok(out)
    }
}

const fn is_omitted(member: &XmlSchemaProjectionMember) -> bool {
    !member.required && member.omitted
}

fn verify_name(name: &str) -> Result<(), XmlProcessingError> {
    if name.is_empty() || name.len() > SCHEMA_PROJECTION_MAX_NAME_LEN || !is_ncname_4e(name) {
        return Err(unsupported());
    }
    Ok(())
}

fn push_bounded(out: &mut ScrubbedString, text: &str) -> Result<(), XmlProcessingError> {
    if out.len().saturating_add(text.len()) > SCHEMA_PROJECTION_MAX_OUTPUT_BYTES {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MaxSizeExceeded,
            UNSUPPORTED_PROJECTION_MESSAGE,
        ));
    }
    out.push_str(text);
    Ok(())
}

const fn unsupported() -> XmlProcessingError {
    XmlProcessingError::with_static_message(
        XmlProcessingFailureKind::Unspecified,
        UNSUPPORTED_PROJECTION_MESSAGE,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_exact_xsd10_contract_matching_corexml() {
        let contract = XmlSchemaProjectionContract::new("Patient")
            .with_member(
                XmlSchemaProjectionMember::element("Name", XmlSchemaProjectionType::String)
                    .with_required(true)
                    .with_nillable(true),
            )
            .with_member(
                XmlSchemaProjectionMember::element("Age", XmlSchemaProjectionType::Int)
                    .with_required(false)
                    .with_conditional(true)
                    .with_nillable(true),
            )
            .with_member(
                XmlSchemaProjectionMember::element("Ignored", XmlSchemaProjectionType::Boolean)
                    .with_required(false)
                    .with_omitted(true),
            )
            .with_member(
                XmlSchemaProjectionMember::attribute("id", XmlSchemaProjectionType::String)
                    .with_required(true),
            )
            .with_member(XmlSchemaProjectionMember::attribute(
                "active",
                XmlSchemaProjectionType::Boolean,
            ));

        let xsd = XmlSchemaProjection::export(&contract, &XmlSchemaProjectionOptions::default());
        assert!(xsd.is_ok(), "{xsd:?}");
        if let Ok(text) = xsd {
            assert_eq!(
                text.as_str(),
                "<xs:schema elementFormDefault=\"unqualified\" attributeFormDefault=\"unqualified\" xmlns:xs=\"http://www.w3.org/2001/XMLSchema\"><xs:element name=\"Patient\"><xs:complexType><xs:sequence><xs:element name=\"Name\" type=\"xs:string\" minOccurs=\"1\" nillable=\"true\" /><xs:element name=\"Age\" type=\"xs:int\" minOccurs=\"0\" nillable=\"false\" /></xs:sequence><xs:attribute name=\"id\" type=\"xs:string\" use=\"required\" /><xs:attribute name=\"active\" type=\"xs:boolean\" use=\"optional\" /></xs:complexType></xs:element></xs:schema>"
            );
        }
    }

    #[test]
    fn exports_empty_sequence_when_only_attributes_or_omitted_elements() {
        let contract = XmlSchemaProjectionContract::new("Marker").with_member(
            XmlSchemaProjectionMember::attribute("code", XmlSchemaProjectionType::Int),
        );
        let xsd = XmlSchemaProjection::export(&contract, &XmlSchemaProjectionOptions::default());
        assert!(xsd.is_ok(), "{xsd:?}");
        if let Ok(text) = xsd {
            assert!(
                text.as_str().contains("<xs:sequence />"),
                "{}",
                text.as_str()
            );
        }
    }

    #[test]
    fn rejects_out_of_profile_contracts() {
        let default_opts = XmlSchemaProjectionOptions::default();

        // Non-empty root namespace.
        let mut ns_contract = XmlSchemaProjectionContract::new("Root");
        ns_contract.root_namespace = "urn:example".to_owned();
        assert!(XmlSchemaProjection::export(&ns_contract, &default_opts).is_err());

        // Non-empty member namespace.
        let member_ns = XmlSchemaProjectionContract::new("Root").with_member(
            XmlSchemaProjectionMember::element("A", XmlSchemaProjectionType::String)
                .with_namespace_uri("urn:example"),
        );
        assert!(XmlSchemaProjection::export(&member_ns, &default_opts).is_err());

        // Polymorphic or overflow members.
        let mut poly = XmlSchemaProjectionContract::new("Root");
        poly.is_polymorphic = true;
        assert!(XmlSchemaProjection::export(&poly, &default_opts).is_err());

        let mut overflow = XmlSchemaProjectionContract::new("Root");
        overflow.has_overflow_members = true;
        assert!(XmlSchemaProjection::export(&overflow, &default_opts).is_err());

        // Custom converters / reference preservation / cycle ignoring.
        let basic = XmlSchemaProjectionContract::new("Root");
        assert!(
            XmlSchemaProjection::export(
                &basic,
                &XmlSchemaProjectionOptions {
                    has_custom_converters: true,
                    ..default_opts
                }
            )
            .is_err()
        );
        assert!(
            XmlSchemaProjection::export(
                &basic,
                &XmlSchemaProjectionOptions {
                    preserve_references: true,
                    ..default_opts
                }
            )
            .is_err()
        );
        assert!(
            XmlSchemaProjection::export(
                &basic,
                &XmlSchemaProjectionOptions {
                    ignore_reference_cycles: true,
                    ..default_opts
                }
            )
            .is_err()
        );

        // > 64 members.
        let mut too_many = XmlSchemaProjectionContract::new("Root");
        for idx in 0..=SCHEMA_PROJECTION_MAX_MEMBERS {
            too_many.members.push(XmlSchemaProjectionMember::element(
                format!("f{idx}"),
                XmlSchemaProjectionType::String,
            ));
        }
        assert!(XmlSchemaProjection::export(&too_many, &default_opts).is_err());

        // Duplicate element names.
        let dup = XmlSchemaProjectionContract::new("Root")
            .with_member(XmlSchemaProjectionMember::element(
                "A",
                XmlSchemaProjectionType::String,
            ))
            .with_member(XmlSchemaProjectionMember::element(
                "A",
                XmlSchemaProjectionType::Int,
            ));
        assert!(XmlSchemaProjection::export(&dup, &default_opts).is_err());

        // Invalid 4e NCName (e.g., colon or digit start).
        let bad_name = XmlSchemaProjectionContract::new("1Bad");
        assert!(XmlSchemaProjection::export(&bad_name, &default_opts).is_err());
        let colon_name = XmlSchemaProjectionContract::new("a:b");
        assert!(XmlSchemaProjection::export(&colon_name, &default_opts).is_err());

        // max_depth < 2 with emitted element.
        let with_el = XmlSchemaProjectionContract::new("Root").with_member(
            XmlSchemaProjectionMember::element("A", XmlSchemaProjectionType::String),
        );
        assert!(
            XmlSchemaProjection::export(
                &with_el,
                &XmlSchemaProjectionOptions {
                    max_depth: 1,
                    ..default_opts
                }
            )
            .is_err()
        );
    }
}
