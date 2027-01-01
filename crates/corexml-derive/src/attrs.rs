//! Attribute parsing and type helpers for `#[xml(...)]` annotations.

use syn::{Attribute, GenericArgument, PathArguments, Type};

/// Unknown-member handling override on a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum UnknownPolicy {
    #[default]
    Inherit,
    Deny,
    Allow,
}

/// Parsed container-level `#[xml(...)]` attributes.
#[derive(Debug, Clone, Default)]
pub(crate) struct ContainerAttrs {
    pub(crate) root: Option<String>,
    pub(crate) namespace: Option<String>,
    pub(crate) prefix: Option<String>,
    pub(crate) unknown_policy: UnknownPolicy,
    pub(crate) polymorphic: bool,
    pub(crate) choice: bool,
    pub(crate) discriminator: Option<String>,
    pub(crate) crate_path: Option<syn::Path>,
}

impl ContainerAttrs {
    pub(crate) fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        let mut poly_span = None;
        let mut disc_span = None;
        for attr in attrs {
            if !attr.path().is_ident("xml") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("root") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML root wire name `{s}` (must be a valid XML NCName)"
                        )));
                    }
                    out.root = Some(s);
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) || s == "xmlns" {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML prefix `{s}`"
                        )));
                    }
                    out.prefix = Some(s);
                    Ok(())
                } else if meta.path.is_ident("deny_unknown") {
                    if out.unknown_policy == UnknownPolicy::Allow {
                        return Err(meta.error("cannot combine `deny_unknown` and `allow_unknown`"));
                    }
                    out.unknown_policy = UnknownPolicy::Deny;
                    Ok(())
                } else if meta.path.is_ident("allow_unknown") {
                    if out.unknown_policy == UnknownPolicy::Deny {
                        return Err(meta.error("cannot combine `deny_unknown` and `allow_unknown`"));
                    }
                    out.unknown_policy = UnknownPolicy::Allow;
                    Ok(())
                } else if meta.path.is_ident("polymorphic") {
                    out.polymorphic = true;
                    poly_span = Some(meta.path.clone());
                    Ok(())
                } else if meta.path.is_ident("choice") {
                    out.choice = true;
                    Ok(())
                } else if meta.path.is_ident("discriminator") {
                    let s = parse_string_value(&meta)?;
                    if s != "xsi:type" && (!is_valid_wire_ncname(&s) || s == "xmlns") {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML discriminator `{s}` (expected `xsi:type` or a valid NCName)"
                        )));
                    }
                    out.discriminator = Some(s);
                    disc_span = Some(meta.path.clone());
                    Ok(())
                } else if meta.path.is_ident("crate") {
                    let s = parse_string_value(&meta)?;
                    let path: syn::Path = syn::parse_str(&s)?;
                    out.crate_path = Some(path);
                    Ok(())
                } else {
                    Err(meta.error("unknown container `#[xml(...)]` attribute"))
                }
            })?;
        }
        if out.polymorphic && out.choice {
            return Err(syn::Error::new_spanned(
                poly_span,
                "CXMLG007: cannot combine `#[xml(polymorphic)]` and `#[xml(choice)]` on the same type",
            ));
        }
        if out.discriminator.is_some() && !out.polymorphic {
            return Err(syn::Error::new_spanned(
                disc_span,
                "CXMLG007: `#[xml(discriminator = ...)]` requires `#[xml(polymorphic)]`",
            ));
        }
        Ok(out)
    }

    pub(crate) fn krate(&self) -> syn::Path {
        self.crate_path
            .clone()
            .unwrap_or_else(|| syn::parse_quote!(::corexml_serialization))
    }
}

/// Wire placement of a struct field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum FieldKind {
    #[default]
    Child,
    Attr,
    Text,
    Skip,
    Choice,
    AnyElement,
    AnyAttr,
    Xmlns,
    Custom,
}

pub(crate) const fn field_uses_tier2_only(kind: FieldKind) -> bool {
    matches!(
        kind,
        FieldKind::Choice
            | FieldKind::AnyElement
            | FieldKind::AnyAttr
            | FieldKind::Xmlns
            | FieldKind::Custom
    )
}

/// Parsed field-level `#[xml(...)]` attributes.
#[derive(Debug, Clone, Default)]
pub(crate) struct FieldAttrs {
    pub(crate) rename: Option<String>,
    pub(crate) namespace: Option<String>,
    pub(crate) prefix: Option<String>,
    pub(crate) kind: FieldKind,
    pub(crate) item: Option<String>,
    pub(crate) nillable: bool,
    pub(crate) default: bool,
}

impl FieldAttrs {
    pub(crate) fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        let mut kind_set = false;
        let mut rename_span = None;
        let mut item_span = None;
        let mut set_kind = |k: FieldKind, meta: &syn::meta::ParseNestedMeta<'_>| {
            if kind_set && out.kind != k {
                return Err(
                    meta.error("CXMLG011: conflicting field placement attributes in `#[xml(...)]`")
                );
            }
            out.kind = k;
            kind_set = true;
            Ok(())
        };

        for attr in attrs {
            if !attr.path().is_ident("xml") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML wire name `{s}` (must be a valid XML NCName)"
                        )));
                    }
                    out.rename = Some(s);
                    rename_span = Some(meta.path.clone());
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) || s == "xmlns" {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML prefix `{s}`"
                        )));
                    }
                    out.prefix = Some(s);
                    Ok(())
                } else if meta.path.is_ident("attr") {
                    set_kind(FieldKind::Attr, &meta)
                } else if meta.path.is_ident("text") {
                    set_kind(FieldKind::Text, &meta)
                } else if meta.path.is_ident("child") {
                    set_kind(FieldKind::Child, &meta)
                } else if meta.path.is_ident("skip") {
                    set_kind(FieldKind::Skip, &meta)
                } else if meta.path.is_ident("choice") {
                    set_kind(FieldKind::Choice, &meta)
                } else if meta.path.is_ident("any_element") {
                    set_kind(FieldKind::AnyElement, &meta)
                } else if meta.path.is_ident("any_attr") {
                    set_kind(FieldKind::AnyAttr, &meta)
                } else if meta.path.is_ident("xmlns") {
                    set_kind(FieldKind::Xmlns, &meta)
                } else if meta.path.is_ident("custom") {
                    set_kind(FieldKind::Custom, &meta)
                } else if meta.path.is_ident("item") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML item wire name `{s}` (must be a valid XML NCName)"
                        )));
                    }
                    out.item = Some(s);
                    item_span = Some(meta.path.clone());
                    Ok(())
                } else if meta.path.is_ident("nillable") {
                    out.nillable = true;
                    Ok(())
                } else if meta.path.is_ident("default") {
                    out.default = true;
                    Ok(())
                } else {
                    Err(meta.error("unknown field `#[xml(...)]` attribute"))
                }
            })?;
        }

        if matches!(
            out.kind,
            FieldKind::AnyElement | FieldKind::AnyAttr | FieldKind::Xmlns
        ) {
            if let Some(sp) = rename_span {
                return Err(syn::Error::new_spanned(
                    sp,
                    "CXMLG011: `rename` is not valid on `any_element`, `any_attr`, or `xmlns` fields",
                ));
            }
            if let Some(sp) = item_span {
                return Err(syn::Error::new_spanned(
                    sp,
                    "CXMLG011: `item` is not valid on `any_element`, `any_attr`, or `xmlns` fields",
                ));
            }
        }
        Ok(out)
    }
}

/// Parsed variant-level `#[xml(...)]` attributes.
#[derive(Debug, Clone, Default)]
pub(crate) struct VariantAttrs {
    pub(crate) rename: Option<String>,
    pub(crate) namespace: Option<String>,
    pub(crate) prefix: Option<String>,
}

impl VariantAttrs {
    pub(crate) fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        for attr in attrs {
            if !attr.path().is_ident("xml") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML variant wire name `{s}` (must be a valid XML NCName)"
                        )));
                    }
                    out.rename = Some(s);
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    let s = parse_string_value(&meta)?;
                    if !is_valid_wire_ncname(&s) || s == "xmlns" {
                        return Err(meta.error(format!(
                            "CXMLG010: invalid XML prefix `{s}`"
                        )));
                    }
                    out.prefix = Some(s);
                    Ok(())
                } else {
                    Err(meta.error("unknown variant `#[xml(...)]` attribute"))
                }
            })?;
        }
        Ok(out)
    }
}

fn parse_string_value(meta: &syn::meta::ParseNestedMeta<'_>) -> syn::Result<String> {
    let value = meta.value()?;
    let lit: syn::LitStr = value.parse()?;
    Ok(lit.value())
}

/// Returns `true` if `s` is a non-empty pure-ASCII XML `NCName`.
pub(crate) fn is_ascii_ncname_str(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Returns `true` if `s` is a non-empty valid XML 1.0 5e `NCName` (no colons, valid start/name chars).
pub(crate) fn is_valid_wire_ncname(s: &str) -> bool {
    if s.is_ascii() {
        return is_ascii_ncname_str(s);
    }
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !is_xml_name_start_char(first) {
        return false;
    }
    chars.all(is_xml_name_char)
}

fn is_xml_name_start_char(ch: char) -> bool {
    let c = ch as u32;
    matches!(
        c,
        0x41..=0x5A
            | 0x5F
            | 0x61..=0x7A
            | 0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0x2FF
            | 0x370..=0x37D
            | 0x37F..=0x1FFF
            | 0x200C..=0x200D
            | 0x2070..=0x218F
            | 0x2C00..=0x2FEF
            | 0x3001..=0xD7FF
            | 0xF900..=0xFDCF
            | 0xFDF0..=0xFFFD
            | 0x10000..=0xEFFFF
    )
}

fn is_xml_name_char(ch: char) -> bool {
    is_xml_name_start_char(ch)
        || matches!(
            ch as u32,
            0x2D | 0x2E | 0x30..=0x39 | 0xB7 | 0x0300..=0x036F | 0x203F..=0x2040
        )
}

/// Returns `true` if `ty` is syntactically one of `corexml-serialization`'s known built-in scalar types
/// whose fast text/attr formatters write directly to `FastXmlWriter` without fallback.
pub(crate) fn is_known_scalar_type(ty: &Type) -> bool {
    let Type::Path(tp) = ty else {
        return false;
    };
    if tp.qself.is_some() {
        return false;
    }
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if !matches!(last.arguments, PathArguments::None) {
        return false;
    }
    matches!(
        last.ident.to_string().as_str(),
        "String"
            | "ScrubbedString"
            | "ScrubbedBuf"
            | "bool"
            | "char"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "XsdDateTime"
            | "XsdDuration"
    )
}

/// Returns the inner type `T` when `ty` is syntactically `Option<T>`.
pub(crate) fn option_inner(ty: &Type) -> Option<&Type> {
    single_generic_arg(ty, "Option")
}

/// Returns the inner type `T` when `ty` is syntactically `Vec<T>`.
pub(crate) fn vec_inner(ty: &Type) -> Option<&Type> {
    single_generic_arg(ty, "Vec")
}

fn single_generic_arg<'a>(ty: &'a Type, expected_ident: &str) -> Option<&'a Type> {
    let Type::Path(tp) = ty else {
        return None;
    };
    if tp.qself.is_some() {
        return None;
    }
    let last = tp.path.segments.last()?;
    if last.ident != expected_ident {
        return None;
    }
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return None;
    };
    if args.args.len() != 1 {
        return None;
    }
    match args.args.first()? {
        GenericArgument::Type(inner) => Some(inner),
        _ => None,
    }
}
