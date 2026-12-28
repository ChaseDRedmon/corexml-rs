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
    pub(crate) discriminator: Option<String>,
    pub(crate) crate_path: Option<syn::Path>,
}

impl ContainerAttrs {
    pub(crate) fn parse(attrs: &[Attribute]) -> syn::Result<Self> {
        let mut out = Self::default();
        for attr in attrs {
            if !attr.path().is_ident("xml") {
                continue;
            }
            attr.parse_nested_meta(|meta| {
                if meta.path.is_ident("root") {
                    out.root = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    out.prefix = Some(parse_string_value(&meta)?);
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
                    Ok(())
                } else if meta.path.is_ident("discriminator") {
                    out.discriminator = Some(parse_string_value(&meta)?);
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
        Ok(out)
    }

    pub(crate) fn krate(&self) -> syn::Path {
        self.crate_path
            .clone()
            .unwrap_or_else(|| syn::parse_quote!(::corexml_serde))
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
        let mut set_kind = |k: FieldKind, meta: &syn::meta::ParseNestedMeta<'_>| {
            if kind_set && out.kind != k {
                return Err(meta.error("conflicting field placement attributes in `#[xml(...)]`"));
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
                    out.rename = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    out.prefix = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("attr") {
                    set_kind(FieldKind::Attr, &meta)
                } else if meta.path.is_ident("text") {
                    set_kind(FieldKind::Text, &meta)
                } else if meta.path.is_ident("child") {
                    set_kind(FieldKind::Child, &meta)
                } else if meta.path.is_ident("skip") {
                    set_kind(FieldKind::Skip, &meta)
                } else if meta.path.is_ident("item") {
                    out.item = Some(parse_string_value(&meta)?);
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
                    out.rename = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("namespace") {
                    out.namespace = Some(parse_string_value(&meta)?);
                    Ok(())
                } else if meta.path.is_ident("prefix") {
                    out.prefix = Some(parse_string_value(&meta)?);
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
