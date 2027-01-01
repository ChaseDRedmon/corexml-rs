//! Code generation for `#[derive(XmlDeserialize)]` (Tier-1 `FastXmlReader` + Tier-2 fallback).

use std::collections::HashSet;

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Fields, Type};

use crate::attrs::{
    ContainerAttrs, FieldAttrs, FieldKind, UnknownPolicy, VariantAttrs, field_uses_tier2_only,
    is_ascii_ncname_str, is_known_scalar_type, option_inner, vec_inner,
};
use crate::ser::effective_ns_tokens;

pub(crate) fn expand_deserialize(input: &DeriveInput) -> syn::Result<TokenStream> {
    let container = ContainerAttrs::parse(&input.attrs)?;
    let krate = container.krate();
    let ident = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let default_root = container.root.clone().unwrap_or_else(|| ident.to_string());
    let root_name_expr = quote!(::core::option::Option::Some(#default_root));
    let ns_expr = effective_ns_tokens(&container.namespace);

    match &input.data {
        Data::Struct(data) => {
            if container.polymorphic || container.choice {
                return Err(syn::Error::new_spanned(
                    input,
                    "CXMLG007: `#[xml(polymorphic)]` and `#[xml(choice)]` are only valid on enums",
                ));
            }
            match &data.fields {
                Fields::Named(named) => {
                    let mut init_vars = Vec::new();
                    let mut attr_arms = Vec::new();
                    let mut child_arms = Vec::new();
                    let mut text_arm = None;
                    let mut any_attr_var: Option<syn::Ident> = None;
                    let mut any_element_var: Option<syn::Ident> = None;
                    let mut saw_xmlns = false;
                    let mut seen_attr_keys: HashSet<(String, String)> = HashSet::new();
                    let mut seen_child_keys: HashSet<(String, String)> = HashSet::new();
                    let mut finalize_fields = Vec::new();
                    let mut parsed_fields = Vec::new();

                    for (idx, field) in named.named.iter().enumerate() {
                        let Some(field_ident) = &field.ident else {
                            continue;
                        };
                        let fattrs = FieldAttrs::parse(&field.attrs)?;
                        let wire = fattrs
                            .rename
                            .clone()
                            .unwrap_or_else(|| field_ident.to_string());
                        let var_ident = format_ident!("__field_{idx}");
                        let seen_ident = format_ident!("__seen_{idx}");
                        let fty = &field.ty;
                        let ns_key = fattrs.namespace.clone().unwrap_or_default();
                        let ns_cond = match fattrs.namespace.as_deref() {
                            Some("") => quote!(__attr_ns.is_none()),
                            Some(ns) => quote!(__attr_ns == ::core::option::Option::Some(#ns)),
                            None => quote!(true),
                        };
                        let child_ns_cond = match fattrs.namespace.as_deref() {
                            Some("") => quote!(__child.namespace_uri.is_none()),
                            Some(ns) => {
                                quote!(__child.namespace_uri.as_deref() == ::core::option::Option::Some(#ns))
                            }
                            None => quote!(true),
                        };

                        match fattrs.kind {
                            FieldKind::Skip => {
                                finalize_fields.push(quote! {
                                    #field_ident: ::core::default::Default::default(),
                                });
                            }
                            FieldKind::Xmlns => {
                                if saw_xmlns {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(xmlns)]` field",
                                    ));
                                }
                                saw_xmlns = true;
                                init_vars.push(quote! {
                                let mut #var_ident = #krate::XmlNamespaceBag::new();
                                __session.check_collection_len(__start.namespaces.len())?;
                                for __ns in &__start.namespaces {
                                    #var_ident.insert(__ns.prefix.as_deref(), __ns.uri.as_str());
                                }
                            });
                                finalize_fields.push(quote! {
                                    #field_ident: #var_ident,
                                });
                            }
                            FieldKind::AnyAttr => {
                                if any_attr_var.is_some() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(any_attr)]` field",
                                    ));
                                }
                                if vec_inner(fty).is_none() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: `#[xml(any_attr)]` field must have type `Vec<XmlAnyAttribute>`",
                                    ));
                                }
                                init_vars.push(quote! {
                                    let mut #var_ident: #fty = ::std::vec::Vec::new();
                                });
                                any_attr_var = Some(var_ident.clone());
                                finalize_fields.push(quote! {
                                    #field_ident: #var_ident,
                                });
                            }
                            FieldKind::AnyElement => {
                                if any_element_var.is_some() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(any_element)]` field",
                                    ));
                                }
                                if vec_inner(fty).is_none() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: `#[xml(any_element)]` field must have type `Vec<XmlAnyElement>`",
                                    ));
                                }
                                init_vars.push(quote! {
                                    let mut #var_ident: #fty = ::std::vec::Vec::new();
                                });
                                any_element_var = Some(var_ident.clone());
                                finalize_fields.push(quote! {
                                    #field_ident: #var_ident,
                                });
                            }
                            FieldKind::Choice => {
                                if let Some(inner_ty) = option_inner(fty) {
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#inner_ty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if !__matched && <#inner_ty as #krate::XmlChoiceDeserialize>::matches_choice_element(
                                        &__child.local_name,
                                        __child.namespace_uri.as_deref(),
                                    ) {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML choice element.",
                                            ));
                                        }
                                        let __parsed = <#inner_ty as #krate::XmlChoiceDeserialize>::deserialize_xml_choice(__session, &__child)?;
                                        #var_ident = ::core::option::Option::Some(__parsed);
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident,
                                    });
                                } else if let Some(item_ty) = vec_inner(fty) {
                                    init_vars.push(quote! {
                                        let mut #var_ident: #fty = ::std::vec::Vec::new();
                                    });
                                    child_arms.push(quote! {
                                    if !__matched && <#item_ty as #krate::XmlChoiceDeserialize>::matches_choice_element(
                                        &__child.local_name,
                                        __child.namespace_uri.as_deref(),
                                    ) {
                                        let __next_len = #var_ident.len().saturating_add(1);
                                        __session.check_collection_len(__next_len)?;
                                        let __elem = <#item_ty as #krate::XmlChoiceDeserialize>::deserialize_xml_choice(__session, &__child)?;
                                        #var_ident.push(__elem);
                                        __matched = true;
                                    }
                                });
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident,
                                    });
                                } else {
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if !__matched && <#fty as #krate::XmlChoiceDeserialize>::matches_choice_element(
                                        &__child.local_name,
                                        __child.namespace_uri.as_deref(),
                                    ) {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML choice element.",
                                            ));
                                        }
                                        let __parsed = <#fty as #krate::XmlChoiceDeserialize>::deserialize_xml_choice(__session, &__child)?;
                                        #var_ident = ::core::option::Option::Some(__parsed);
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    if fattrs.default {
                                        finalize_fields.push(quote! {
                                            #field_ident: #var_ident.unwrap_or_default(),
                                        });
                                    } else {
                                        finalize_fields.push(quote! {
                                        #field_ident: match #var_ident {
                                            ::core::option::Option::Some(__v) => __v,
                                            ::core::option::Option::None => {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                                    "Missing required XML choice element.",
                                                ));
                                            }
                                        },
                                    });
                                    }
                                }
                            }
                            FieldKind::Custom => {
                                if !seen_child_keys.insert((wire.clone(), ns_key)) {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        format!(
                                            "CXMLG011: duplicate XML element wire name `{wire}` in struct"
                                        ),
                                    ));
                                }
                                if let Some(inner_ty) = option_inner(fty) {
                                    let nillable = fattrs.nillable;
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if __child.local_name == #wire && #child_ns_cond {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil {
                                            if !#nillable && __session.options().strict_xsi_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::NilViolation,
                                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                                ));
                                            }
                                            __session.verify_nil_empty()?;
                                            #var_ident = ::core::option::Option::Some(::core::option::Option::None);
                                        } else {
                                            let __parsed = <#inner_ty as #krate::XmlCustomSerializable>::read_xml_custom(__session, &__child)?;
                                            #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                                        }
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident.flatten(),
                                    });
                                } else {
                                    let nillable = fattrs.nillable;
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if __child.local_name == #wire && #child_ns_cond {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil && !#nillable {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::NilViolation,
                                                "xsi:nil='true' is not permitted on non-nillable element.",
                                            ));
                                        }
                                        let __parsed = <#fty as #krate::XmlCustomSerializable>::read_xml_custom(__session, &__child)?;
                                        #var_ident = ::core::option::Option::Some(__parsed);
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    if fattrs.default {
                                        finalize_fields.push(quote! {
                                            #field_ident: #var_ident.unwrap_or_default(),
                                        });
                                    } else {
                                        finalize_fields.push(quote! {
                                        #field_ident: match #var_ident {
                                            ::core::option::Option::Some(__v) => __v,
                                            ::core::option::Option::None => {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                                    "Missing required XML element.",
                                                ));
                                            }
                                        },
                                    });
                                    }
                                }
                            }
                            FieldKind::Attr => {
                                if !seen_attr_keys.insert((wire.clone(), ns_key)) {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        format!(
                                            "CXMLG011: duplicate XML attribute wire name `{wire}` in struct"
                                        ),
                                    ));
                                }
                                init_vars.push(quote! {
                                let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                let mut #seen_ident: bool = false;
                            });
                                if let Some(inner_ty) = option_inner(fty) {
                                    attr_arms.push(quote! {
                                    if __attr.local_name == #wire && #ns_cond {
                                        if #seen_ident {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML attribute.",
                                            ));
                                        }
                                        let __parsed = <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                            __attr.value.as_str(),
                                            __session.options(),
                                        )?;
                                        #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident.flatten(),
                                    });
                                } else {
                                    attr_arms.push(quote! {
                                    if __attr.local_name == #wire && #ns_cond {
                                        if #seen_ident {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML attribute.",
                                            ));
                                        }
                                        let __parsed = <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                            __attr.value.as_str(),
                                            __session.options(),
                                        )?;
                                        #var_ident = ::core::option::Option::Some(__parsed);
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    if fattrs.default {
                                        finalize_fields.push(quote! {
                                            #field_ident: #var_ident.unwrap_or_default(),
                                        });
                                    } else {
                                        finalize_fields.push(quote! {
                                        #field_ident: match #var_ident {
                                            ::core::option::Option::Some(__v) => __v,
                                            ::core::option::Option::None => {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                                    "Missing required XML attribute.",
                                                ));
                                            }
                                        },
                                    });
                                    }
                                }
                            }
                            FieldKind::Text => {
                                if text_arm.is_some() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(text)]` field",
                                    ));
                                }
                                init_vars.push(quote! {
                                    let mut #var_ident = #krate::ScrubbedString::new();
                                    let mut #seen_ident: bool = false;
                                });
                                text_arm = Some(quote! {
                                    let __next_len = #var_ident.len().saturating_add(__text.len());
                                    if __next_len > __session.options().max_text_bytes {
                                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                            #krate::XmlSerializerErrorKind::LimitExceeded,
                                            "Element text exceeds max_text_bytes.",
                                        ));
                                    }
                                    #var_ident.push_str(__text.as_str());
                                    #seen_ident = true;
                                });
                                if let Some(inner_ty) = option_inner(fty) {
                                    finalize_fields.push(quote! {
                                    #field_ident: if #seen_ident {
                                        ::core::option::Option::Some(
                                            <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                                #var_ident.as_str(),
                                                __session.options(),
                                            )?
                                        )
                                    } else {
                                        ::core::option::Option::None
                                    },
                                });
                                } else if fattrs.default {
                                    finalize_fields.push(quote! {
                                        #field_ident: if #seen_ident {
                                            <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                                #var_ident.as_str(),
                                                __session.options(),
                                            )?
                                        } else {
                                            ::core::default::Default::default()
                                        },
                                    });
                                } else {
                                    finalize_fields.push(quote! {
                                    #field_ident: <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                        #var_ident.as_str(),
                                        __session.options(),
                                    )?,
                                });
                                }
                            }
                            FieldKind::Child => {
                                if !seen_child_keys.insert((wire.clone(), ns_key)) {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        format!(
                                            "CXMLG011: duplicate XML element wire name `{wire}` in struct"
                                        ),
                                    ));
                                }
                                if let Some(inner_ty) = option_inner(fty) {
                                    let nillable = fattrs.nillable;
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if __child.local_name == #wire && #child_ns_cond {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil {
                                            if !#nillable && __session.options().strict_xsi_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::NilViolation,
                                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                                ));
                                            }
                                            __session.verify_nil_empty()?;
                                            #var_ident = ::core::option::Option::Some(::core::option::Option::None);
                                        } else {
                                            let __parsed = <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__child)?;
                                            #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                                        }
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident.flatten(),
                                    });
                                } else if let Some(item_ty) = vec_inner(fty) {
                                    if let Some(item_name) = &fattrs.item {
                                        init_vars.push(quote! {
                                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                                            let mut #seen_ident: bool = false;
                                        });
                                        child_arms.push(quote! {
                                        if __child.local_name == #wire && #child_ns_cond {
                                            if #seen_ident && __session.options().reject_duplicate_elements {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                                    "Duplicate XML wrapper element.",
                                                ));
                                            }
                                            if __child.is_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::NilViolation,
                                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                                ));
                                            }
                                            while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                                                match __ev {
                                                    #krate::ChildEvent::StartElement(__inner) => {
                                                        if __inner.local_name != #item_name {
                                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                                #krate::XmlSerializerErrorKind::UnexpectedElement,
                                                                "Unexpected item element inside wrapped XML collection.",
                                                            ));
                                                        }
                                                        let __next_len = #var_ident.len().saturating_add(1);
                                                        __session.check_collection_len(__next_len)?;
                                                        let __elem = <#item_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__inner)?;
                                                        #var_ident.push(__elem);
                                                    }
                                                    #krate::ChildEvent::Text(__t) => {
                                                        if !#krate::is_only_xml_whitespace(__t.as_str()) {
                                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                                #krate::XmlSerializerErrorKind::InvalidScalar,
                                                                "Unexpected character data inside wrapped XML collection.",
                                                            ));
                                                        }
                                                    }
                                                    #krate::ChildEvent::EndElement => break,
                                                }
                                            }
                                            #seen_ident = true;
                                            __matched = true;
                                        }
                                    });
                                    } else {
                                        init_vars.push(quote! {
                                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                                        });
                                        child_arms.push(quote! {
                                        if __child.local_name == #wire && #child_ns_cond {
                                            if __child.is_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::NilViolation,
                                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                                ));
                                            }
                                            let __next_len = #var_ident.len().saturating_add(1);
                                            __session.check_collection_len(__next_len)?;
                                            let __elem = <#item_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__child)?;
                                            #var_ident.push(__elem);
                                            __matched = true;
                                        }
                                    });
                                    }
                                    finalize_fields.push(quote! {
                                        #field_ident: #var_ident,
                                    });
                                } else {
                                    let nillable = fattrs.nillable;
                                    init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                    child_arms.push(quote! {
                                    if __child.local_name == #wire && #child_ns_cond {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil && !#nillable {
                                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                #krate::XmlSerializerErrorKind::NilViolation,
                                                "xsi:nil='true' is not permitted on non-nillable element.",
                                            ));
                                        }
                                        let __parsed = <#fty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__child)?;
                                        #var_ident = ::core::option::Option::Some(__parsed);
                                        #seen_ident = true;
                                        __matched = true;
                                    }
                                });
                                    if fattrs.default {
                                        finalize_fields.push(quote! {
                                            #field_ident: #var_ident.unwrap_or_default(),
                                        });
                                    } else {
                                        finalize_fields.push(quote! {
                                        #field_ident: match #var_ident {
                                            ::core::option::Option::Some(__v) => __v,
                                            ::core::option::Option::None => {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                                    "Missing required XML element.",
                                                ));
                                            }
                                        },
                                    });
                                    }
                                }
                            }
                        }
                        parsed_fields.push((idx, field_ident, &field.ty, fattrs, wire));
                    }

                    let reject_unknown_expr = match container.unknown_policy {
                        UnknownPolicy::Deny => quote!(true),
                        UnknownPolicy::Allow => quote!(false),
                        UnknownPolicy::Inherit => quote!(
                            __session.options().unmapped_member_handling == #krate::XmlUnmappedMemberHandling::Disallow
                        ),
                    };

                    let text_branch = match text_arm {
                        Some(t) => t,
                        None => quote! {
                            if !#krate::is_only_xml_whitespace(__text.as_str()) {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::InvalidScalar,
                                    "Unexpected non-whitespace character data.",
                                ));
                            }
                        },
                    };

                    let unmatched_attr_branch = match any_attr_var {
                        Some(ref v) => quote! {
                            let __next_len = #v.len().saturating_add(1);
                            __session.check_collection_len(__next_len)?;
                            #v.push(#krate::XmlAnyAttribute {
                                prefix: __attr.prefix.clone(),
                                local_name: __attr.local_name.clone(),
                                namespace_uri: __attr.namespace_uri.clone(),
                                value: __attr.value.clone(),
                            });
                        },
                        None => quote! {
                            if __reject_unknown {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::UnexpectedAttribute,
                                    "Unexpected XML attribute.",
                                ));
                            }
                        },
                    };

                    let unmatched_child_branch = match any_element_var {
                        Some(ref v) => quote! {
                            let __next_len = #v.len().saturating_add(1);
                            __session.check_collection_len(__next_len)?;
                            let __any_el = __session.read_any_element(&__child)?;
                            #v.push(__any_el);
                        },
                        None => quote! {
                            if __reject_unknown {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                                    "Unexpected XML element.",
                                ));
                            }
                            __session.skip_element()?;
                        },
                    };

                    let fast_impl =
                        build_fast_deserialize_methods(&krate, &container, &parsed_fields);
                    let session_impl =
                        build_session_deserialize_methods(&krate, &container, &parsed_fields);

                    Ok(quote! {
                        impl #impl_generics #krate::XmlDeserialize for #ident #ty_generics #where_clause {
                            fn xml_root_name() -> ::core::option::Option<&'static str> {
                                #root_name_expr
                            }

                            fn xml_namespace() -> ::core::option::Option<&'static str> {
                                #ns_expr
                            }

                            fn deserialize_xml_element(
                                __session: &mut #krate::XmlReadSession<'_>,
                                __start: &#krate::StartTagInfo,
                            ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                                if __start.is_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                let __reject_unknown: bool = #reject_unknown_expr;
                                #(#init_vars)*

                                for __attr in &__start.attributes {
                                    if __attr.namespace_uri.as_deref() == ::core::option::Option::Some(#krate::XSI_NS_URI) {
                                        continue;
                                    }
                                    if __session.options().preserve_references
                                        && __attr.namespace_uri.as_deref() == ::core::option::Option::Some(#krate::SERIALIZATION_NS_URI)
                                    {
                                        continue;
                                    }
                                    let __attr_ns = __attr.namespace_uri.as_deref();
                                    let mut __matched = false;
                                    #(#attr_arms)*
                                    if !__matched {
                                        #unmatched_attr_branch
                                    }
                                }

                                while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                                    match __ev {
                                        #krate::ChildEvent::StartElement(__child) => {
                                            let mut __matched = false;
                                            #(#child_arms)*
                                            if !__matched {
                                                #unmatched_child_branch
                                            }
                                        }
                                        #krate::ChildEvent::Text(__text) => {
                                            #text_branch
                                        }
                                        #krate::ChildEvent::EndElement => break,
                                    }
                                }

                                ::core::result::Result::Ok(Self {
                                    #(#finalize_fields)*
                                })
                            }

                            #fast_impl
                            #session_impl
                        }
                    })
                }
                Fields::Unnamed(unnamed) if unnamed.unnamed.len() == 1 => {
                    let inner_ty = match unnamed.unnamed.first() {
                        Some(f) => &f.ty,
                        None => return Err(syn::Error::new_spanned(input, "missing tuple field")),
                    };
                    Ok(quote! {
                        impl #impl_generics #krate::XmlDeserialize for #ident #ty_generics #where_clause {
                            fn xml_root_name() -> ::core::option::Option<&'static str> {
                                #root_name_expr
                            }

                            fn xml_namespace() -> ::core::option::Option<&'static str> {
                                #ns_expr
                            }

                            fn deserialize_xml_element(
                                __session: &mut #krate::XmlReadSession<'_>,
                                __start: &#krate::StartTagInfo,
                            ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                                let __inner = <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, __start)?;
                                ::core::result::Result::Ok(Self(__inner))
                            }
                        }
                    })
                }
                _ => Err(syn::Error::new_spanned(
                    input,
                    "XmlDeserialize supports named structs and single-field tuple structs",
                )),
            }
        }
        Data::Enum(data) => {
            if data.variants.is_empty() {
                return Err(syn::Error::new_spanned(
                    input,
                    "CXMLG007: XML enum must define at least one variant",
                ));
            }
            let mut seen_variant_keys: HashSet<(String, String)> = HashSet::new();
            for v in &data.variants {
                let vattrs = VariantAttrs::parse(&v.attrs)?;
                let wire = vattrs.rename.unwrap_or_else(|| v.ident.to_string());
                let ns_key = if container.polymorphic {
                    String::new()
                } else {
                    vattrs.namespace.unwrap_or_default()
                };
                if !seen_variant_keys.insert((wire.clone(), ns_key)) {
                    return Err(syn::Error::new_spanned(
                        v,
                        format!("CXMLG006: ambiguous duplicate XML wire name `{wire}` on enum"),
                    ));
                }
            }

            let all_unit = data
                .variants
                .iter()
                .all(|v| matches!(v.fields, Fields::Unit));

            if all_unit && !container.polymorphic && !container.choice {
                let mut arms = Vec::new();
                for v in &data.variants {
                    let vident = &v.ident;
                    let vattrs = VariantAttrs::parse(&v.attrs)?;
                    let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                    arms.push(quote! {
                        #wire => ::core::result::Result::Ok(Self::#vident),
                    });
                }
                return Ok(quote! {
                    impl #impl_generics #krate::XmlScalarDeserialize for #ident #ty_generics #where_clause {
                        fn from_xml_scalar(
                            __value: &str,
                            _options: &#krate::XmlSerializerOptions,
                        ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                            match __value {
                                #(#arms)*
                                _ => ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::InvalidEnumVariant,
                                    "Unknown XML enum variant.",
                                )),
                            }
                        }
                    }

                    impl #impl_generics #krate::XmlDeserialize for #ident #ty_generics #where_clause {
                        fn xml_root_name() -> ::core::option::Option<&'static str> {
                            #root_name_expr
                        }

                        fn xml_namespace() -> ::core::option::Option<&'static str> {
                            #ns_expr
                        }

                        fn deserialize_xml_element(
                            __session: &mut #krate::XmlReadSession<'_>,
                            __start: &#krate::StartTagInfo,
                        ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                            if __start.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable enum.",
                                ));
                            }
                            let __text = __session.read_text_to_end()?;
                            <Self as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                __text.as_str(),
                                __session.options(),
                            )
                        }
                    }
                });
            }

            if container.polymorphic {
                let disc = container.discriminator.as_deref().unwrap_or("xsi:type");
                let extract_disc = if disc == "xsi:type" {
                    quote! {
                        __start.attributes.iter().find(|__a| {
                            __a.namespace_uri.as_deref() == ::core::option::Option::Some(#krate::XSI_NS_URI)
                                && __a.local_name == "type"
                        })
                    }
                } else {
                    quote! {
                        __start.attributes.iter().find(|__a| {
                            match &__a.prefix {
                                ::core::option::Option::Some(__p) => {
                                    let __q = format!("{__p}:{}", __a.local_name);
                                    __q == #disc
                                }
                                ::core::option::Option::None => __a.local_name == #disc,
                            }
                        })
                    }
                };
                let mut arms = Vec::new();
                for v in &data.variants {
                    let vident = &v.ident;
                    let vattrs = VariantAttrs::parse(&v.attrs)?;
                    let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                    match &v.fields {
                        Fields::Unit => arms.push(quote! {
                            #wire => {
                                let _ = __session.read_text_to_end()?;
                                ::core::result::Result::Ok(Self::#vident)
                            }
                        }),
                        Fields::Unnamed(u) if u.unnamed.len() == 1 => {
                            let inner_ty = match u.unnamed.first() {
                                Some(f) => &f.ty,
                                None => {
                                    return Err(syn::Error::new_spanned(v, "missing tuple field"));
                                }
                            };
                            arms.push(quote! {
                                #wire => {
                                    let __inner = <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, __start)?;
                                    ::core::result::Result::Ok(Self::#vident(__inner))
                                }
                            });
                        }
                        _ => {
                            return Err(syn::Error::new_spanned(
                                v,
                                "polymorphic enum variants must be unit or single-field tuple variants",
                            ));
                        }
                    }
                }
                return Ok(quote! {
                    impl #impl_generics #krate::XmlDeserialize for #ident #ty_generics #where_clause {
                        fn xml_root_name() -> ::core::option::Option<&'static str> {
                            #root_name_expr
                        }

                        fn xml_namespace() -> ::core::option::Option<&'static str> {
                            #ns_expr
                        }

                        fn deserialize_xml_element(
                            __session: &mut #krate::XmlReadSession<'_>,
                            __start: &#krate::StartTagInfo,
                        ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                            if __start.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable polymorphic element.",
                                ));
                            }
                            let __disc_attr = #extract_disc.ok_or_else(|| {
                                #krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::UnknownPolymorphicType,
                                    "Missing required polymorphic discriminator attribute.",
                                )
                            })?;
                            let __raw = __disc_attr.value.as_str();
                            let __local = match __raw.split_once(':') {
                                ::core::option::Option::Some((_p, __l)) => __l,
                                ::core::option::Option::None => __raw,
                            };
                            match __local {
                                #(#arms)*
                                _ => ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::UnknownPolymorphicType,
                                    "Disallowed or unknown polymorphic XML type discriminator.",
                                )),
                            }
                        }
                    }
                });
            }

            let mut arms = Vec::new();
            let mut choice_match_checks = Vec::new();
            let mut choice_decode_arms = Vec::new();
            for v in &data.variants {
                let vident = &v.ident;
                let vattrs = VariantAttrs::parse(&v.attrs)?;
                let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                let ns_cond = match vattrs.namespace.as_deref() {
                    Some("") => quote!(__child.namespace_uri.is_none()),
                    Some(ns) => {
                        quote!(__child.namespace_uri.as_deref() == ::core::option::Option::Some(#ns))
                    }
                    None => quote!(true),
                };
                let choice_ns_match = match vattrs.namespace.as_deref() {
                    Some("") => quote!(__ns.is_none()),
                    Some(ns) => quote!(__ns == ::core::option::Option::Some(#ns)),
                    None => quote!(true),
                };
                choice_match_checks.push(quote! {
                    if __local_name == #wire && #choice_ns_match {
                        return true;
                    }
                });
                match &v.fields {
                    Fields::Unit => {
                        arms.push(quote! {
                            if __child.local_name == #wire && #ns_cond {
                                let _ = __session.read_text_to_end()?;
                                __result = ::core::option::Option::Some(Self::#vident);
                                __matched = true;
                            }
                        });
                        choice_decode_arms.push(quote! {
                            if __child.local_name == #wire && #ns_cond {
                                let _ = __session.read_text_to_end()?;
                                return ::core::result::Result::Ok(Self::#vident);
                            }
                        });
                    }
                    Fields::Unnamed(u) if u.unnamed.len() == 1 => {
                        let inner_ty = match u.unnamed.first() {
                            Some(f) => &f.ty,
                            None => return Err(syn::Error::new_spanned(v, "missing tuple field")),
                        };
                        arms.push(quote! {
                            if __child.local_name == #wire && #ns_cond {
                                let __inner = <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__child)?;
                                __result = ::core::option::Option::Some(Self::#vident(__inner));
                                __matched = true;
                            }
                        });
                        choice_decode_arms.push(quote! {
                            if __child.local_name == #wire && #ns_cond {
                                let __inner = <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, __child)?;
                                return ::core::result::Result::Ok(Self::#vident(__inner));
                            }
                        });
                    }
                    _ => {
                        return Err(syn::Error::new_spanned(
                            v,
                            "CXMLG011: XML union/choice enum variants must be unit or single-field tuple variants",
                        ));
                    }
                }
            }

            let choice_impl = if container.choice {
                quote! {
                    impl #impl_generics #krate::XmlChoiceDeserialize for #ident #ty_generics #where_clause {
                        fn matches_choice_element(
                            __local_name: &str,
                            __ns: ::core::option::Option<&str>,
                        ) -> bool {
                            #(#choice_match_checks)*
                            false
                        }

                        fn deserialize_xml_choice(
                            __session: &mut #krate::XmlReadSession<'_>,
                            __child: &#krate::StartTagInfo,
                        ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                            if __child.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable choice element.",
                                ));
                            }
                            #(#choice_decode_arms)*
                            ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                #krate::XmlSerializerErrorKind::InvalidEnumVariant,
                                "Unknown XML choice variant element.",
                            ))
                        }
                    }
                }
            } else {
                quote!()
            };

            Ok(quote! {
                #choice_impl

                impl #impl_generics #krate::XmlDeserialize for #ident #ty_generics #where_clause {
                    fn xml_root_name() -> ::core::option::Option<&'static str> {
                        #root_name_expr
                    }

                    fn xml_namespace() -> ::core::option::Option<&'static str> {
                        #ns_expr
                    }

                    fn deserialize_xml_element(
                        __session: &mut #krate::XmlReadSession<'_>,
                        __start: &#krate::StartTagInfo,
                    ) -> ::core::result::Result<Self, #krate::XmlSerializerError> {
                        if __start.is_nil {
                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                #krate::XmlSerializerErrorKind::NilViolation,
                                "xsi:nil='true' is not permitted on non-nillable union element.",
                            ));
                        }
                        let mut __result: ::core::option::Option<Self> = ::core::option::Option::None;
                        while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                            match __ev {
                                #krate::ChildEvent::StartElement(__child) => {
                                    if __result.is_some() {
                                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                            #krate::XmlSerializerErrorKind::DuplicateMember,
                                            "Expected exactly one variant element inside XML union.",
                                        ));
                                    }
                                    let mut __matched = false;
                                    #(#arms)*
                                    if !__matched {
                                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                            #krate::XmlSerializerErrorKind::InvalidEnumVariant,
                                            "Unknown XML union variant element.",
                                        ));
                                    }
                                }
                                #krate::ChildEvent::Text(__t) => {
                                    if !#krate::is_only_xml_whitespace(__t.as_str()) {
                                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                            #krate::XmlSerializerErrorKind::InvalidScalar,
                                            "Unexpected character data inside XML union element.",
                                        ));
                                    }
                                }
                                #krate::ChildEvent::EndElement => break,
                            }
                        }
                        match __result {
                            ::core::option::Option::Some(__v) => ::core::result::Result::Ok(__v),
                            ::core::option::Option::None => ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                "Missing variant element inside XML union.",
                            )),
                        }
                    }
                }
            })
        }
        Data::Union(_) => Err(syn::Error::new_spanned(
            input,
            "XmlDeserialize cannot be derived for Rust unions",
        )),
    }
}

fn build_fast_deserialize_methods(
    krate: &syn::Path,
    container: &ContainerAttrs,
    fields: &[(usize, &syn::Ident, &Type, FieldAttrs, String)],
) -> TokenStream {
    if container.prefix.is_some() {
        return quote!();
    }
    for (_, _, _, fattrs, wire) in fields {
        if fattrs.kind == FieldKind::Skip {
            continue;
        }
        if field_uses_tier2_only(fattrs.kind) {
            return quote!();
        }
        if fattrs.prefix.is_some() {
            return quote!();
        }
        if fattrs.kind == FieldKind::Attr
            && fattrs.namespace.as_deref().is_some_and(|s| !s.is_empty())
        {
            return quote!();
        }
        if fattrs.kind != FieldKind::Text && !is_ascii_ncname_str(wire) {
            return quote!();
        }
        if let Some(ref item) = fattrs.item
            && !is_ascii_ncname_str(item)
        {
            return quote!();
        }
    }

    let mut init_vars = Vec::new();
    let mut attr_arms = Vec::new();
    let mut child_arms = Vec::new();
    let mut text_arm = None;
    let mut finalize_fields = Vec::new();
    let mut has_attr_fields = false;

    for (idx, field_ident, fty, fattrs, wire) in fields {
        let var_ident = format_ident!("__field_{idx}");
        let seen_ident = format_ident!("__seen_{idx}");
        let child_ns_cond = match fattrs.namespace.as_deref() {
            Some("") => quote!(__child.default_ns_in_scope.is_none()),
            Some(ns) => {
                quote!(__child.default_ns_in_scope == ::core::option::Option::Some(#ns))
            }
            None => quote!(true),
        };

        match fattrs.kind {
            FieldKind::Skip => {
                finalize_fields.push(quote! {
                    #field_ident: ::core::default::Default::default(),
                });
            }
            FieldKind::Choice
            | FieldKind::AnyElement
            | FieldKind::AnyAttr
            | FieldKind::Xmlns
            | FieldKind::Custom => {}
            FieldKind::Attr => {
                has_attr_fields = true;
                init_vars.push(quote! {
                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                    let mut #seen_ident: bool = false;
                });
                if let Some(inner_ty) = option_inner(fty) {
                    attr_arms.push(quote! {
                        #wire => {
                            if #seen_ident {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML attribute.",
                                ));
                            }
                            let __opts = __reader.options();
                            let __vstr = __reader.attr_value(__attr)?;
                            let __parsed = <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                __vstr,
                                __opts,
                            )?;
                            #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                            #seen_ident = true;
                        }
                    });
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident.flatten(),
                    });
                } else {
                    attr_arms.push(quote! {
                        #wire => {
                            if #seen_ident {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML attribute.",
                                ));
                            }
                            let __opts = __reader.options();
                            let __vstr = __reader.attr_value(__attr)?;
                            let __parsed = <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                __vstr,
                                __opts,
                            )?;
                            #var_ident = ::core::option::Option::Some(__parsed);
                            #seen_ident = true;
                        }
                    });
                    if fattrs.default {
                        finalize_fields.push(quote! {
                            #field_ident: #var_ident.unwrap_or_default(),
                        });
                    } else {
                        finalize_fields.push(quote! {
                            #field_ident: match #var_ident {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                        "Missing required XML attribute.",
                                    ));
                                }
                            },
                        });
                    }
                }
            }
            FieldKind::Text => {
                init_vars.push(quote! {
                    let mut #var_ident = #krate::ScrubbedString::new();
                    let mut #seen_ident: bool = false;
                });
                text_arm = Some(quote! {
                    let __opts = __reader.options();
                    let __tstr = __reader.normalize_text(__raw, __esc)?;
                    let __next_len = #var_ident.len().saturating_add(__tstr.len());
                    if __next_len > __opts.max_text_bytes {
                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                            #krate::XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    #var_ident.push_str(__tstr);
                    #seen_ident = true;
                });
                if let Some(inner_ty) = option_inner(fty) {
                    finalize_fields.push(quote! {
                        #field_ident: if #seen_ident {
                            ::core::option::Option::Some(
                                <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                    #var_ident.as_str(),
                                    __reader.options(),
                                )?
                            )
                        } else {
                            ::core::option::Option::None
                        },
                    });
                } else if fattrs.default {
                    finalize_fields.push(quote! {
                        #field_ident: if #seen_ident {
                            <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                #var_ident.as_str(),
                                __reader.options(),
                            )?
                        } else {
                            ::core::default::Default::default()
                        },
                    });
                } else {
                    finalize_fields.push(quote! {
                        #field_ident: <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                            #var_ident.as_str(),
                            __reader.options(),
                        )?,
                    });
                }
            }
            FieldKind::Child => {
                if let Some(inner_ty) = option_inner(fty) {
                    let nillable = fattrs.nillable;
                    init_vars.push(quote! {
                        let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                        let mut #seen_ident: bool = false;
                    });
                    child_arms.push(quote! {
                        #wire if #child_ns_cond => {
                            if #seen_ident && __reader.options().reject_duplicate_elements {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML element.",
                                ));
                            }
                            if __child.is_nil {
                                if !#nillable && __reader.options().strict_xsi_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                if !__reader.verify_nil_empty(__child.local_name, __child.is_empty)? {
                                    return ::core::result::Result::Ok(::core::option::Option::None);
                                }
                                #var_ident = ::core::option::Option::Some(::core::option::Option::None);
                            } else {
                                let __parsed = match <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_fast_body(
                                    __reader,
                                    __child.local_name,
                                    __child.is_empty,
                                    __child.is_nil,
                                    __child.default_ns_in_scope,
                                    __child.xsi_bound_in_scope,
                                )? {
                                    ::core::option::Option::Some(__v) => __v,
                                    ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
                                };
                                #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                            }
                            #seen_ident = true;
                        }
                    });
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident.flatten(),
                    });
                } else if let Some(item_ty) = vec_inner(fty) {
                    if let Some(item_name) = &fattrs.item {
                        init_vars.push(quote! {
                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                            let mut #seen_ident: bool = false;
                        });
                        child_arms.push(quote! {
                            #wire if #child_ns_cond => {
                                if #seen_ident && __reader.options().reject_duplicate_elements {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::DuplicateMember,
                                        "Duplicate XML wrapper element.",
                                    ));
                                }
                                if __child.is_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                if __child.is_empty {
                                    __reader.finish_empty_element();
                                } else {
                                    loop {
                                        match __reader.read_next_child_or_end(
                                            __child.local_name,
                                            __child.default_ns_in_scope,
                                            __child.xsi_bound_in_scope,
                                        )? {
                                            #krate::FastChildOutcome::StartElement(__inner) => {
                                                if __inner.local_name != #item_name {
                                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                        #krate::XmlSerializerErrorKind::UnexpectedElement,
                                                        "Unexpected item element inside wrapped XML collection.",
                                                    ));
                                                }
                                                if #var_ident.len().saturating_add(1) > __reader.options().max_collection_items {
                                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                        #krate::XmlSerializerErrorKind::LimitExceeded,
                                                        "XML collection exceeds max_collection_items.",
                                                    ));
                                                }
                                                let __elem = match <#item_ty as #krate::XmlDeserialize>::deserialize_xml_fast_body(
                                                    __reader,
                                                    __inner.local_name,
                                                    __inner.is_empty,
                                                    __inner.is_nil,
                                                    __inner.default_ns_in_scope,
                                                    __inner.xsi_bound_in_scope,
                                                )? {
                                                    ::core::option::Option::Some(__v) => __v,
                                                    ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
                                                };
                                                #var_ident.push(__elem);
                                            }
                                            #krate::FastChildOutcome::Text { raw: __tr, is_escaped: __te } => {
                                                let __ts = __reader.normalize_text(__tr, __te)?;
                                                if !#krate::is_only_xml_whitespace(__ts) {
                                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                        #krate::XmlSerializerErrorKind::InvalidScalar,
                                                        "Unexpected character data inside wrapped XML collection.",
                                                    ));
                                                }
                                            }
                                            #krate::FastChildOutcome::EndElement => break,
                                            #krate::FastChildOutcome::Decline => return ::core::result::Result::Ok(::core::option::Option::None),
                                        }
                                    }
                                }
                                #seen_ident = true;
                            }
                        });
                    } else {
                        init_vars.push(quote! {
                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                        });
                        child_arms.push(quote! {
                            #wire if #child_ns_cond => {
                                if __child.is_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                if #var_ident.len().saturating_add(1) > __reader.options().max_collection_items {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::LimitExceeded,
                                        "XML collection exceeds max_collection_items.",
                                    ));
                                }
                                let __elem = match <#item_ty as #krate::XmlDeserialize>::deserialize_xml_fast_body(
                                    __reader,
                                    __child.local_name,
                                    __child.is_empty,
                                    __child.is_nil,
                                    __child.default_ns_in_scope,
                                    __child.xsi_bound_in_scope,
                                )? {
                                    ::core::option::Option::Some(__v) => __v,
                                    ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
                                };
                                #var_ident.push(__elem);
                            }
                        });
                    }
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident,
                    });
                } else {
                    let nillable = fattrs.nillable;
                    init_vars.push(quote! {
                        let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                        let mut #seen_ident: bool = false;
                    });
                    let parse_expr = if is_known_scalar_type(fty) {
                        quote! {
                            if __child.has_attrs {
                                return ::core::result::Result::Ok(::core::option::Option::None);
                            }
                            match <#fty as #krate::XmlScalarDeserialize>::read_fast_element(
                                __reader,
                                __child.local_name,
                                __child.is_empty,
                            )? {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
                            }
                        }
                    } else {
                        quote! {
                            match <#fty as #krate::XmlDeserialize>::deserialize_xml_fast_body(
                                __reader,
                                __child.local_name,
                                __child.is_empty,
                                __child.is_nil,
                                __child.default_ns_in_scope,
                                __child.xsi_bound_in_scope,
                            )? {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
                            }
                        }
                    };
                    child_arms.push(quote! {
                        #wire if #child_ns_cond => {
                            if #seen_ident && __reader.options().reject_duplicate_elements {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML element.",
                                ));
                            }
                            if __child.is_nil && !#nillable {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                ));
                            }
                            let __parsed = { #parse_expr };
                            #var_ident = ::core::option::Option::Some(__parsed);
                            #seen_ident = true;
                        }
                    });
                    if fattrs.default {
                        finalize_fields.push(quote! {
                            #field_ident: #var_ident.unwrap_or_default(),
                        });
                    } else {
                        finalize_fields.push(quote! {
                            #field_ident: match #var_ident {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                        "Missing required XML element.",
                                    ));
                                }
                            },
                        });
                    }
                }
            }
        }
    }

    let reject_unknown_expr = match container.unknown_policy {
        UnknownPolicy::Deny => quote!(true),
        UnknownPolicy::Allow => quote!(false),
        UnknownPolicy::Inherit => quote!(
            __reader.options().unmapped_member_handling == #krate::XmlUnmappedMemberHandling::Disallow
        ),
    };

    let attr_loop = if has_attr_fields {
        quote! {
            let __attr_count = __reader.attrs().len();
            let mut __ai = 0usize;
            while __ai < __attr_count {
                let __attr = match __reader.attrs().get(__ai) {
                    ::core::option::Option::Some(&__a) => __a,
                    ::core::option::Option::None => break,
                };
                __ai = __ai.saturating_add(1);
                if __attr.is_xsi {
                    continue;
                }
                match __attr.local_name {
                    #(#attr_arms)*
                    _ => {
                        if __reject_unknown {
                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                #krate::XmlSerializerErrorKind::UnexpectedAttribute,
                                "Unexpected XML attribute.",
                            ));
                        }
                    }
                }
            }
        }
    } else {
        quote! {
            if __reject_unknown && !__reader.attrs().is_empty() {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::UnexpectedAttribute,
                    "Unexpected XML attribute.",
                ));
            }
        }
    };

    let text_branch = match text_arm {
        Some(t) => t,
        None => quote! {
            let __ts = __reader.normalize_text(__raw, __esc)?;
            if !#krate::is_only_xml_whitespace(__ts) {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::InvalidScalar,
                    "Unexpected non-whitespace character data.",
                ));
            }
        },
    };

    quote! {
        #[inline]
        fn deserialize_xml_fast<'__xml>(
            __reader: &mut #krate::FastXmlReader<'__xml>,
            __expected_root: ::core::option::Option<&str>,
            __expected_ns: ::core::option::Option<&str>,
        ) -> ::core::result::Result<::core::option::Option<Self>, #krate::XmlSerializerError> {
            if !__reader.skip_prolog_to_root()? {
                return ::core::result::Result::Ok(::core::option::Option::None);
            }
            let __tag = match __reader.read_start_tag(::core::option::Option::None, false)? {
                #krate::FastStartOutcome::Start(__t) => __t,
                #krate::FastStartOutcome::Decline => return ::core::result::Result::Ok(::core::option::Option::None),
            };
            if let ::core::option::Option::Some(__exp) = __expected_root
                && __tag.local_name != __exp
            {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                    "Root XML element local name does not match expected type.",
                ));
            }
            if let ::core::option::Option::Some(__ens) = __expected_ns
                && __tag.default_ns_in_scope != ::core::option::Option::Some(__ens)
            {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                    "Root XML element namespace does not match expected type.",
                ));
            }
            let __val = match Self::deserialize_xml_fast_body(
                __reader,
                __tag.local_name,
                __tag.is_empty,
                __tag.is_nil,
                __tag.default_ns_in_scope,
                __tag.xsi_bound_in_scope,
            )? {
                ::core::option::Option::Some(__v) => __v,
                ::core::option::Option::None => return ::core::result::Result::Ok(::core::option::Option::None),
            };
            if !__reader.verify_epilog()? {
                return ::core::result::Result::Ok(::core::option::Option::None);
            }
            ::core::result::Result::Ok(::core::option::Option::Some(__val))
        }

        #[inline]
        fn deserialize_xml_fast_body<'__xml>(
            __reader: &mut #krate::FastXmlReader<'__xml>,
            __tag_name: &str,
            __is_empty: bool,
            __is_nil: bool,
            __default_ns: ::core::option::Option<&'__xml str>,
            __xsi_bound: bool,
        ) -> ::core::result::Result<::core::option::Option<Self>, #krate::XmlSerializerError> {
            if __is_nil {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::NilViolation,
                    "xsi:nil='true' is not permitted on non-nillable element.",
                ));
            }
            let __reject_unknown: bool = #reject_unknown_expr;
            #(#init_vars)*
            #attr_loop

            if __is_empty {
                __reader.finish_empty_element();
            } else {
                loop {
                    match __reader.read_next_child_or_end(__tag_name, __default_ns, __xsi_bound)? {
                        #krate::FastChildOutcome::StartElement(__child) => {
                            match __child.local_name {
                                #(#child_arms)*
                                _ => {
                                    if __reject_unknown {
                                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                            #krate::XmlSerializerErrorKind::UnexpectedElement,
                                            "Unexpected XML element.",
                                        ));
                                    }
                                    if !__reader.skip_element_fast(
                                        __child.local_name,
                                        __child.is_empty,
                                        __child.default_ns_in_scope,
                                        __child.xsi_bound_in_scope,
                                    )? {
                                        return ::core::result::Result::Ok(::core::option::Option::None);
                                    }
                                }
                            }
                        }
                        #krate::FastChildOutcome::Text { raw: __raw, is_escaped: __esc } => {
                            #text_branch
                        }
                        #krate::FastChildOutcome::EndElement => break,
                        #krate::FastChildOutcome::Decline => return ::core::result::Result::Ok(::core::option::Option::None),
                    }
                }
            }

            ::core::result::Result::Ok(::core::option::Option::Some(Self {
                #(#finalize_fields)*
            }))
        }
    }
}

fn build_session_deserialize_methods(
    krate: &syn::Path,
    container: &ContainerAttrs,
    fields: &[(usize, &syn::Ident, &Type, FieldAttrs, String)],
) -> TokenStream {
    for (_, _, _, fattrs, _) in fields {
        if field_uses_tier2_only(fattrs.kind) {
            return quote!();
        }
    }
    let mut init_vars = Vec::new();
    let mut attr_arms = Vec::new();
    let mut child_arms = Vec::new();
    let mut text_arm = None;
    let mut finalize_fields = Vec::new();

    for (idx, field_ident, fty, fattrs, wire) in fields {
        let var_ident = format_ident!("__field_{idx}");
        let seen_ident = format_ident!("__seen_{idx}");
        let attr_ns_cond = match fattrs.namespace.as_deref() {
            Some("") => quote!(__ans.is_none()),
            Some(ns) => quote!(__ans == ::core::option::Option::Some(#ns)),
            None => quote!(true),
        };
        let child_ns_cond = match fattrs.namespace.as_deref() {
            Some("") => quote!(__session.current_namespace_uri().is_none()),
            Some(ns) => {
                quote!(__session.current_namespace_uri() == ::core::option::Option::Some(#ns))
            }
            None => quote!(true),
        };

        match fattrs.kind {
            FieldKind::Skip => {
                finalize_fields.push(quote! {
                    #field_ident: ::core::default::Default::default(),
                });
            }
            FieldKind::Choice
            | FieldKind::AnyElement
            | FieldKind::AnyAttr
            | FieldKind::Xmlns
            | FieldKind::Custom => {}
            FieldKind::Attr => {
                init_vars.push(quote! {
                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                    let mut #seen_ident: bool = false;
                });
                if let Some(inner_ty) = option_inner(fty) {
                    attr_arms.push(quote! {
                        #wire if #attr_ns_cond => {
                            if #seen_ident {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML attribute.",
                                ));
                            }
                            let __parsed = <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                __av,
                                __session.options(),
                            )?;
                            #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                            #seen_ident = true;
                        }
                    });
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident.flatten(),
                    });
                } else {
                    attr_arms.push(quote! {
                        #wire if #attr_ns_cond => {
                            if #seen_ident {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML attribute.",
                                ));
                            }
                            let __parsed = <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                __av,
                                __session.options(),
                            )?;
                            #var_ident = ::core::option::Option::Some(__parsed);
                            #seen_ident = true;
                        }
                    });
                    if fattrs.default {
                        finalize_fields.push(quote! {
                            #field_ident: #var_ident.unwrap_or_default(),
                        });
                    } else {
                        finalize_fields.push(quote! {
                            #field_ident: match #var_ident {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                        "Missing required XML attribute.",
                                    ));
                                }
                            },
                        });
                    }
                }
            }
            FieldKind::Text => {
                init_vars.push(quote! {
                    let mut #var_ident = #krate::ScrubbedString::new();
                    let mut #seen_ident: bool = false;
                });
                text_arm = Some(quote! {
                    let __next_len = #var_ident.len().saturating_add(__ts.len());
                    if __next_len > __session.options().max_text_bytes {
                        return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                            #krate::XmlSerializerErrorKind::LimitExceeded,
                            "Element text exceeds max_text_bytes.",
                        ));
                    }
                    #var_ident.push_str(__ts);
                    #seen_ident = true;
                });
                if let Some(inner_ty) = option_inner(fty) {
                    finalize_fields.push(quote! {
                        #field_ident: if #seen_ident {
                            ::core::option::Option::Some(
                                <#inner_ty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                    #var_ident.as_str(),
                                    __session.options(),
                                )?
                            )
                        } else {
                            ::core::option::Option::None
                        },
                    });
                } else if fattrs.default {
                    finalize_fields.push(quote! {
                        #field_ident: if #seen_ident {
                            <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                                #var_ident.as_str(),
                                __session.options(),
                            )?
                        } else {
                            ::core::default::Default::default()
                        },
                    });
                } else {
                    finalize_fields.push(quote! {
                        #field_ident: <#fty as #krate::XmlScalarDeserialize>::from_xml_scalar(
                            #var_ident.as_str(),
                            __session.options(),
                        )?,
                    });
                }
            }
            FieldKind::Child => {
                if let Some(inner_ty) = option_inner(fty) {
                    let nillable = fattrs.nillable;
                    init_vars.push(quote! {
                        let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                        let mut #seen_ident: bool = false;
                    });
                    child_arms.push(quote! {
                        #wire if #child_ns_cond => {
                            if #seen_ident && __session.options().reject_duplicate_elements {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML element.",
                                ));
                            }
                            if __child.is_nil {
                                if !#nillable && __session.options().strict_xsi_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                __session.verify_nil_empty()?;
                                #var_ident = ::core::option::Option::Some(::core::option::Option::None);
                            } else {
                                let __parsed = match <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_session_body(__session, __child.is_nil)? {
                                    ::core::option::Option::Some(__v) => __v,
                                    ::core::option::Option::None => {
                                        let __st = __session.materialize_current_start_tag(__child);
                                        <#inner_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__st)?
                                    }
                                };
                                #var_ident = ::core::option::Option::Some(::core::option::Option::Some(__parsed));
                            }
                            #seen_ident = true;
                        }
                    });
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident.flatten(),
                    });
                } else if let Some(item_ty) = vec_inner(fty) {
                    if let Some(item_name) = &fattrs.item {
                        init_vars.push(quote! {
                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                            let mut #seen_ident: bool = false;
                        });
                        child_arms.push(quote! {
                            #wire if #child_ns_cond => {
                                if #seen_ident && __session.options().reject_duplicate_elements {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::DuplicateMember,
                                        "Duplicate XML wrapper element.",
                                    ));
                                }
                                if __child.is_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                while let ::core::option::Option::Some(__ev2) = __session.next_child_or_end_borrowed()? {
                                    match __ev2 {
                                        #krate::SessionChildEvent::StartElement(__inner) => {
                                            if __inner.local_name != #item_name {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                                                    "Unexpected item element inside wrapped XML collection.",
                                                ));
                                            }
                                            let __next_len = #var_ident.len().saturating_add(1);
                                            __session.check_collection_len(__next_len)?;
                                            let __elem = match <#item_ty as #krate::XmlDeserialize>::deserialize_xml_session_body(__session, __inner.is_nil)? {
                                                ::core::option::Option::Some(__v) => __v,
                                                ::core::option::Option::None => {
                                                    let __st = __session.materialize_current_start_tag(__inner);
                                                    <#item_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__st)?
                                                }
                                            };
                                            #var_ident.push(__elem);
                                        }
                                        #krate::SessionChildEvent::TextBorrowed(__tr) => {
                                            if !#krate::is_only_xml_whitespace(__tr) {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::InvalidScalar,
                                                    "Unexpected character data inside wrapped XML collection.",
                                                ));
                                            }
                                        }
                                        #krate::SessionChildEvent::TextInScratch => {
                                            if !#krate::is_only_xml_whitespace(__session.scratch_text()) {
                                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                                    #krate::XmlSerializerErrorKind::InvalidScalar,
                                                    "Unexpected character data inside wrapped XML collection.",
                                                ));
                                            }
                                        }
                                        #krate::SessionChildEvent::EndElement => break,
                                    }
                                }
                                #seen_ident = true;
                            }
                        });
                    } else {
                        init_vars.push(quote! {
                            let mut #var_ident: #fty = ::std::vec::Vec::new();
                        });
                        child_arms.push(quote! {
                            #wire if #child_ns_cond => {
                                if __child.is_nil {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::NilViolation,
                                        "xsi:nil='true' is not permitted on non-nillable element.",
                                    ));
                                }
                                let __next_len = #var_ident.len().saturating_add(1);
                                __session.check_collection_len(__next_len)?;
                                let __elem = match <#item_ty as #krate::XmlDeserialize>::deserialize_xml_session_body(__session, __child.is_nil)? {
                                    ::core::option::Option::Some(__v) => __v,
                                    ::core::option::Option::None => {
                                        let __st = __session.materialize_current_start_tag(__child);
                                        <#item_ty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__st)?
                                    }
                                };
                                #var_ident.push(__elem);
                            }
                        });
                    }
                    finalize_fields.push(quote! {
                        #field_ident: #var_ident,
                    });
                } else {
                    let nillable = fattrs.nillable;
                    init_vars.push(quote! {
                        let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                        let mut #seen_ident: bool = false;
                    });
                    let parse_expr = if is_known_scalar_type(fty) {
                        quote! {
                            <#fty as #krate::XmlScalarDeserialize>::read_session_element(__session)?
                        }
                    } else {
                        quote! {
                            match <#fty as #krate::XmlDeserialize>::deserialize_xml_session_body(__session, __child.is_nil)? {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => {
                                    let __st = __session.materialize_current_start_tag(__child);
                                    <#fty as #krate::XmlDeserialize>::deserialize_xml_element(__session, &__st)?
                                }
                            }
                        }
                    };
                    child_arms.push(quote! {
                        #wire if #child_ns_cond => {
                            if #seen_ident && __session.options().reject_duplicate_elements {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::DuplicateMember,
                                    "Duplicate XML element.",
                                ));
                            }
                            if __child.is_nil && !#nillable {
                                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                    #krate::XmlSerializerErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                ));
                            }
                            let __parsed = { #parse_expr };
                            #var_ident = ::core::option::Option::Some(__parsed);
                            #seen_ident = true;
                        }
                    });
                    if fattrs.default {
                        finalize_fields.push(quote! {
                            #field_ident: #var_ident.unwrap_or_default(),
                        });
                    } else {
                        finalize_fields.push(quote! {
                            #field_ident: match #var_ident {
                                ::core::option::Option::Some(__v) => __v,
                                ::core::option::Option::None => {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::MissingRequiredMember,
                                        "Missing required XML element.",
                                    ));
                                }
                            },
                        });
                    }
                }
            }
        }
    }

    let reject_unknown_expr = match container.unknown_policy {
        UnknownPolicy::Deny => quote!(true),
        UnknownPolicy::Allow => quote!(false),
        UnknownPolicy::Inherit => quote!(
            __session.options().unmapped_member_handling == #krate::XmlUnmappedMemberHandling::Disallow
        ),
    };

    let text_branch = match text_arm {
        Some(t) => t,
        None => quote! {
            if !#krate::is_only_xml_whitespace(__ts) {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::InvalidScalar,
                    "Unexpected non-whitespace character data.",
                ));
            }
        },
    };

    let _ = container;

    quote! {
        #[inline]
        fn deserialize_xml_session_root(
            __session: &mut #krate::XmlReadSession<'_>,
            __expected_root: ::core::option::Option<&str>,
            __expected_ns: ::core::option::Option<&str>,
        ) -> ::core::result::Result<::core::option::Option<Self>, #krate::XmlSerializerError> {
            let __header = __session.read_root_start_borrowed()?;
            if let ::core::option::Option::Some(__exp) = __expected_root
                && __header.local_name != __exp
            {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                    "Root XML element local name does not match expected type.",
                ));
            }
            if let ::core::option::Option::Some(__ens) = __expected_ns
                && __session.current_namespace_uri() != ::core::option::Option::Some(__ens)
            {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::UnexpectedElement,
                    "Root XML element namespace does not match expected type.",
                ));
            }
            Self::deserialize_xml_session_body(__session, __header.is_nil)
        }

        #[inline]
        fn deserialize_xml_session_body(
            __session: &mut #krate::XmlReadSession<'_>,
            __is_nil: bool,
        ) -> ::core::result::Result<::core::option::Option<Self>, #krate::XmlSerializerError> {
            if __is_nil {
                return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                    #krate::XmlSerializerErrorKind::NilViolation,
                    "xsi:nil='true' is not permitted on non-nillable element.",
                ));
            }
            let __reject_unknown: bool = #reject_unknown_expr;
            #(#init_vars)*

            let __attr_count = __session.current_attr_count();
            let mut __ai = 0usize;
            while __ai < __attr_count {
                let (__an, __ans, __av) = match __session.current_attr(__ai) {
                    ::core::option::Option::Some(__t) => __t,
                    ::core::option::Option::None => break,
                };
                __ai = __ai.saturating_add(1);
                if __ans == ::core::option::Option::Some(#krate::XSI_NS_URI) {
                    continue;
                }
                match __an {
                    #(#attr_arms)*
                    _ => {
                        if __reject_unknown {
                            return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                #krate::XmlSerializerErrorKind::UnexpectedAttribute,
                                "Unexpected XML attribute.",
                            ));
                        }
                    }
                }
            }

            while let ::core::option::Option::Some(__ev) = __session.next_child_or_end_borrowed()? {
                match __ev {
                    #krate::SessionChildEvent::StartElement(__child) => {
                        match __child.local_name {
                            #(#child_arms)*
                            _ => {
                                if __reject_unknown {
                                    return ::core::result::Result::Err(#krate::XmlSerializerError::new(
                                        #krate::XmlSerializerErrorKind::UnexpectedElement,
                                        "Unexpected XML element.",
                                    ));
                                }
                                __session.skip_element()?;
                            }
                        }
                    }
                    #krate::SessionChildEvent::TextBorrowed(__ts) => {
                        #text_branch
                    }
                    #krate::SessionChildEvent::TextInScratch => {
                        let __ts = __session.scratch_text();
                        #text_branch
                    }
                    #krate::SessionChildEvent::EndElement => break,
                }
            }

            ::core::result::Result::Ok(::core::option::Option::Some(Self {
                #(#finalize_fields)*
            }))
        }
    }
}
