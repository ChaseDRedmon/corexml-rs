//! Code generation for `#[derive(XmlDeserialize)]`.

use proc_macro2::TokenStream;
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Fields};

use crate::attrs::{
    ContainerAttrs, FieldAttrs, FieldKind, UnknownPolicy, VariantAttrs, option_inner, vec_inner,
};
use crate::ser::opt_str_tokens;

pub(crate) fn expand_deserialize(input: &DeriveInput) -> syn::Result<TokenStream> {
    let container = ContainerAttrs::parse(&input.attrs)?;
    let krate = container.krate();
    let ident = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let root_name_expr = match &container.root {
        Some(r) => quote!(::core::option::Option::Some(#r)),
        None => {
            let s = ident.to_string();
            quote!(::core::option::Option::Some(#s))
        }
    };
    let ns_expr = opt_str_tokens(&container.namespace);

    match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(named) => {
                let mut init_vars = Vec::new();
                let mut attr_arms = Vec::new();
                let mut child_arms = Vec::new();
                let mut text_arm = None;
                let mut finalize_fields = Vec::new();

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
                    let ns_cond = match &fattrs.namespace {
                        Some(ns) => quote!(__attr_ns == ::core::option::Option::Some(#ns)),
                        None => quote!(true),
                    };
                    let child_ns_cond = match &fattrs.namespace {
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
                        FieldKind::Attr => {
                            init_vars.push(quote! {
                                let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                let mut #seen_ident: bool = false;
                            });
                            if let Some(inner_ty) = option_inner(fty) {
                                attr_arms.push(quote! {
                                    if __attr.local_name == #wire && #ns_cond {
                                        if #seen_ident {
                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                #krate::XmlSerdeErrorKind::DuplicateMember,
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
                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                #krate::XmlSerdeErrorKind::DuplicateMember,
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
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::MissingRequiredMember,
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
                                    "struct may have at most one `#[xml(text)]` field",
                                ));
                            }
                            init_vars.push(quote! {
                                let mut #var_ident = #krate::ScrubbedString::new();
                                let mut #seen_ident: bool = false;
                            });
                            text_arm = Some(quote! {
                                let __next_len = #var_ident.len().saturating_add(__text.len());
                                if __next_len > __session.options().max_text_bytes {
                                    return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                        #krate::XmlSerdeErrorKind::LimitExceeded,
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
                            if let Some(inner_ty) = option_inner(fty) {
                                let nillable = fattrs.nillable;
                                init_vars.push(quote! {
                                    let mut #var_ident: ::core::option::Option<#fty> = ::core::option::Option::None;
                                    let mut #seen_ident: bool = false;
                                });
                                child_arms.push(quote! {
                                    if __child.local_name == #wire && #child_ns_cond {
                                        if #seen_ident && __session.options().reject_duplicate_elements {
                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                #krate::XmlSerdeErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil {
                                            if !#nillable && __session.options().strict_xsi_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::NilViolation,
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
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::DuplicateMember,
                                                    "Duplicate XML wrapper element.",
                                                ));
                                            }
                                            if __child.is_nil {
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::NilViolation,
                                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                                ));
                                            }
                                            while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                                                match __ev {
                                                    #krate::ChildEvent::StartElement(__inner) => {
                                                        if __inner.local_name != #item_name {
                                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                                #krate::XmlSerdeErrorKind::UnexpectedElement,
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
                                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                                #krate::XmlSerdeErrorKind::InvalidScalar,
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
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::NilViolation,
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
                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                #krate::XmlSerdeErrorKind::DuplicateMember,
                                                "Duplicate XML element.",
                                            ));
                                        }
                                        if __child.is_nil && !#nillable {
                                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                #krate::XmlSerdeErrorKind::NilViolation,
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
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::MissingRequiredMember,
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
                        if !#krate::is_only_xml_whitespace(__text.as_str()) {
                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                #krate::XmlSerdeErrorKind::InvalidScalar,
                                "Unexpected non-whitespace character data.",
                            ));
                        }
                    },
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
                        ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
                            if __start.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable element.",
                                ));
                            }
                            let __reject_unknown: bool = #reject_unknown_expr;
                            #(#init_vars)*

                            for __attr in &__start.attributes {
                                if __attr.namespace_uri.as_deref() == ::core::option::Option::Some(#krate::XSI_NS_URI) {
                                    continue;
                                }
                                let __attr_ns = __attr.namespace_uri.as_deref();
                                let mut __matched = false;
                                #(#attr_arms)*
                                if !__matched && __reject_unknown {
                                    return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                        #krate::XmlSerdeErrorKind::UnexpectedAttribute,
                                        "Unexpected XML attribute.",
                                    ));
                                }
                            }

                            while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                                match __ev {
                                    #krate::ChildEvent::StartElement(__child) => {
                                        let mut __matched = false;
                                        #(#child_arms)*
                                        if !__matched {
                                            if __reject_unknown {
                                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                                    #krate::XmlSerdeErrorKind::UnexpectedElement,
                                                    "Unexpected XML element.",
                                                ));
                                            }
                                            __session.skip_element()?;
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
                        ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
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
        },
        Data::Enum(data) => {
            let all_unit = data
                .variants
                .iter()
                .all(|v| matches!(v.fields, Fields::Unit));

            if all_unit && !container.polymorphic {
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
                            _options: &#krate::XmlSerdeOptions,
                        ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
                            match __value {
                                #(#arms)*
                                _ => ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::InvalidEnumVariant,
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
                        ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
                            if __start.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::NilViolation,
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
                        ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
                            if __start.is_nil {
                                return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::NilViolation,
                                    "xsi:nil='true' is not permitted on non-nillable polymorphic element.",
                                ));
                            }
                            let __disc_attr = #extract_disc.ok_or_else(|| {
                                #krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::UnknownPolymorphicType,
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
                                _ => ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                    #krate::XmlSerdeErrorKind::UnknownPolymorphicType,
                                    "Disallowed or unknown polymorphic XML type discriminator.",
                                )),
                            }
                        }
                    }
                });
            }

            // Closed element-tagged union enum: expects exactly one child element matching a variant.
            let mut arms = Vec::new();
            for v in &data.variants {
                let vident = &v.ident;
                let vattrs = VariantAttrs::parse(&v.attrs)?;
                let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                let ns_cond = match &vattrs.namespace {
                    Some(ns) => {
                        quote!(__child.namespace_uri.as_deref() == ::core::option::Option::Some(#ns))
                    }
                    None => quote!(true),
                };
                match &v.fields {
                    Fields::Unit => arms.push(quote! {
                        if __child.local_name == #wire && #ns_cond {
                            let _ = __session.read_text_to_end()?;
                            __result = ::core::option::Option::Some(Self::#vident);
                            __matched = true;
                        }
                    }),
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
                    }
                    _ => {
                        return Err(syn::Error::new_spanned(
                            v,
                            "XML union enum variants must be unit or single-field tuple variants",
                        ));
                    }
                }
            }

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
                    ) -> ::core::result::Result<Self, #krate::XmlSerdeError> {
                        if __start.is_nil {
                            return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                #krate::XmlSerdeErrorKind::NilViolation,
                                "xsi:nil='true' is not permitted on non-nillable union element.",
                            ));
                        }
                        let mut __result: ::core::option::Option<Self> = ::core::option::Option::None;
                        while let ::core::option::Option::Some(__ev) = __session.next_child_or_text()? {
                            match __ev {
                                #krate::ChildEvent::StartElement(__child) => {
                                    if __result.is_some() {
                                        return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                            #krate::XmlSerdeErrorKind::DuplicateMember,
                                            "Expected exactly one variant element inside XML union.",
                                        ));
                                    }
                                    let mut __matched = false;
                                    #(#arms)*
                                    if !__matched {
                                        return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                            #krate::XmlSerdeErrorKind::InvalidEnumVariant,
                                            "Unknown XML union variant element.",
                                        ));
                                    }
                                }
                                #krate::ChildEvent::Text(__t) => {
                                    if !#krate::is_only_xml_whitespace(__t.as_str()) {
                                        return ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                            #krate::XmlSerdeErrorKind::InvalidScalar,
                                            "Unexpected character data inside XML union element.",
                                        ));
                                    }
                                }
                                #krate::ChildEvent::EndElement => break,
                            }
                        }
                        match __result {
                            ::core::option::Option::Some(__v) => ::core::result::Result::Ok(__v),
                            ::core::option::Option::None => ::core::result::Result::Err(#krate::XmlSerdeError::new(
                                #krate::XmlSerdeErrorKind::MissingRequiredMember,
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
