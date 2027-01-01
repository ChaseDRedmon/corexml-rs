//! Code generation for `#[derive(XmlSerialize)]` (Tier-1 `FastXmlWriter` + Tier-2 fallback).

use std::collections::HashSet;

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Type};

use crate::attrs::{
    ContainerAttrs, FieldAttrs, FieldKind, VariantAttrs, field_uses_tier2_only,
    is_ascii_ncname_str, is_known_scalar_type, option_inner, vec_inner,
};

pub(crate) fn expand_serialize(input: &DeriveInput) -> syn::Result<TokenStream> {
    let container = ContainerAttrs::parse(&input.attrs)?;
    let krate = container.krate();
    let ident = &input.ident;
    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    let default_root = container.root.clone().unwrap_or_else(|| ident.to_string());
    let root_name_expr = quote!(::core::option::Option::Some(#default_root));
    let ns_expr = effective_ns_tokens(&container.namespace);
    let prefix_expr = opt_str_tokens(&container.prefix);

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
                    let mut xmlns_stmts = Vec::new();
                    let mut attr_stmts = Vec::new();
                    let mut body_stmts = Vec::new();
                    let mut saw_text = false;
                    let mut saw_any_element = false;
                    let mut saw_any_attr = false;
                    let mut saw_xmlns = false;
                    let mut seen_attr_keys: HashSet<(String, String)> = HashSet::new();
                    let mut seen_child_keys: HashSet<(String, String)> = HashSet::new();
                    let mut parsed_fields = Vec::new();

                    for field in &named.named {
                        let Some(field_ident) = &field.ident else {
                            continue;
                        };
                        let fattrs = FieldAttrs::parse(&field.attrs)?;
                        let wire = fattrs
                            .rename
                            .clone()
                            .unwrap_or_else(|| field_ident.to_string());
                        let fns = effective_ns_tokens(&fattrs.namespace);
                        let fprefix = opt_str_tokens(&fattrs.prefix);
                        let ns_key = fattrs.namespace.clone().unwrap_or_default();

                        match fattrs.kind {
                            FieldKind::Skip => {}
                            FieldKind::Xmlns => {
                                if saw_xmlns {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(xmlns)]` field",
                                    ));
                                }
                                saw_xmlns = true;
                                xmlns_stmts.push(quote! {
                                __writer.check_collection_len(self.#field_ident.len())?;
                                for __ns in self.#field_ident.iter() {
                                    __writer.write_namespace_decl(__ns.prefix.as_deref(), __ns.uri.as_str())?;
                                }
                            });
                            }
                            FieldKind::AnyAttr => {
                                if saw_any_attr {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(any_attr)]` field",
                                    ));
                                }
                                if vec_inner(&field.ty).is_none() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: `#[xml(any_attr)]` field must have type `Vec<XmlAnyAttribute>`",
                                    ));
                                }
                                saw_any_attr = true;
                                attr_stmts.push(quote! {
                                    __writer.check_collection_len(self.#field_ident.len())?;
                                    for __any_a in &self.#field_ident {
                                        __writer.write_any_attribute(__any_a)?;
                                    }
                                });
                            }
                            FieldKind::AnyElement => {
                                if saw_any_element {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(any_element)]` field",
                                    ));
                                }
                                if vec_inner(&field.ty).is_none() {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: `#[xml(any_element)]` field must have type `Vec<XmlAnyElement>`",
                                    ));
                                }
                                saw_any_element = true;
                                body_stmts.push(quote! {
                                    __writer.check_collection_len(self.#field_ident.len())?;
                                    for __any_el in &self.#field_ident {
                                        __writer.write_any_element(__any_el)?;
                                    }
                                });
                            }
                            FieldKind::Choice => {
                                if option_inner(&field.ty).is_some() {
                                    body_stmts.push(quote! {
                                    if let ::core::option::Option::Some(ref __val) = self.#field_ident {
                                        #krate::XmlChoiceSerialize::serialize_xml_choice(__val, __writer)?;
                                    }
                                });
                                } else if vec_inner(&field.ty).is_some() {
                                    body_stmts.push(quote! {
                                    __writer.check_collection_len(self.#field_ident.len())?;
                                    for __item in &self.#field_ident {
                                        #krate::XmlChoiceSerialize::serialize_xml_choice(__item, __writer)?;
                                    }
                                });
                                } else {
                                    body_stmts.push(quote! {
                                    #krate::XmlChoiceSerialize::serialize_xml_choice(&self.#field_ident, __writer)?;
                                });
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
                                if option_inner(&field.ty).is_some() {
                                    if fattrs.nillable {
                                        body_stmts.push(quote! {
                                        match self.#field_ident {
                                            ::core::option::Option::Some(ref __val) => {
                                                __writer.write_start_element_ns(#fprefix, #wire, #fns)?;
                                                #krate::XmlCustomSerializable::write_xml_custom(__val, __writer)?;
                                                __writer.write_end_element()?;
                                            }
                                            ::core::option::Option::None => {
                                                __writer.write_nil_element(#fprefix, #wire, #fns)?;
                                            }
                                        }
                                    });
                                    } else {
                                        body_stmts.push(quote! {
                                        match self.#field_ident {
                                            ::core::option::Option::Some(ref __val) => {
                                                __writer.write_start_element_ns(#fprefix, #wire, #fns)?;
                                                #krate::XmlCustomSerializable::write_xml_custom(__val, __writer)?;
                                                __writer.write_end_element()?;
                                            }
                                            ::core::option::Option::None => {
                                                if __writer.options().write_nil_for_none {
                                                    __writer.write_nil_element(#fprefix, #wire, #fns)?;
                                                }
                                            }
                                        }
                                    });
                                    }
                                } else {
                                    body_stmts.push(quote! {
                                    __writer.write_start_element_ns(#fprefix, #wire, #fns)?;
                                    #krate::XmlCustomSerializable::write_xml_custom(&self.#field_ident, __writer)?;
                                    __writer.write_end_element()?;
                                });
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
                                if option_inner(&field.ty).is_some() {
                                    attr_stmts.push(quote! {
                                    if let ::core::option::Option::Some(ref __val) = self.#field_ident {
                                        let __s = #krate::XmlScalarSerialize::to_xml_scalar(__val, __writer.options())?;
                                        __writer.write_attribute_ns(#fprefix, #wire, #fns, __s.as_str())?;
                                    }
                                });
                                } else {
                                    attr_stmts.push(quote! {
                                    let __s = #krate::XmlScalarSerialize::to_xml_scalar(&self.#field_ident, __writer.options())?;
                                    __writer.write_attribute_ns(#fprefix, #wire, #fns, __s.as_str())?;
                                });
                                }
                            }
                            FieldKind::Text => {
                                if saw_text {
                                    return Err(syn::Error::new_spanned(
                                        field,
                                        "CXMLG011: struct may have at most one `#[xml(text)]` field",
                                    ));
                                }
                                saw_text = true;
                                if option_inner(&field.ty).is_some() {
                                    body_stmts.push(quote! {
                                    if let ::core::option::Option::Some(ref __val) = self.#field_ident {
                                        let __s = #krate::XmlScalarSerialize::to_xml_scalar(__val, __writer.options())?;
                                        __writer.write_text(__s.as_str())?;
                                    }
                                });
                                } else {
                                    body_stmts.push(quote! {
                                    let __s = #krate::XmlScalarSerialize::to_xml_scalar(&self.#field_ident, __writer.options())?;
                                    __writer.write_text(__s.as_str())?;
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
                                if option_inner(&field.ty).is_some() {
                                    if fattrs.nillable {
                                        body_stmts.push(quote! {
                                        match self.#field_ident {
                                            ::core::option::Option::Some(ref __val) => {
                                                #krate::XmlSerialize::serialize_xml_element(__val, __writer, #wire, #fns, #fprefix)?;
                                            }
                                            ::core::option::Option::None => {
                                                __writer.write_nil_element(#fprefix, #wire, #fns)?;
                                            }
                                        }
                                    });
                                    } else {
                                        body_stmts.push(quote! {
                                        match self.#field_ident {
                                            ::core::option::Option::Some(ref __val) => {
                                                #krate::XmlSerialize::serialize_xml_element(__val, __writer, #wire, #fns, #fprefix)?;
                                            }
                                            ::core::option::Option::None => {
                                                if __writer.options().write_nil_for_none {
                                                    __writer.write_nil_element(#fprefix, #wire, #fns)?;
                                                }
                                            }
                                        }
                                    });
                                    }
                                } else if vec_inner(&field.ty).is_some() {
                                    if let Some(item_name) = &fattrs.item {
                                        body_stmts.push(quote! {
                                        __writer.check_collection_len(self.#field_ident.len())?;
                                        __writer.write_start_element_ns(#fprefix, #wire, #fns)?;
                                        for __item in &self.#field_ident {
                                            #krate::XmlSerialize::serialize_xml_element(__item, __writer, #item_name, #fns, #fprefix)?;
                                        }
                                        __writer.write_end_element()?;
                                    });
                                    } else {
                                        body_stmts.push(quote! {
                                        __writer.check_collection_len(self.#field_ident.len())?;
                                        for __item in &self.#field_ident {
                                            #krate::XmlSerialize::serialize_xml_element(__item, __writer, #wire, #fns, #fprefix)?;
                                        }
                                    });
                                    }
                                } else {
                                    body_stmts.push(quote! {
                                    #krate::XmlSerialize::serialize_xml_element(&self.#field_ident, __writer, #wire, #fns, #fprefix)?;
                                });
                                }
                            }
                        }
                        parsed_fields.push((field_ident, &field.ty, fattrs, wire));
                    }

                    let fast_impl = build_fast_serialize_method(&krate, &container, &parsed_fields);

                    Ok(quote! {
                        impl #impl_generics #krate::XmlSerialize for #ident #ty_generics #where_clause {
                            fn xml_root_name() -> ::core::option::Option<&'static str> {
                                #root_name_expr
                            }

                            fn xml_namespace() -> ::core::option::Option<&'static str> {
                                #ns_expr
                            }

                            fn xml_prefix() -> ::core::option::Option<&'static str> {
                                #prefix_expr
                            }

                            fn serialize_xml_content(
                                &self,
                                __writer: &mut #krate::XmlWriteSession,
                            ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                                #(#xmlns_stmts)*
                                #(#attr_stmts)*
                                #(#body_stmts)*
                                ::core::result::Result::Ok(())
                            }

                            #fast_impl
                        }
                    })
                }
                Fields::Unnamed(unnamed) if unnamed.unnamed.len() == 1 => Ok(quote! {
                    impl #impl_generics #krate::XmlSerialize for #ident #ty_generics #where_clause {
                        fn xml_root_name() -> ::core::option::Option<&'static str> {
                            #root_name_expr
                        }

                        fn xml_namespace() -> ::core::option::Option<&'static str> {
                            #ns_expr
                        }

                        fn xml_prefix() -> ::core::option::Option<&'static str> {
                            #prefix_expr
                        }

                        fn serialize_xml_content(
                            &self,
                            __writer: &mut #krate::XmlWriteSession,
                        ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                            #krate::XmlSerialize::serialize_xml_content(&self.0, __writer)
                        }
                    }
                }),
                _ => Err(syn::Error::new_spanned(
                    input,
                    "XmlSerialize supports named structs and single-field tuple structs",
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
                let mut match_arms = Vec::new();
                for v in &data.variants {
                    let vident = &v.ident;
                    let vattrs = VariantAttrs::parse(&v.attrs)?;
                    let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                    match_arms.push(quote! {
                        Self::#vident => #wire,
                    });
                }
                return Ok(quote! {
                    impl #impl_generics #krate::XmlScalarSerialize for #ident #ty_generics #where_clause {
                        fn to_xml_scalar(
                            &self,
                            _options: &#krate::XmlSerializerOptions,
                        ) -> ::core::result::Result<#krate::ScrubbedString, #krate::XmlSerializerError> {
                            let __s = match self {
                                #(#match_arms)*
                            };
                            ::core::result::Result::Ok(#krate::scrubbed_string(__s))
                        }
                    }

                    impl #impl_generics #krate::XmlSerialize for #ident #ty_generics #where_clause {
                        fn xml_root_name() -> ::core::option::Option<&'static str> {
                            #root_name_expr
                        }

                        fn xml_namespace() -> ::core::option::Option<&'static str> {
                            #ns_expr
                        }

                        fn xml_prefix() -> ::core::option::Option<&'static str> {
                            #prefix_expr
                        }

                        fn serialize_xml_content(
                            &self,
                            __writer: &mut #krate::XmlWriteSession,
                        ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                            let __s = #krate::XmlScalarSerialize::to_xml_scalar(self, __writer.options())?;
                            __writer.write_text(__s.as_str())
                        }
                    }
                });
            }

            if container.polymorphic {
                let disc = container.discriminator.as_deref().unwrap_or("xsi:type");
                let mut arms = Vec::new();
                for v in &data.variants {
                    let vident = &v.ident;
                    let vattrs = VariantAttrs::parse(&v.attrs)?;
                    let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                    let emit_disc = if disc == "xsi:type" {
                        quote! {
                            __writer.write_attribute_ns(
                                ::core::option::Option::Some("xsi"),
                                "type",
                                ::core::option::Option::Some(#krate::XSI_NS_URI),
                                #wire,
                            )?;
                        }
                    } else {
                        quote! {
                            __writer.write_attribute(#disc, #wire)?;
                        }
                    };
                    match &v.fields {
                        Fields::Unit => arms.push(quote! {
                            Self::#vident => {
                                #emit_disc
                            }
                        }),
                        Fields::Unnamed(u) if u.unnamed.len() == 1 => arms.push(quote! {
                            Self::#vident(__inner) => {
                                #emit_disc
                                #krate::XmlSerialize::serialize_xml_content(__inner, __writer)?;
                            }
                        }),
                        _ => {
                            return Err(syn::Error::new_spanned(
                                v,
                                "polymorphic enum variants must be unit or single-field tuple variants",
                            ));
                        }
                    }
                }
                return Ok(quote! {
                    impl #impl_generics #krate::XmlSerialize for #ident #ty_generics #where_clause {
                        fn xml_root_name() -> ::core::option::Option<&'static str> {
                            #root_name_expr
                        }

                        fn xml_namespace() -> ::core::option::Option<&'static str> {
                            #ns_expr
                        }

                        fn xml_prefix() -> ::core::option::Option<&'static str> {
                            #prefix_expr
                        }

                        fn serialize_xml_content(
                            &self,
                            __writer: &mut #krate::XmlWriteSession,
                        ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                            match self {
                                #(#arms)*
                            }
                            ::core::result::Result::Ok(())
                        }
                    }
                });
            }

            let mut arms = Vec::new();
            for v in &data.variants {
                let vident = &v.ident;
                let vattrs = VariantAttrs::parse(&v.attrs)?;
                let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                let vns = effective_ns_tokens(&vattrs.namespace);
                let vprefix = opt_str_tokens(&vattrs.prefix);
                match &v.fields {
                    Fields::Unit => arms.push(quote! {
                        Self::#vident => {
                            __writer.write_start_element_ns(#vprefix, #wire, #vns)?;
                            __writer.write_end_element()?;
                        }
                    }),
                    Fields::Unnamed(u) if u.unnamed.len() == 1 => {
                        let _ty: &Type = match u.unnamed.first() {
                            Some(f) => &f.ty,
                            None => {
                                return Err(syn::Error::new_spanned(v, "missing tuple field"));
                            }
                        };
                        arms.push(quote! {
                            Self::#vident(__inner) => {
                                #krate::XmlSerialize::serialize_xml_element(__inner, __writer, #wire, #vns, #vprefix)?;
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

            let choice_impl = if container.choice {
                quote! {
                    impl #impl_generics #krate::XmlChoiceSerialize for #ident #ty_generics #where_clause {
                        fn serialize_xml_choice(
                            &self,
                            __writer: &mut #krate::XmlWriteSession,
                        ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                            match self {
                                #(#arms)*
                            }
                            ::core::result::Result::Ok(())
                        }
                    }
                }
            } else {
                quote!()
            };

            Ok(quote! {
                #choice_impl

                impl #impl_generics #krate::XmlSerialize for #ident #ty_generics #where_clause {
                    fn xml_root_name() -> ::core::option::Option<&'static str> {
                        #root_name_expr
                    }

                    fn xml_namespace() -> ::core::option::Option<&'static str> {
                        #ns_expr
                    }

                    fn xml_prefix() -> ::core::option::Option<&'static str> {
                        #prefix_expr
                    }

                    fn serialize_xml_content(
                        &self,
                        __writer: &mut #krate::XmlWriteSession,
                    ) -> ::core::result::Result<(), #krate::XmlSerializerError> {
                        match self {
                            #(#arms)*
                        }
                        ::core::result::Result::Ok(())
                    }
                }
            })
        }
        Data::Union(_) => Err(syn::Error::new_spanned(
            input,
            "XmlSerialize cannot be derived for Rust unions",
        )),
    }
}

fn build_fast_serialize_method(
    krate: &syn::Path,
    container: &ContainerAttrs,
    fields: &[(&syn::Ident, &Type, FieldAttrs, String)],
) -> TokenStream {
    if container.prefix.is_some() {
        return quote!();
    }
    for (_, _, fattrs, wire) in fields {
        if fattrs.kind == FieldKind::Skip {
            continue;
        }
        if field_uses_tier2_only(fattrs.kind) {
            return quote!();
        }
        if fattrs.prefix.is_some() || (fattrs.kind == FieldKind::Attr && fattrs.namespace.is_some())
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

    let mut attr_stmts = Vec::new();
    let mut body_stmts = Vec::new();
    let mut size_terms = Vec::new();
    let mut pending_lit = String::from(">");
    let mut has_leaf_scalar = false;

    for (field_ident, fty, fattrs, wire) in fields {
        match fattrs.kind {
            FieldKind::Skip
            | FieldKind::Choice
            | FieldKind::AnyElement
            | FieldKind::AnyAttr
            | FieldKind::Xmlns
            | FieldKind::Custom => {}
            FieldKind::Attr => {
                let prefix_lit = format!(" {wire}=\"");
                let prefix_bytes =
                    syn::LitByteStr::new(prefix_lit.as_bytes(), proc_macro2::Span::call_site());
                size_terms.push(quote!(#wire.len() + 16));
                if option_inner(fty).is_some() {
                    attr_stmts.push(quote! {
                        if let ::core::option::Option::Some(ref __val) = self.#field_ident {
                            __w.write_raw_bytes(#prefix_bytes);
                            #krate::XmlScalarSerialize::write_xml_scalar_attr(__val, __w)?;
                            __w.write_raw_byte(b'"');
                        }
                    });
                } else {
                    attr_stmts.push(quote! {
                        __w.write_raw_bytes(#prefix_bytes);
                        #krate::XmlScalarSerialize::write_xml_scalar_attr(&self.#field_ident, __w)?;
                        __w.write_raw_byte(b'"');
                    });
                }
            }
            FieldKind::Text => {
                flush_lit(&mut pending_lit, &mut body_stmts);
                size_terms.push(quote!(32usize));
                if option_inner(fty).is_some() {
                    body_stmts.push(quote! {
                        if let ::core::option::Option::Some(ref __val) = self.#field_ident {
                            #krate::XmlScalarSerialize::write_xml_scalar_text(__val, __w)?;
                        }
                    });
                } else {
                    body_stmts.push(quote! {
                        #krate::XmlScalarSerialize::write_xml_scalar_text(&self.#field_ident, __w)?;
                    });
                }
            }
            FieldKind::Child => {
                let fns_opt = normalize_ns_opt(&fattrs.namespace);
                let fns_tokens = effective_ns_tokens(&fattrs.namespace);

                if option_inner(fty).is_some() {
                    flush_lit(&mut pending_lit, &mut body_stmts);
                    size_terms.push(quote!(24usize));
                    if fattrs.nillable {
                        body_stmts.push(quote! {
                            match self.#field_ident {
                                ::core::option::Option::Some(ref __val) => {
                                    if !#krate::XmlSerialize::serialize_xml_fast(__val, __w, #wire, #fns_tokens, ::core::option::Option::None)? {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                                ::core::option::Option::None => {
                                    if !__w.write_nil_element(#wire, #fns_tokens)? {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                            }
                        });
                    } else {
                        body_stmts.push(quote! {
                            match self.#field_ident {
                                ::core::option::Option::Some(ref __val) => {
                                    if !#krate::XmlSerialize::serialize_xml_fast(__val, __w, #wire, #fns_tokens, ::core::option::Option::None)? {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                                ::core::option::Option::None => {
                                    if __w.options().write_nil_for_none
                                        && !__w.write_nil_element(#wire, #fns_tokens)?
                                    {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                            }
                        });
                    }
                } else if vec_inner(fty).is_some() {
                    flush_lit(&mut pending_lit, &mut body_stmts);
                    size_terms.push(quote!(self.#field_ident.len().saturating_mul(64) + 32));
                    if let Some(item_name) = &fattrs.item {
                        let open_lit = format!("<{wire}>");
                        let close_lit = format!("</{wire}>");
                        let open_bytes = syn::LitByteStr::new(
                            open_lit.as_bytes(),
                            proc_macro2::Span::call_site(),
                        );
                        let close_bytes = syn::LitByteStr::new(
                            close_lit.as_bytes(),
                            proc_macro2::Span::call_site(),
                        );
                        let same_ns_as_container =
                            fns_opt == normalize_ns_opt(&container.namespace);
                        if same_ns_as_container {
                            body_stmts.push(quote! {
                                __w.check_collection_len(self.#field_ident.len())?;
                                __w.enter_depth()?;
                                __w.write_raw_bytes(#open_bytes);
                                for __item in &self.#field_ident {
                                    if !#krate::XmlSerialize::serialize_xml_fast(__item, __w, #item_name, #fns_tokens, ::core::option::Option::None)? {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                                __w.write_raw_bytes(#close_bytes);
                                __w.leave_depth();
                            });
                        } else {
                            body_stmts.push(quote! {
                                __w.check_collection_len(self.#field_ident.len())?;
                                let __wrap_prev = match __w.open_tag_ns(#wire, #fns_tokens)? {
                                    ::core::option::Option::Some(__p) => __p,
                                    ::core::option::Option::None => return ::core::result::Result::Ok(false),
                                };
                                __w.write_raw_byte(b'>');
                                for __item in &self.#field_ident {
                                    if !#krate::XmlSerialize::serialize_xml_fast(__item, __w, #item_name, #fns_tokens, ::core::option::Option::None)? {
                                        return ::core::result::Result::Ok(false);
                                    }
                                }
                                __w.write_raw_bytes(#close_bytes);
                                __w.set_default_ns(__wrap_prev);
                                __w.leave_depth();
                            });
                        }
                    } else {
                        body_stmts.push(quote! {
                            __w.check_collection_len(self.#field_ident.len())?;
                            for __item in &self.#field_ident {
                                if !#krate::XmlSerialize::serialize_xml_fast(__item, __w, #wire, #fns_tokens, ::core::option::Option::None)? {
                                    return ::core::result::Result::Ok(false);
                                }
                            }
                        });
                    }
                } else if is_known_scalar_type(fty) {
                    has_leaf_scalar = true;
                    let same_ns_as_container = fns_opt == normalize_ns_opt(&container.namespace);
                    size_terms.push(quote!(#wire.len() * 2 + 24));
                    if same_ns_as_container {
                        pending_lit.push('<');
                        pending_lit.push_str(wire);
                        pending_lit.push('>');
                        flush_lit(&mut pending_lit, &mut body_stmts);
                        body_stmts.push(quote! {
                            #krate::XmlScalarSerialize::write_xml_scalar_text(&self.#field_ident, __w)?;
                        });
                        pending_lit.push_str("</");
                        pending_lit.push_str(wire);
                        pending_lit.push('>');
                    } else {
                        flush_lit(&mut pending_lit, &mut body_stmts);
                        let close_lit = format!("</{wire}>");
                        let close_bytes = syn::LitByteStr::new(
                            close_lit.as_bytes(),
                            proc_macro2::Span::call_site(),
                        );
                        body_stmts.push(quote! {
                            let __leaf_prev = match __w.open_tag_ns(#wire, #fns_tokens)? {
                                ::core::option::Option::Some(__p) => __p,
                                ::core::option::Option::None => return ::core::result::Result::Ok(false),
                            };
                            __w.write_raw_byte(b'>');
                            #krate::XmlScalarSerialize::write_xml_scalar_text(&self.#field_ident, __w)?;
                            __w.write_raw_bytes(#close_bytes);
                            __w.set_default_ns(__leaf_prev);
                            __w.leave_depth();
                        });
                    }
                } else {
                    flush_lit(&mut pending_lit, &mut body_stmts);
                    size_terms
                        .push(quote!(#krate::XmlSerialize::xml_size_hint(&self.#field_ident)));
                    body_stmts.push(quote! {
                        if !#krate::XmlSerialize::serialize_xml_fast(&self.#field_ident, __w, #wire, #fns_tokens, ::core::option::Option::None)? {
                            return ::core::result::Result::Ok(false);
                        }
                    });
                }
            }
        }
    }

    flush_lit(&mut pending_lit, &mut body_stmts);

    let leaf_depth_enter = if has_leaf_scalar {
        quote! { __w.enter_depth()?; }
    } else {
        quote!()
    };
    let leaf_depth_leave = if has_leaf_scalar {
        quote! { __w.leave_depth(); }
    } else {
        quote!()
    };

    let size_expr = if size_terms.is_empty() {
        quote!(64usize)
    } else {
        quote!(32usize #(+ (#size_terms))*)
    };

    quote! {
        #[inline]
        fn xml_size_hint(&self) -> usize {
            #size_expr
        }

        #[inline]
        fn serialize_xml_fast<'__xml>(
            &self,
            __w: &mut #krate::FastXmlWriter<'__xml>,
            __name: &str,
            __namespace: ::core::option::Option<&'__xml str>,
            __prefix: ::core::option::Option<&str>,
        ) -> ::core::result::Result<bool, #krate::XmlSerializerError> {
            if __prefix.is_some() {
                return ::core::result::Result::Ok(false);
            }
            let __prev_ns = match __w.open_tag_ns(__name, __namespace)? {
                ::core::option::Option::Some(__p) => __p,
                ::core::option::Option::None => return ::core::result::Result::Ok(false),
            };
            #(#attr_stmts)*
            #leaf_depth_enter
            #(#body_stmts)*
            #leaf_depth_leave
            __w.write_raw_bytes(b"</");
            __w.write_raw_bytes(__name.as_bytes());
            __w.write_raw_byte(b'>');
            __w.set_default_ns(__prev_ns);
            __w.leave_depth();
            ::core::result::Result::Ok(true)
        }
    }
}

fn flush_lit(pending: &mut String, stmts: &mut Vec<TokenStream>) {
    if pending.is_empty() {
        return;
    }
    if pending.len() == 1
        && let Some(b) = pending.bytes().next()
    {
        stmts.push(quote! { __w.write_raw_byte(#b); });
    } else {
        let lit = syn::LitByteStr::new(pending.as_bytes(), proc_macro2::Span::call_site());
        stmts.push(quote! { __w.write_raw_bytes(#lit); });
    }
    #[allow(clippy::disallowed_methods)]
    pending.clear();
}

fn normalize_ns_opt(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().filter(|s| !s.is_empty())
}

pub(crate) fn opt_str_tokens(opt: &Option<String>) -> TokenStream {
    match opt {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}

pub(crate) fn effective_ns_tokens(opt: &Option<String>) -> TokenStream {
    match opt.as_deref() {
        Some("") | None => quote!(::core::option::Option::None),
        Some(s) => quote!(::core::option::Option::Some(#s)),
    }
}
