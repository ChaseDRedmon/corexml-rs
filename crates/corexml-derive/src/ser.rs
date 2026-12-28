//! Code generation for `#[derive(XmlSerialize)]`.

use proc_macro2::TokenStream;
use quote::quote;
use syn::{Data, DeriveInput, Fields, Type};

use crate::attrs::{ContainerAttrs, FieldAttrs, FieldKind, VariantAttrs, option_inner, vec_inner};

pub(crate) fn expand_serialize(input: &DeriveInput) -> syn::Result<TokenStream> {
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
    let prefix_expr = opt_str_tokens(&container.prefix);

    match &input.data {
        Data::Struct(data) => match &data.fields {
            Fields::Named(named) => {
                let mut attr_stmts = Vec::new();
                let mut body_stmts = Vec::new();
                let mut saw_text = false;

                for field in &named.named {
                    let Some(field_ident) = &field.ident else {
                        continue;
                    };
                    let fattrs = FieldAttrs::parse(&field.attrs)?;
                    let wire = fattrs
                        .rename
                        .clone()
                        .unwrap_or_else(|| field_ident.to_string());
                    let fns = opt_str_tokens(&fattrs.namespace);
                    let fprefix = opt_str_tokens(&fattrs.prefix);

                    match fattrs.kind {
                        FieldKind::Skip => {}
                        FieldKind::Attr => {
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
                                    "struct may have at most one `#[xml(text)]` field",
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
                }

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
                        ) -> ::core::result::Result<(), #krate::XmlSerdeError> {
                            #(#attr_stmts)*
                            #(#body_stmts)*
                            ::core::result::Result::Ok(())
                        }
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
                    ) -> ::core::result::Result<(), #krate::XmlSerdeError> {
                        #krate::XmlSerialize::serialize_xml_content(&self.0, __writer)
                    }
                }
            }),
            _ => Err(syn::Error::new_spanned(
                input,
                "XmlSerialize supports named structs and single-field tuple structs",
            )),
        },
        Data::Enum(data) => {
            let all_unit = data
                .variants
                .iter()
                .all(|v| matches!(v.fields, Fields::Unit));

            if all_unit && !container.polymorphic {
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
                            _options: &#krate::XmlSerdeOptions,
                        ) -> ::core::result::Result<#krate::ScrubbedString, #krate::XmlSerdeError> {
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
                        ) -> ::core::result::Result<(), #krate::XmlSerdeError> {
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
                        ) -> ::core::result::Result<(), #krate::XmlSerdeError> {
                            match self {
                                #(#arms)*
                            }
                            ::core::result::Result::Ok(())
                        }
                    }
                });
            }

            // Closed element-tagged union enum.
            let mut arms = Vec::new();
            for v in &data.variants {
                let vident = &v.ident;
                let vattrs = VariantAttrs::parse(&v.attrs)?;
                let wire = vattrs.rename.unwrap_or_else(|| vident.to_string());
                let vns = opt_str_tokens(&vattrs.namespace);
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
                    ) -> ::core::result::Result<(), #krate::XmlSerdeError> {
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

pub(crate) fn opt_str_tokens(opt: &Option<String>) -> TokenStream {
    match opt {
        Some(s) => quote!(::core::option::Option::Some(#s)),
        None => quote!(::core::option::Option::None),
    }
}
