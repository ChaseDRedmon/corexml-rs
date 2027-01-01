//! Zero-reflection `#[derive(XmlSerialize, XmlDeserialize)]` proc macros for `corexml-serialization`.

#![forbid(unsafe_code)]

mod attrs;
mod de;
mod ser;

use proc_macro::TokenStream;
use syn::{DeriveInput, parse_macro_input};

/// Derives zero-reflection streaming XML serialization (`corexml_serialization::XmlSerialize`).
#[proc_macro_derive(XmlSerialize, attributes(xml))]
pub fn derive_xml_serialize(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    ser::expand_serialize(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}

/// Derives zero-reflection streaming XML deserialization (`corexml_serialization::XmlDeserialize`).
#[proc_macro_derive(XmlDeserialize, attributes(xml))]
pub fn derive_xml_deserialize(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    de::expand_deserialize(&input)
        .unwrap_or_else(syn::Error::into_compile_error)
        .into()
}
