//! Bounded, zero-`unsafe` streaming HTTP / `http-body` / `reqwest` XML and MTOM/XOP adapters
//! with strict RFC 7303 media-type/charset validation and `ScrubbedBuf` zero-on-drop buffers.

#![forbid(unsafe_code)]

pub mod body;
pub mod error;
pub mod media_type;
pub mod mtom;
#[cfg(feature = "reqwest")]
pub mod reqwest_ext;

pub use body::{
    HttpXmlOptions, ScrubbedBody, build_serde_xml_http_request, build_serde_xml_http_response,
    build_xml_http_request, build_xml_http_response, collect_bounded_body, read_raw_xml_from_body,
    read_serde_xml_from_body, read_xml_from_body,
};
pub use error::{HttpXmlError, HttpXmlFailureKind};
pub use media_type::{
    MtomContentType, OutputXmlCharset, ParsedMediaType, decode_http_xml_bytes,
    encode_http_xml_bytes, is_xml_media_type, parse_media_type, parse_mtom_content_type,
};
pub use mtom::{
    MtomAttachment, MtomLimits, MtomPackage, parse_mtom_package, read_mtom_from_body,
    write_mtom_package,
};
#[cfg(feature = "reqwest")]
pub use reqwest_ext::{ReqwestXmlClientExt, ensure_aws_lc_rustls_provider};
