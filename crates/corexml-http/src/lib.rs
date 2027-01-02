//! Bounded, zero-`unsafe` streaming HTTP / `http-body` / `reqwest` XML and MTOM/XOP adapters
//! with strict RFC 7303 media-type/charset validation, zero-RAM streaming encrypted attachment
//! spooling ([`streaming_mtom`]), and `ScrubbedBuf` zero-on-drop buffers.

#![forbid(unsafe_code)]

pub mod body;
pub mod error;
pub mod media_type;
pub mod mtom;
#[cfg(feature = "reqwest")]
pub mod reqwest_ext;
#[cfg(feature = "streaming-mtom")]
pub mod streaming_mtom;

pub use body::{
    HttpXmlOptions, ScrubbedBody, build_xml_http_request, build_xml_http_response,
    collect_bounded_body, read_raw_xml_from_body, read_xml_from_body,
};
#[cfg(feature = "serde")]
pub use body::{
    build_serde_xml_http_request, build_serde_xml_http_response, read_serde_xml_from_body,
};
pub use error::{HttpXmlError, HttpXmlFailureKind};
pub use media_type::{
    MtomContentType, MultipartRelatedContentType, OutputXmlCharset, ParsedMediaType,
    decode_http_xml_bytes, encode_http_xml_bytes, is_xml_media_type, parse_media_type,
    parse_mtom_content_type, parse_multipart_related_content_type,
};
pub use mtom::{
    MimeMultipartPart, MimeTransferEncoding, MtomAttachment, MtomLimits, MtomPackage,
    MultipartRelatedPackage, parse_mtom_package, parse_multipart_related_package,
    read_mtom_from_body, write_mtom_package, write_multipart_related_package,
};
#[cfg(all(feature = "reqwest", feature = "streaming-mtom"))]
pub use reqwest_ext::FramedSoapResponse;
#[cfg(feature = "reqwest")]
pub use reqwest_ext::{HttpXmlResponse, ReqwestXmlClientExt, ensure_aws_lc_rustls_provider};
