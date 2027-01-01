use corexml_serialization::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
struct DuplicateWireName {
    #[xml(rename = "Code")]
    primary: String,
    #[xml(rename = "Code")]
    secondary: String,
}

fn main() {}
