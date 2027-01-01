use corexml_serialization::{XmlAnyElement, XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
struct TwoAnyElements {
    #[xml(any_element)]
    first: Vec<XmlAnyElement>,
    #[xml(any_element)]
    second: Vec<XmlAnyElement>,
}

fn main() {}
