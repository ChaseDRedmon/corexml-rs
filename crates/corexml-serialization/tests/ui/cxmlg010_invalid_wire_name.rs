use corexml_serialization::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(root = "1InvalidName")]
struct BadRootName {
    value: String,
}

fn main() {}
