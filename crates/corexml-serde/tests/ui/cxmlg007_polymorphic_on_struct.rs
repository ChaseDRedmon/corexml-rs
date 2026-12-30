use corexml_serde::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(polymorphic)]
struct BadPolymorphicStruct {
    value: String,
}

fn main() {}
