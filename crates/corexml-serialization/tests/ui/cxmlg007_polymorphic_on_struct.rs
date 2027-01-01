use corexml_serialization::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(polymorphic)]
struct BadPolymorphicStruct {
    value: String,
}

fn main() {}
