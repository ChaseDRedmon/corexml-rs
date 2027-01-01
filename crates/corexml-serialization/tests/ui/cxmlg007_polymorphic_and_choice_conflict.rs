use corexml_serialization::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(polymorphic, choice)]
enum ConflictingEnum {
    A(String),
}

fn main() {}
