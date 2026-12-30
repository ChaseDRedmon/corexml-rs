use corexml_serde::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(polymorphic, choice)]
enum ConflictingEnum {
    A(String),
}

fn main() {}
