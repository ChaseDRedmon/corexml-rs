use corexml_serialization::{XmlDeserialize, XmlSerialize};

#[derive(XmlSerialize, XmlDeserialize)]
#[xml(choice)]
enum DuplicateChoice {
    #[xml(rename = "Item")]
    First(String),
    #[xml(rename = "Item")]
    Second(i32),
}

fn main() {}
