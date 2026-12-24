//! Strict JSON parsing helpers that reject duplicate object keys.
//!
//! `serde_json::Value` keeps the last value for a repeated key, which makes
//! signed or verification-relevant documents ambiguous: different parsers
//! (or a signature canonicalizer and a consumer) can disagree about what the
//! document says. Every security-sensitive parse goes through here instead.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, Deserialize, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = Unique;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Unique(Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(Unique(Value::from(v)))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Unique(Value::String(v.to_string())))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Unique(Value::String(v)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Unique(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Unique(Value::Null))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
        while let Some(Unique(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Unique(Value::Array(out)))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut out = serde_json::Map::new();
        let mut seen = HashSet::new();
        while let Some(k) = map.next_key::<String>()? {
            if !seen.insert(k.clone()) {
                return Err(de::Error::custom(format!("duplicate object key {k:?}")));
            }
            let Unique(v) = map.next_value()?;
            out.insert(k, v);
        }
        Ok(Unique(Value::Object(out)))
    }
}

/// Parse one JSON document, rejecting duplicate object keys at any depth.
pub fn parse(bytes: &[u8]) -> Result<Value, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let Unique(v) = Unique::deserialize(&mut de)?;
    de.end()?;
    Ok(v)
}

/// Parse typed JSON, rejecting duplicate object keys at any depth.
pub fn from_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_json::Error> {
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let Unique(v) = Unique::deserialize(&mut de)?;
    de.end()?;
    serde_json::from_value(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_at_any_depth() {
        let e = parse(br#"{"a":1,"a":2}"#).unwrap_err().to_string();
        assert!(e.contains("duplicate object key \"a\""), "{e}");
        let e = from_slice::<Value>(br#"{"x":{"k":true,"k":false}}"#)
            .unwrap_err()
            .to_string();
        assert!(e.contains("duplicate object key \"k\""), "{e}");
    }

    #[test]
    fn accepts_ordinary_documents() {
        let v = parse(br#"{"a":[1,2.5,null,true,"x"],"b":{"c":{}}}"#).unwrap();
        assert_eq!(v["a"][3], Value::Bool(true));
        let b: bool = from_slice(b"true").unwrap();
        assert!(b);
    }
}
