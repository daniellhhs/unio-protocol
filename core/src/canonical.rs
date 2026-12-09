// SPDX-License-Identifier: Apache-2.0
//! Deterministic CBOR (RFC 8949 §4.2.1 "core deterministic encoding").
//!
//! Every digest and signature in UNIO is computed over these bytes, so two implementations
//! that agree on the data always agree on the hash. Rules applied here:
//! - integers, lengths and tags use the shortest form (ciborium already does this);
//! - only definite lengths;
//! - map keys are sorted by the bytewise order of their own deterministic encoding;
//! - floating point is rejected: protocol amounts and measures are strings or integers.

use ciborium::Value;
use serde::Serialize;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("value cannot be represented as CBOR: {0}")]
    Unrepresentable(String),
    #[error(
        "floating point values are not allowed in canonical UNIO data; use a string or an integer"
    )]
    FloatNotAllowed,
    #[error("map has two entries with the same key")]
    DuplicateMapKey,
}

/// Encodes `value` as deterministic CBOR.
pub fn to_canonical_cbor<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let generic = Value::serialized(value)
        .map_err(|error| CanonicalError::Unrepresentable(error.to_string()))?;
    let sorted = into_deterministic(generic)?;
    Ok(encode(&sorted))
}

fn encode(value: &Value) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("writing CBOR to a Vec cannot fail");
    bytes
}

fn into_deterministic(value: Value) -> Result<Value, CanonicalError> {
    Ok(match value {
        Value::Float(_) => return Err(CanonicalError::FloatNotAllowed),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(into_deterministic)
                .collect::<Result<_, _>>()?,
        ),
        Value::Tag(tag, inner) => Value::Tag(tag, Box::new(into_deterministic(*inner)?)),
        Value::Map(entries) => {
            let mut keyed = entries
                .into_iter()
                .map(|(key, entry)| {
                    let key = into_deterministic(key)?;
                    Ok((encode(&key), key, into_deterministic(entry)?))
                })
                .collect::<Result<Vec<_>, CanonicalError>>()?;
            keyed.sort_by(|left, right| left.0.cmp(&right.0));
            if keyed.windows(2).any(|pair| pair[0].0 == pair[1].0) {
                return Err(CanonicalError::DuplicateMapKey);
            }
            Value::Map(
                keyed
                    .into_iter()
                    .map(|(_, key, entry)| (key, entry))
                    .collect(),
            )
        }
        other => other,
    })
}

/// Bytes covered by a signature or a domain-separated digest: `tag || 0x00 || canonical_cbor`.
pub fn domain_separated(domain_tag: &str, canonical_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(domain_tag.len() + 1 + canonical_bytes.len());
    message.extend_from_slice(domain_tag.as_bytes());
    message.push(0x00);
    message.extend_from_slice(canonical_bytes);
    message
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn key_order_does_not_change_the_encoding() {
        let first = json!({"b": 1, "a": {"y": true, "x": "s"}});
        let second = json!({"a": {"x": "s", "y": true}, "b": 1});
        assert_eq!(
            to_canonical_cbor(&first).unwrap(),
            to_canonical_cbor(&second).unwrap()
        );
    }

    #[test]
    fn shorter_keys_sort_first_as_rfc_8949_requires() {
        // "z" encodes as 0x61 0x7a, "aa" as 0x62 0x61 0x61: the shorter key comes first.
        let bytes = to_canonical_cbor(&json!({"aa": 0, "z": 0})).unwrap();
        assert_eq!(bytes, vec![0xa2, 0x61, b'z', 0x00, 0x62, b'a', b'a', 0x00]);
    }

    #[test]
    fn integers_use_the_shortest_form() {
        assert_eq!(to_canonical_cbor(&23u64).unwrap(), vec![0x17]);
        assert_eq!(to_canonical_cbor(&24u64).unwrap(), vec![0x18, 0x18]);
        assert_eq!(to_canonical_cbor(&1000u64).unwrap(), vec![0x19, 0x03, 0xe8]);
    }

    #[test]
    fn floats_are_rejected() {
        assert_eq!(
            to_canonical_cbor(&json!({"amount": 150.0})),
            Err(CanonicalError::FloatNotAllowed)
        );
    }
}
