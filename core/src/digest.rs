// SPDX-License-Identifier: Apache-2.0
//! Algorithm-tagged digests, written as `"blake3:<hex>"` or `"sha384:<hex>"`.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest as _, Sha384};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Blake3,
    Sha384,
}

impl HashAlgorithm {
    fn prefix(self) -> &'static str {
        match self {
            HashAlgorithm::Blake3 => "blake3",
            HashAlgorithm::Sha384 => "sha384",
        }
    }

    fn output_len(self) -> usize {
        match self {
            HashAlgorithm::Blake3 => 32,
            HashAlgorithm::Sha384 => 48,
        }
    }

    pub fn digest(self, parts: &[&[u8]]) -> Digest {
        let bytes = match self {
            HashAlgorithm::Blake3 => {
                let mut hasher = blake3::Hasher::new();
                parts.iter().for_each(|part| {
                    hasher.update(part);
                });
                hasher.finalize().as_bytes().to_vec()
            }
            HashAlgorithm::Sha384 => {
                let mut hasher = Sha384::new();
                parts.iter().for_each(|part| hasher.update(part));
                hasher.finalize().to_vec()
            }
        };
        Digest {
            algorithm: self,
            bytes,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Digest {
    pub algorithm: HashAlgorithm,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid digest {0:?}: expected \"blake3:<64 hex>\" or \"sha384:<96 hex>\"")]
pub struct InvalidDigest(pub String);

impl std::str::FromStr for Digest {
    type Err = InvalidDigest;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidDigest(text.to_owned());
        let (prefix, hex_part) = text.split_once(':').ok_or_else(invalid)?;
        let algorithm = match prefix {
            "blake3" => HashAlgorithm::Blake3,
            "sha384" => HashAlgorithm::Sha384,
            _ => return Err(invalid()),
        };
        let bytes = hex::decode(hex_part).map_err(|_| invalid())?;
        if bytes.len() != algorithm.output_len() || hex_part.chars().any(|c| c.is_ascii_uppercase())
        {
            return Err(invalid());
        }
        Ok(Digest { algorithm, bytes })
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}:{}",
            self.algorithm.prefix(),
            hex::encode(&self.bytes)
        )
    }
}

impl Serialize for Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_form_round_trips() {
        for algorithm in [HashAlgorithm::Blake3, HashAlgorithm::Sha384] {
            let digest = algorithm.digest(&[b"unio"]);
            assert_eq!(digest.to_string().parse::<Digest>().unwrap(), digest);
        }
    }

    #[test]
    fn rejects_wrong_length_and_unknown_algorithm() {
        assert!("blake3:abcd".parse::<Digest>().is_err());
        assert!(format!("md5:{}", "0".repeat(32)).parse::<Digest>().is_err());
    }
}
