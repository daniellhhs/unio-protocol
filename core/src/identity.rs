// SPDX-License-Identifier: Apache-2.0
//! Identity signatures.
//!
//! - `UNIO-PQ-HYBRID-1` / `UNIO-CHACHA-HYBRID-1`: composite Ed25519 + ML-DSA-65. Both components
//!   sign the same message and BOTH must verify, so the signature stays secure while either
//!   algorithm is unbroken.
//! - `UNIO-PQ-STRICT-1`: ML-DSA-87 alone (FIPS 204).
//!
//! Every signature is domain separated: Ed25519 signs `tag || 0x00 || canonical_bytes`, and
//! ML-DSA signs `canonical_bytes` with `tag` as its FIPS 204 context string.

use ed25519_dalek::{Signer as _, Verifier as _};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams};
use serde::{Deserialize, Serialize};

use crate::canonical::domain_separated;
use crate::profile::{CryptoProfile, IdentitySignatureScheme};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignatureError {
    #[error("signature is missing")]
    Missing,
    #[error(
        "signature was made under profile {signed_with}, but the key belongs to {key_profile}"
    )]
    ProfileMismatch {
        signed_with: &'static str,
        key_profile: &'static str,
    },
    #[error("composite signature lacks its {0} component")]
    MissingComponent(&'static str),
    #[error("the {0} component of the signature does not verify")]
    Invalid(&'static str),
    #[error("public key for {0} is malformed")]
    MalformedPublicKey(&'static str),
}

/// A signature as carried on the wire, in the inner payload or in a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeSignature {
    pub profile: CryptoProfile,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_bytes"
    )]
    pub ed25519: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa: Vec<u8>,
}

/// Public half of an identity (or device) key, as published in the DID document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPublicKeys {
    pub profile: CryptoProfile,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_bytes"
    )]
    pub ed25519: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub ml_dsa: Vec<u8>,
}

enum MlDsaSigningKey {
    Level65(Box<ml_dsa::SigningKey<MlDsa65>>),
    Level87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

/// Private signing material for one device identity under one profile.
pub struct IdentitySigner {
    profile: CryptoProfile,
    ed25519: Option<ed25519_dalek::SigningKey>,
    ml_dsa: MlDsaSigningKey,
}

impl IdentitySigner {
    /// Derives the keys from 32-byte seeds. Seeds must come from a CSPRNG and be kept secret;
    /// `ed25519_seed` is ignored by profiles that do not use Ed25519.
    pub fn from_seeds(
        profile: CryptoProfile,
        ed25519_seed: [u8; 32],
        ml_dsa_seed: [u8; 32],
    ) -> Self {
        let seed = ml_dsa::Seed::from(ml_dsa_seed);
        match profile.signature_scheme() {
            IdentitySignatureScheme::Ed25519PlusMlDsa65 => Self {
                profile,
                ed25519: Some(ed25519_dalek::SigningKey::from_bytes(&ed25519_seed)),
                ml_dsa: MlDsaSigningKey::Level65(Box::new(ml_dsa::SigningKey::from_seed(&seed))),
            },
            IdentitySignatureScheme::MlDsa87 => Self {
                profile,
                ed25519: None,
                ml_dsa: MlDsaSigningKey::Level87(Box::new(ml_dsa::SigningKey::from_seed(&seed))),
            },
        }
    }

    pub fn profile(&self) -> CryptoProfile {
        self.profile
    }

    pub fn public_keys(&self) -> IdentityPublicKeys {
        IdentityPublicKeys {
            profile: self.profile,
            ed25519: self
                .ed25519
                .as_ref()
                .map(|key| key.verifying_key().to_bytes().to_vec()),
            ml_dsa: match &self.ml_dsa {
                MlDsaSigningKey::Level65(key) => {
                    key.expanded_key().verifying_key().encode().to_vec()
                }
                MlDsaSigningKey::Level87(key) => {
                    key.expanded_key().verifying_key().encode().to_vec()
                }
            },
        }
    }

    pub fn sign(&self, domain_tag: &str, canonical_bytes: &[u8]) -> CompositeSignature {
        CompositeSignature {
            profile: self.profile,
            ed25519: self.ed25519.as_ref().map(|key| {
                key.sign(&domain_separated(domain_tag, canonical_bytes))
                    .to_bytes()
                    .to_vec()
            }),
            ml_dsa: match &self.ml_dsa {
                MlDsaSigningKey::Level65(key) => sign_ml_dsa(key, domain_tag, canonical_bytes),
                MlDsaSigningKey::Level87(key) => sign_ml_dsa(key, domain_tag, canonical_bytes),
            },
        }
    }
}

fn sign_ml_dsa<P: MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    domain_tag: &str,
    canonical_bytes: &[u8],
) -> Vec<u8> {
    key.expanded_key()
        .sign_deterministic(canonical_bytes, domain_tag.as_bytes())
        .expect("UNIO domain tags are shorter than the 255-byte ML-DSA context limit")
        .encode()
        .to_vec()
}

impl IdentityPublicKeys {
    pub fn verify(
        &self,
        domain_tag: &str,
        canonical_bytes: &[u8],
        signature: &CompositeSignature,
    ) -> Result<(), SignatureError> {
        if signature.profile != self.profile {
            return Err(SignatureError::ProfileMismatch {
                signed_with: signature.profile.id(),
                key_profile: self.profile.id(),
            });
        }
        match self.profile.signature_scheme() {
            IdentitySignatureScheme::Ed25519PlusMlDsa65 => {
                self.verify_ed25519(domain_tag, canonical_bytes, signature)?;
                verify_ml_dsa::<MlDsa65>(
                    &self.ml_dsa,
                    domain_tag,
                    canonical_bytes,
                    &signature.ml_dsa,
                    "ML-DSA-65",
                )
            }
            IdentitySignatureScheme::MlDsa87 => verify_ml_dsa::<MlDsa87>(
                &self.ml_dsa,
                domain_tag,
                canonical_bytes,
                &signature.ml_dsa,
                "ML-DSA-87",
            ),
        }
    }

    fn verify_ed25519(
        &self,
        domain_tag: &str,
        canonical_bytes: &[u8],
        signature: &CompositeSignature,
    ) -> Result<(), SignatureError> {
        let public_key = self
            .ed25519
            .as_deref()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(&bytes).ok())
            .ok_or(SignatureError::MalformedPublicKey("Ed25519"))?;
        let component = signature
            .ed25519
            .as_deref()
            .ok_or(SignatureError::MissingComponent("Ed25519"))?;
        let component = ed25519_dalek::Signature::from_slice(component)
            .map_err(|_| SignatureError::Invalid("Ed25519"))?;
        public_key
            .verify(&domain_separated(domain_tag, canonical_bytes), &component)
            .map_err(|_| SignatureError::Invalid("Ed25519"))
    }
}

fn verify_ml_dsa<P: MlDsaParams>(
    public_key: &[u8],
    domain_tag: &str,
    canonical_bytes: &[u8],
    signature: &[u8],
    algorithm: &'static str,
) -> Result<(), SignatureError> {
    let encoded_key = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| SignatureError::MalformedPublicKey(algorithm))?;
    let public_key = ml_dsa::VerifyingKey::<P>::decode(&encoded_key);
    let signature = ml_dsa::Signature::<P>::try_from(signature)
        .map_err(|_| SignatureError::Invalid(algorithm))?;
    if public_key.verify_with_context(canonical_bytes, domain_tag.as_bytes(), &signature) {
        Ok(())
    } else {
        Err(SignatureError::Invalid(algorithm))
    }
}

mod optional_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_bytes(bytes),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<serde_bytes::ByteBuf>::deserialize(deserializer)
            .map(|bytes| bytes.map(|b| b.into_vec()))
    }
}
