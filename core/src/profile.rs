// SPDX-License-Identifier: Apache-2.0
//! Cryptographic profiles. Each profile fixes exactly one algorithm per function.

use serde::{Deserialize, Serialize};

use crate::digest::HashAlgorithm;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CryptoProfile {
    /// Default. X-Wing KEM, Ed25519 + ML-DSA-65 composite signature, AES-256-GCM, BLAKE3, HKDF-SHA-384.
    #[serde(rename = "UNIO-PQ-HYBRID-1")]
    PqHybrid1,
    /// Same as the default with ChaCha20-Poly1305, for devices without AES acceleration.
    #[serde(rename = "UNIO-CHACHA-HYBRID-1")]
    ChachaHybrid1,
    /// Institutional, FIPS-aligned: ML-KEM-1024, ML-DSA-87, AES-256-GCM, SHA-384, HKDF-SHA-384.
    #[serde(rename = "UNIO-PQ-STRICT-1")]
    PqStrict1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEncapsulation {
    /// X25519 + ML-KEM-768 combined with the X-Wing combiner.
    XWing,
    MlKem1024,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentitySignatureScheme {
    /// Both signatures are required to verify (AND composition).
    Ed25519PlusMlDsa65,
    MlDsa87,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aead {
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CryptoProfile {
    pub const ALL: [CryptoProfile; 3] = [
        CryptoProfile::PqHybrid1,
        CryptoProfile::ChachaHybrid1,
        CryptoProfile::PqStrict1,
    ];

    pub fn id(self) -> &'static str {
        match self {
            CryptoProfile::PqHybrid1 => "UNIO-PQ-HYBRID-1",
            CryptoProfile::ChachaHybrid1 => "UNIO-CHACHA-HYBRID-1",
            CryptoProfile::PqStrict1 => "UNIO-PQ-STRICT-1",
        }
    }

    pub fn key_encapsulation(self) -> KeyEncapsulation {
        match self {
            CryptoProfile::PqHybrid1 | CryptoProfile::ChachaHybrid1 => KeyEncapsulation::XWing,
            CryptoProfile::PqStrict1 => KeyEncapsulation::MlKem1024,
        }
    }

    pub fn signature_scheme(self) -> IdentitySignatureScheme {
        match self {
            CryptoProfile::PqHybrid1 | CryptoProfile::ChachaHybrid1 => {
                IdentitySignatureScheme::Ed25519PlusMlDsa65
            }
            CryptoProfile::PqStrict1 => IdentitySignatureScheme::MlDsa87,
        }
    }

    pub fn aead(self) -> Aead {
        match self {
            CryptoProfile::PqHybrid1 | CryptoProfile::PqStrict1 => Aead::Aes256Gcm,
            CryptoProfile::ChachaHybrid1 => Aead::ChaCha20Poly1305,
        }
    }

    pub fn hash(self) -> HashAlgorithm {
        match self {
            CryptoProfile::PqHybrid1 | CryptoProfile::ChachaHybrid1 => HashAlgorithm::Blake3,
            CryptoProfile::PqStrict1 => HashAlgorithm::Sha384,
        }
    }

    /// Strict conversations never leave end-to-end encryption, not even with consent.
    pub fn permits_consented_downgrade(self) -> bool {
        !matches!(self, CryptoProfile::PqStrict1)
    }
}
