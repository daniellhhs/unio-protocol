// SPDX-License-Identifier: Apache-2.0
//! UNIO core v0.1: canonical envelope, `prev_hash` chain, Ed25519 signature.
//! shortcut: ML-DSA-65 dual signature and ML-KEM encryption are not implemented yet (RFC 0003), add before v0.2.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum UnioError {
    #[error("bad prev_hash: chain broken or message omitted")]
    BrokenChain,
    #[error("bad seq_no: expected {expected}, got {got}")]
    BadSeq { expected: u64, got: u64 },
    #[error("payload_hash mismatch")]
    PayloadHash,
    #[error("signature missing or invalid")]
    BadSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnioEnvelope {
    pub unio_version: String,
    pub id: String,
    pub timestamp: String,
    pub thread_id: String,
    pub seq_no: u64,
    pub prev_hash: Option<String>,
    pub sender_did: String,
    pub crypto_profile: String,
    pub payload_hash: String,
    pub object: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_ed25519: Option<String>,
}

/// Canonical JSON: serde_json's default map is a BTreeMap, so keys are sorted and output is compact.
fn canonical(v: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::to_value(v).expect("serializable")).expect("serializable")
}

fn blake3_tag(bytes: &[u8]) -> String {
    format!("blake3:{}", blake3::hash(bytes).to_hex())
}

impl UnioEnvelope {
    /// Builds the next envelope of a thread. `prev` is the previous envelope (None for seq_no 0).
    pub fn new(
        id: &str, timestamp: &str, thread_id: &str, sender_did: &str,
        object: Value, prev: Option<&UnioEnvelope>,
    ) -> Self {
        Self {
            unio_version: "0.1.0".into(),
            id: id.into(),
            timestamp: timestamp.into(),
            thread_id: thread_id.into(),
            seq_no: prev.map_or(0, |p| p.seq_no + 1),
            prev_hash: prev.map(|p| p.digest()),
            sender_did: sender_did.into(),
            crypto_profile: "UNIO-CONSTRAINED-1".into(),
            payload_hash: blake3_tag(&canonical(&object)),
            object,
            signature_ed25519: None,
        }
    }

    fn signing_bytes(&self) -> Vec<u8> {
        let mut e = self.clone();
        e.signature_ed25519 = None;
        canonical(&e)
    }

    /// Digest of the envelope without signatures; this is what the next envelope stores as `prev_hash`.
    pub fn digest(&self) -> String {
        blake3_tag(&self.signing_bytes())
    }

    pub fn sign(&mut self, key: &SigningKey) {
        let sig = key.sign(&self.signing_bytes());
        self.signature_ed25519 = Some(B64.encode(sig.to_bytes()));
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<(), UnioError> {
        if self.payload_hash != blake3_tag(&canonical(&self.object)) {
            return Err(UnioError::PayloadHash);
        }
        let raw = self.signature_ed25519.as_ref()
            .and_then(|s| B64.decode(s).ok())
            .and_then(|b| Signature::from_slice(&b).ok())
            .ok_or(UnioError::BadSignature)?;
        key.verify(&self.signing_bytes(), &raw).map_err(|_| UnioError::BadSignature)
    }

    /// Checks that `self` correctly follows `prev` in the same thread.
    pub fn verify_follows(&self, prev: &UnioEnvelope) -> Result<(), UnioError> {
        let expected = prev.seq_no + 1;
        if self.seq_no != expected {
            return Err(UnioError::BadSeq { expected, got: self.seq_no });
        }
        if self.prev_hash.as_deref() != Some(prev.digest().as_str()) {
            return Err(UnioError::BrokenChain);
        }
        Ok(())
    }
}
