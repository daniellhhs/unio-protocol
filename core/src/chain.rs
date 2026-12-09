// SPDX-License-Identifier: Apache-2.0
//! Integrity chain per `(sender_did, device_id, thread_id)` and signed checkpoints.
//!
//! Each device keeps its own stream in a thread, so two devices of the same person never
//! fight over one `seq_no`. Within a stream:
//! - `seq_no` grows by exactly one → gaps, replays and reordering are detected;
//! - `prev_hash` is the chain digest of the previous payload → a relay cannot drop or alter
//!   a message in the middle;
//! - a signed [`Checkpoint`] announces the head (`head_seq_no`, `head_hash`) → a relay cannot
//!   silently drop the tail either.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::canonical::to_canonical_cbor;
use crate::digest::Digest;
use crate::envelope::{EnvelopeError, InnerPayload};
use crate::identity::{CompositeSignature, IdentityPublicKeys, IdentitySigner, SignatureError};
use crate::profile::CryptoProfile;

pub const CHECKPOINT_SIGNATURE_DOMAIN: &str = "UNIO/v0.1/checkpoint/signature";

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ChainKey {
    pub sender_did: String,
    pub device_id: String,
    pub thread_id: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ChainError {
    #[error("stream must start at seq_no 0 without prev_hash; got seq_no {0}")]
    BadGenesis(u64),
    #[error("gap: expected seq_no {expected}, got {got} (messages lost or withheld)")]
    Gap { expected: u64, got: u64 },
    #[error(
        "seq_no {got} was already accepted (replay or duplicate); next expected is {expected}"
    )]
    Replay { expected: u64, got: u64 },
    #[error("prev_hash does not match the previous payload: history was altered or a message was swapped")]
    BrokenChain,
    #[error("tail truncated: checkpoint announces seq_no {announced}, but only up to {received:?} arrived")]
    TailTruncated {
        announced: u64,
        received: Option<u64>,
    },
    #[error("fork: checkpoint head_hash for seq_no {seq_no} differs from the payload received")]
    ForkDetected { seq_no: u64 },
    #[error("checkpoint belongs to another stream")]
    WrongStream,
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StreamHead {
    seq_no: u64,
    head_hash: Digest,
}

/// Receiver-side state: the last verified head of every stream.
#[derive(Debug, Default)]
pub struct ChainTracker {
    heads: HashMap<ChainKey, StreamHead>,
}

impl ChainTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts `payload` only if it is the exact next link of its stream.
    /// Authentication (signature or MLS) must be checked before calling this.
    pub fn accept(&mut self, payload: &InnerPayload) -> Result<(), ChainError> {
        let key = payload.chain_key();
        match self.heads.get(&key) {
            None if payload.seq_no != 0 || payload.prev_hash.is_some() => {
                return Err(ChainError::BadGenesis(payload.seq_no))
            }
            None => {}
            Some(head) => {
                let expected = head.seq_no + 1;
                if payload.seq_no < expected {
                    return Err(ChainError::Replay {
                        expected,
                        got: payload.seq_no,
                    });
                }
                if payload.seq_no > expected {
                    return Err(ChainError::Gap {
                        expected,
                        got: payload.seq_no,
                    });
                }
                if payload.prev_hash.as_ref() != Some(&head.head_hash) {
                    return Err(ChainError::BrokenChain);
                }
            }
        }
        let head_hash = payload.chain_digest()?;
        self.heads.insert(
            key,
            StreamHead {
                seq_no: payload.seq_no,
                head_hash,
            },
        );
        Ok(())
    }

    pub fn head_seq_no(&self, key: &ChainKey) -> Option<u64> {
        self.heads.get(key).map(|head| head.seq_no)
    }

    /// Compares a verified checkpoint with what has arrived. A checkpoint older than the local
    /// head is accepted: it only proves history the receiver already chained.
    pub fn reconcile(&self, checkpoint: &Checkpoint) -> Result<(), ChainError> {
        let head = self.heads.get(&checkpoint.chain_key);
        let received = head.map(|head| head.seq_no);
        match head {
            Some(head) if head.seq_no == checkpoint.head_seq_no => {
                if head.head_hash == checkpoint.head_hash {
                    Ok(())
                } else {
                    Err(ChainError::ForkDetected {
                        seq_no: head.seq_no,
                    })
                }
            }
            Some(head) if head.seq_no > checkpoint.head_seq_no => Ok(()),
            _ => Err(ChainError::TailTruncated {
                announced: checkpoint.head_seq_no,
                received,
            }),
        }
    }
}

/// Signed statement "my stream ends at `head_seq_no` with `head_hash`". Emitted periodically,
/// when a session or batch closes, and inside heartbeats when the stream is idle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub chain_key: ChainKey,
    pub crypto_profile: CryptoProfile,
    pub head_seq_no: u64,
    pub head_hash: Digest,
    pub issued_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<CompositeSignature>,
}

impl Checkpoint {
    /// Builds and signs the checkpoint for the stream whose last payload is `head`.
    pub fn for_head(
        head: &InnerPayload,
        issued_at: &str,
        signer: &IdentitySigner,
    ) -> Result<Self, ChainError> {
        let mut checkpoint = Self {
            chain_key: head.chain_key(),
            crypto_profile: head.crypto_profile,
            head_seq_no: head.seq_no,
            head_hash: head.chain_digest()?,
            issued_at: issued_at.to_owned(),
            signature: None,
        };
        let bytes = checkpoint.unsigned_canonical_bytes()?;
        checkpoint.signature = Some(signer.sign(CHECKPOINT_SIGNATURE_DOMAIN, &bytes));
        Ok(checkpoint)
    }

    /// Checkpoints are always identity-signed, even in deniable conversations: they reveal
    /// a count and a hash, never content.
    pub fn verify(&self, keys: &IdentityPublicKeys) -> Result<(), ChainError> {
        let signature = self
            .signature
            .as_ref()
            .ok_or(EnvelopeError::Signature(SignatureError::Missing))?;
        keys.verify(
            CHECKPOINT_SIGNATURE_DOMAIN,
            &self.unsigned_canonical_bytes()?,
            signature,
        )
        .map_err(EnvelopeError::from)?;
        Ok(())
    }

    fn unsigned_canonical_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let unsigned = Self {
            signature: None,
            ..self.clone()
        };
        Ok(to_canonical_cbor(&unsigned)?)
    }
}
