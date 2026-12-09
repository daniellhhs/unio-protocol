// SPDX-License-Identifier: Apache-2.0
//! UNIO Protocol core (v0.1).
//!
//! What this crate does today (see `spec/rfcs/0003-pqc-hybrid-security-and-integrity.md`):
//! - deterministic CBOR encoding (RFC 8949 §4.2) used for every hash and signature;
//! - the three cryptographic profiles, each with exactly one algorithm per function;
//! - composite identity signatures (Ed25519 + ML-DSA-65) and ML-DSA-87 for the strict profile;
//! - the two-part envelope: a minimal outer header and an inner payload that is sealed by MLS;
//! - the per-`(sender_did, device_id, thread_id)` integrity chain, signed checkpoints and
//!   deterministic ordering of concurrent device streams;
//! - the Merkle chunk tree for attachments and backups.
//!
//! Not yet here: MLS group state and payload encryption (planned on `openmls` once its
//! X-Wing ciphersuite is available), key transparency and the node/transport layer.

pub mod canonical;
pub mod chain;
pub mod digest;
pub mod envelope;
pub mod identity;
pub mod merkle;
pub mod ordering;
pub mod profile;

pub use chain::{ChainError, ChainKey, ChainTracker, Checkpoint};
pub use digest::{Digest, HashAlgorithm};
pub use envelope::{
    Authentication, Confidentiality, DowngradeNotice, EnvelopeError, InnerPayload, OuterHeader,
    SealedEnvelope, TextFallback, TypedObject, UNIO_VERSION,
};
pub use identity::{CompositeSignature, IdentityPublicKeys, IdentitySigner, SignatureError};
pub use merkle::{chunks_to_retransmit, MerkleProof, MerkleTree};
pub use profile::CryptoProfile;
