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
//! - the Merkle chunk tree for attachments and backups;
//! - MLS (RFC 9420) group state on `openmls` sealing the inner payload behind
//!   [`seal::PayloadSealer`], with the X-Wing ciphersuite for the hybrid profiles (ADR 0001).
//!
//! Not yet here: an MLS ciphersuite for `UNIO-PQ-STRICT-1`, key transparency and the
//! node/transport layer.

pub mod canonical;
pub mod chain;
pub mod digest;
pub mod envelope;
pub mod identity;
pub mod merkle;
pub mod mls;
pub mod ordering;
pub mod profile;
pub mod seal;

pub use chain::{ChainError, ChainKey, ChainTracker, Checkpoint};
pub use digest::{Digest, HashAlgorithm};
pub use envelope::{
    Authentication, Confidentiality, DowngradeNotice, EnvelopeError, InnerPayload, OuterHeader,
    SealedEnvelope, TextFallback, TypedObject, UNIO_VERSION,
};
pub use identity::{CompositeSignature, IdentityPublicKeys, IdentitySigner, SignatureError};
pub use merkle::{chunks_to_retransmit, MerkleProof, MerkleTree};
pub use mls::{ciphersuite_for, MlsMember};
pub use profile::CryptoProfile;
pub use seal::{member_identity, open_envelope, seal_envelope, Opened, PayloadSealer, SealError};
