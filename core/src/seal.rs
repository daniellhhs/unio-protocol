// SPDX-License-Identifier: Apache-2.0
//! Sealing and opening envelopes (RFC 0003 §§4, 5, 7, 9).
//!
//! [`PayloadSealer`] hides the group cipher (MLS, see [`crate::mls`]) from the rest of the core.
//! [`seal_envelope`] and [`open_envelope`] are the only paths a client needs: they apply every
//! receiver rule in order, so a payload that fails one never reaches the integrity chain.

use crate::chain::{ChainError, ChainTracker};
use crate::envelope::{
    Authentication, Confidentiality, DowngradeNotice, EnvelopeError, InnerPayload, RoutingInfo,
    SealedEnvelope,
};
use crate::identity::IdentityPublicKeys;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SealError {
    #[error("profile {0} has no stable MLS ciphersuite yet (see ADR 0001)")]
    SuitePending(&'static str),
    #[error("MLS: {0}")]
    Mls(String),
    #[error("this device is not a member of an MLS group yet")]
    NoGroup,
    #[error(
        "the group uses ciphersuite {group:#06x}, but profile {profile} requires {expected:#06x}"
    )]
    WrongCiphersuite {
        profile: &'static str,
        group: u16,
        expected: u16,
    },
    #[error("expected an MLS application message")]
    NotApplicationMessage,
    #[error("outer header epoch {header} does not match the MLS message epoch {message}")]
    EpochMismatch { header: u64, message: u64 },
    #[error("MLS sender {mls} does not match the payload sender {payload}")]
    SenderMismatch { mls: String, payload: String },
    #[error("no identity keys known for {0}")]
    UnknownSender(String),
    #[error("a public envelope must carry an identity signature")]
    PublicMustBeSigned,
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error(transparent)]
    Chain(#[from] ChainError),
}

/// What [`PayloadSealer::open`] returns: the plaintext and who the group cipher says sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    pub plaintext: Vec<u8>,
    /// Group-authenticated sender, as built by [`member_identity`].
    pub sender_identity: String,
}

/// The group cipher that seals the canonical inner payload.
pub trait PayloadSealer {
    /// Current group epoch; travels in the outer header (RFC 0003 §5.4).
    fn epoch(&self) -> u64;
    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealError>;
    /// Opens a message that the outer header says belongs to `epoch`.
    fn open(&mut self, epoch: u64, ciphertext: &[u8]) -> Result<Opened, SealError>;
}

/// Identity a device uses inside the group; binds the MLS sender to the inner payload (ADR 0002).
pub fn member_identity(sender_did: &str, device_id: &str) -> String {
    format!("{sender_did}#{device_id}")
}

/// Seals `payload` for the group and builds the envelope a relay will see.
pub fn seal_envelope(
    sealer: &mut impl PayloadSealer,
    routing_token: &str,
    payload: &InnerPayload,
    downgrade_notice: Option<DowngradeNotice>,
) -> Result<SealedEnvelope, SealError> {
    let ciphertext = sealer.seal(&payload.canonical_bytes()?)?;
    let routing = RoutingInfo {
        envelope_id: payload.envelope_id.clone(),
        routing_token: routing_token.to_owned(),
        epoch: sealer.epoch(),
        crypto_profile: payload.crypto_profile,
        confidentiality: Confidentiality::EndToEnd,
        downgrade_notice,
    };
    Ok(SealedEnvelope::assemble(routing, ciphertext)?)
}

/// Receiver pipeline: transport integrity → open → header match → sender binding →
/// authentication → chain → embedded checkpoint. `sender_keys` looks up the identity keys of
/// `(sender_did, device_id)`, e.g. from the sender's manifest.
pub fn open_envelope(
    sealer: &mut impl PayloadSealer,
    envelope: &SealedEnvelope,
    sender_keys: impl Fn(&str, &str) -> Option<IdentityPublicKeys>,
    tracker: &mut ChainTracker,
) -> Result<InnerPayload, SealError> {
    envelope.verify_transport_integrity()?;
    let (bytes, mls_sender) = match envelope.outer.confidentiality {
        Confidentiality::EndToEnd => {
            let opened = sealer.open(envelope.outer.epoch, &envelope.payload)?;
            (opened.plaintext, Some(opened.sender_identity))
        }
        Confidentiality::Public => (envelope.payload.clone(), None),
    };
    let payload = InnerPayload::from_canonical_bytes(&bytes)?;
    payload.check_matches(&envelope.outer)?;
    let claimed = member_identity(&payload.sender_did, &payload.device_id);
    match mls_sender {
        Some(mls) if mls != claimed => {
            return Err(SealError::SenderMismatch {
                mls,
                payload: claimed,
            })
        }
        None if payload.authentication == Authentication::Deniable => {
            return Err(SealError::PublicMustBeSigned)
        }
        _ => {}
    }
    let keys = sender_keys(&payload.sender_did, &payload.device_id)
        .ok_or(SealError::UnknownSender(claimed))?;
    payload.verify_authentication(&keys)?;
    tracker.accept(&payload)?;
    if let Some(checkpoint) = &payload.checkpoint {
        if checkpoint.chain_key != payload.chain_key() {
            return Err(ChainError::WrongStream.into());
        }
        checkpoint.verify(&keys)?;
        tracker.reconcile(checkpoint)?;
    }
    Ok(payload)
}
