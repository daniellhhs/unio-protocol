// SPDX-License-Identifier: Apache-2.0
//! Sealing and opening envelopes (RFC 0003 §§4, 5, 7, 9).
//!
//! [`PayloadSealer`] hides the group cipher (MLS, see [`crate::mls`]) from the rest of the core.
//! [`seal_envelope`] and [`open_envelope`] are the only paths a client needs: they apply every
//! receiver rule in order, so a payload that fails one never reaches the integrity chain.

use crate::chain::{ChainError, ChainTracker};
use crate::envelope::{
    Confidentiality, DowngradeNotice, EnvelopeError, InnerPayload, RoutingInfo, SealedEnvelope,
};
use crate::identity::IdentityPublicKeys;
use crate::profile::CryptoProfile;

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
    #[error("MLS handshake messages (Commit, Proposal) are not processed yet (US-006)")]
    UnexpectedHandshake,
    #[error("payload profile {payload} differs from the group profile {group}")]
    ProfileMismatch {
        group: &'static str,
        payload: &'static str,
    },
    #[error("invalid MLS member identity {0:?}: expected one `did#device`, unique in the group")]
    InvalidMemberIdentity(String),
    #[error("outer header epoch {header} does not match the MLS message epoch {message}")]
    EpochMismatch { header: u64, message: u64 },
    #[error("MLS sender {mls} does not match the payload sender {payload}")]
    SenderMismatch { mls: String, payload: String },
    #[error("no identity keys known for {0}")]
    UnknownSender(String),
    #[error(
        "public envelopes are not opened by a conversation; use the public-alert path (US-052)"
    )]
    PublicEnvelope,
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
    /// The conversation's single profile (RFC 0003 §3); every payload must use it.
    fn profile(&self) -> CryptoProfile;
    /// Current group epoch; travels in the outer header (RFC 0003 §5.4).
    fn epoch(&self) -> u64;
    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealError>;
    /// Opens a message that the outer header says belongs to `epoch`.
    fn open(&mut self, epoch: u64, ciphertext: &[u8]) -> Result<Opened, SealError>;
}

/// Identity a device uses inside the group; binds the MLS sender to the inner payload (ADR 0002).
/// A DID never contains `#`, so a valid identity has exactly one; see [`is_valid_member_identity`].
pub fn member_identity(sender_did: &str, device_id: &str) -> String {
    format!("{sender_did}#{device_id}")
}

/// One `#` separating a non-empty DID from a non-empty device id, so the split is unambiguous.
pub fn is_valid_member_identity(identity: &str) -> bool {
    matches!(identity.split_once('#'), Some((did, device)) if !did.is_empty() && !device.is_empty() && !device.contains('#'))
}

fn check_profile(sealer: &impl PayloadSealer, payload: &InnerPayload) -> Result<(), SealError> {
    if payload.crypto_profile != sealer.profile() {
        return Err(SealError::ProfileMismatch {
            group: sealer.profile().id(),
            payload: payload.crypto_profile.id(),
        });
    }
    Ok(())
}

/// Seals `payload` for the group and builds the envelope a relay will see.
pub fn seal_envelope(
    sealer: &mut impl PayloadSealer,
    routing_token: &str,
    payload: &InnerPayload,
    downgrade_notice: Option<DowngradeNotice>,
) -> Result<SealedEnvelope, SealError> {
    check_profile(sealer, payload)?;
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

/// Receiver pipeline: transport integrity → open → header and profile match → sender binding →
/// authentication → embedded checkpoint signature → chain. Every check that can fail runs
/// before the chain advances, so a rejected envelope never consumes a `seq_no`. `sender_keys` looks up the identity keys of
/// `(sender_did, device_id)`, e.g. from the sender's manifest.
pub fn open_envelope(
    sealer: &mut impl PayloadSealer,
    envelope: &SealedEnvelope,
    sender_keys: impl Fn(&str, &str) -> Option<IdentityPublicKeys>,
    tracker: &mut ChainTracker,
) -> Result<InnerPayload, SealError> {
    envelope.verify_transport_integrity()?;
    // A public payload re-wrapped by a member would publish private, signed content (RFC 0006).
    if envelope.outer.confidentiality == Confidentiality::Public {
        return Err(SealError::PublicEnvelope);
    }
    let opened = sealer.open(envelope.outer.epoch, &envelope.payload)?;
    let payload = InnerPayload::from_canonical_bytes(&opened.plaintext)?;
    payload.check_matches(&envelope.outer)?;
    check_profile(sealer, &payload)?;
    let claimed = member_identity(&payload.sender_did, &payload.device_id);
    if opened.sender_identity != claimed {
        return Err(SealError::SenderMismatch {
            mls: opened.sender_identity,
            payload: claimed,
        });
    }
    let keys = sender_keys(&payload.sender_did, &payload.device_id)
        .ok_or(SealError::UnknownSender(claimed))?;
    payload.verify_authentication(&keys)?;
    if let Some(checkpoint) = &payload.checkpoint {
        if checkpoint.chain_key != payload.chain_key() {
            return Err(ChainError::WrongStream.into());
        }
        checkpoint.verify(&keys)?;
    }
    tracker.accept(&payload)?;
    if let Some(checkpoint) = &payload.checkpoint {
        tracker.reconcile(checkpoint)?;
    }
    Ok(payload)
}
