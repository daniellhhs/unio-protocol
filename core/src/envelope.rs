// SPDX-License-Identifier: Apache-2.0
//! The two-part envelope.
//!
//! - [`OuterHeader`]: the only part a relay sees. It carries what is needed to route and to
//!   check transport integrity, nothing about the content, the thread or the tags.
//! - [`InnerPayload`]: sender, thread, chain position, tags and the typed object. It is
//!   encoded as deterministic CBOR and sealed by the MLS group of the conversation; only for
//!   `confidentiality = public` (e.g. a civil-defence alert) does it travel in the clear.

use serde::{Deserialize, Serialize};

use crate::canonical::{domain_separated, to_canonical_cbor, CanonicalError};
use crate::chain::{ChainKey, Checkpoint};
use crate::digest::Digest;
use crate::identity::{CompositeSignature, IdentityPublicKeys, IdentitySigner, SignatureError};
use crate::profile::CryptoProfile;

pub const UNIO_VERSION: &str = "0.1.0";
pub const INNER_SIGNATURE_DOMAIN: &str = "UNIO/v0.1/inner-payload/signature";
pub const INNER_CHAIN_DIGEST_DOMAIN: &str = "UNIO/v0.1/inner-payload/chain-digest";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvelopeError {
    #[error(transparent)]
    Canonical(#[from] CanonicalError),
    #[error(transparent)]
    Signature(#[from] SignatureError),
    #[error("payload hash in the outer header does not match the payload bytes")]
    PayloadHashMismatch,
    #[error("payload_size_bytes is {declared}, but the payload has {actual} bytes")]
    PayloadSizeMismatch { declared: u64, actual: u64 },
    #[error("profile {0} forbids leaving end-to-end encryption, even with consent")]
    DowngradeForbidden(&'static str),
    #[error("delivery to {0} would leave end-to-end encryption without a consented downgrade_notice for that adapter")]
    DowngradeNotConsented(String),
    #[error("a public envelope has no encryption to downgrade; remove downgrade_notice")]
    UnexpectedDowngradeNotice,
    #[error("profile {0} requires an identity signature on every payload (non-repudiation)")]
    IdentitySignatureRequired(&'static str),
    #[error("deniable payloads must not carry an identity signature")]
    DeniabilityViolated,
    #[error("inner payload {field} does not match the outer header")]
    HeaderMismatch { field: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidentiality {
    /// Sealed by the MLS group; relays only see the outer header.
    EndToEnd,
    /// Deliberately public (alerts, notices). Still signed and chained.
    Public,
}

/// Explicit, auditable record that the sender agreed to let this envelope leave E2EE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DowngradeNotice {
    /// Adapter that will receive the plaintext, e.g. `adapter.email`.
    pub target_adapter: String,
    pub reason: String,
    pub consented_by: String,
    pub consented_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OuterHeader {
    pub unio_version: String,
    pub envelope_id: String,
    /// Opaque token the node resolves to a mailbox; never a DID or a phone number in clear.
    pub routing_token: String,
    pub epoch: u64,
    pub crypto_profile: CryptoProfile,
    pub confidentiality: Confidentiality,
    pub payload_size_bytes: u64,
    pub payload_hash: Digest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub downgrade_notice: Option<DowngradeNotice>,
}

/// Everything the sender decides about routing before the payload is sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingInfo {
    pub envelope_id: String,
    pub routing_token: String,
    pub epoch: u64,
    pub crypto_profile: CryptoProfile,
    pub confidentiality: Confidentiality,
    pub downgrade_notice: Option<DowngradeNotice>,
}

/// Where a node or adapter is about to hand the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryTarget {
    pub adapter: String,
    pub supports_unio_e2ee: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub outer: OuterHeader,
    /// MLS ciphertext of the canonical inner payload, or the canonical inner payload itself
    /// when `confidentiality = public`.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

impl SealedEnvelope {
    pub fn assemble(routing: RoutingInfo, payload: Vec<u8>) -> Result<Self, EnvelopeError> {
        let envelope = Self {
            outer: OuterHeader {
                unio_version: UNIO_VERSION.to_owned(),
                envelope_id: routing.envelope_id,
                routing_token: routing.routing_token,
                epoch: routing.epoch,
                crypto_profile: routing.crypto_profile,
                confidentiality: routing.confidentiality,
                payload_size_bytes: payload.len() as u64,
                payload_hash: routing.crypto_profile.hash().digest(&[&payload]),
                downgrade_notice: routing.downgrade_notice,
            },
            payload,
        };
        envelope.check_downgrade_notice()?;
        Ok(envelope)
    }

    /// What every hop checks before storing or forwarding.
    pub fn verify_transport_integrity(&self) -> Result<(), EnvelopeError> {
        let actual = self.payload.len() as u64;
        if self.outer.payload_size_bytes != actual {
            return Err(EnvelopeError::PayloadSizeMismatch {
                declared: self.outer.payload_size_bytes,
                actual,
            });
        }
        let expected = self.outer.crypto_profile.hash().digest(&[&self.payload]);
        if self.outer.payload_hash != expected {
            return Err(EnvelopeError::PayloadHashMismatch);
        }
        self.check_downgrade_notice()
    }

    /// Refuses a silent downgrade: an E2EE envelope only reaches a non-E2EE adapter when the
    /// sender's notice names that adapter and the profile allows it.
    pub fn authorize_delivery(&self, target: &DeliveryTarget) -> Result<(), EnvelopeError> {
        if target.supports_unio_e2ee || self.outer.confidentiality == Confidentiality::Public {
            return Ok(());
        }
        if !self.outer.crypto_profile.permits_consented_downgrade() {
            return Err(EnvelopeError::DowngradeForbidden(
                self.outer.crypto_profile.id(),
            ));
        }
        match &self.outer.downgrade_notice {
            Some(notice) if notice.target_adapter == target.adapter => Ok(()),
            _ => Err(EnvelopeError::DowngradeNotConsented(target.adapter.clone())),
        }
    }

    fn check_downgrade_notice(&self) -> Result<(), EnvelopeError> {
        let Some(notice) = &self.outer.downgrade_notice else {
            return Ok(());
        };
        if self.outer.confidentiality == Confidentiality::Public {
            return Err(EnvelopeError::UnexpectedDowngradeNotice);
        }
        if !self.outer.crypto_profile.permits_consented_downgrade() {
            return Err(EnvelopeError::DowngradeForbidden(
                self.outer.crypto_profile.id(),
            ));
        }
        if notice.consented_by.is_empty() || notice.target_adapter.is_empty() {
            return Err(EnvelopeError::DowngradeNotConsented(
                notice.target_adapter.clone(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    /// Signed with the sender's device identity key: verifiable by third parties, not deniable.
    IdentitySignature,
    /// Authenticated only by MLS group membership: participants know who sent it, but nobody
    /// can prove it to an outsider.
    Deniable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedLayer {
    pub media_type: String,
    pub uri: String,
    pub merkle_root: Digest,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextFallback {
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_url: Option<String>,
}

/// A typed object with progressive layers: `native` → `rendered` → `text_fallback`.
/// `text_fallback` is mandatory so that the most limited client can still show something.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedObject {
    #[serde(rename = "type")]
    pub object_type: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities_required: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendered: Option<RenderedLayer>,
    pub text_fallback: TextFallback,
}

impl TypedObject {
    pub fn text_message(body: &str) -> Self {
        Self {
            object_type: "chat.message".to_owned(),
            version: UNIO_VERSION.to_owned(),
            capabilities_required: Vec::new(),
            native: Some(serde_json::json!({ "format": "plain", "body": body })),
            rendered: None,
            text_fallback: TextFallback {
                body: body.to_owned(),
                action_url: None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerPayload {
    pub unio_version: String,
    pub envelope_id: String,
    pub crypto_profile: CryptoProfile,
    pub sender_did: String,
    pub device_id: String,
    pub thread_id: String,
    pub seq_no: u64,
    pub prev_hash: Option<Digest>,
    /// Lamport clock of the thread; orders concurrent devices (sender timestamps are not trusted).
    pub lamport: u64,
    pub timestamp: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routing_tags: Vec<String>,
    pub object: TypedObject,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<Checkpoint>,
    pub authentication: Authentication,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<CompositeSignature>,
}

/// Fields that stay the same for every payload of one device stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamOrigin {
    pub sender_did: String,
    pub device_id: String,
    pub thread_id: String,
    pub crypto_profile: CryptoProfile,
    pub authentication: Authentication,
}

impl InnerPayload {
    /// First payload of a `(sender_did, device_id, thread_id)` stream: `seq_no = 0`, no `prev_hash`.
    pub fn genesis(
        origin: StreamOrigin,
        envelope_id: &str,
        timestamp: &str,
        object: TypedObject,
    ) -> Self {
        Self {
            unio_version: UNIO_VERSION.to_owned(),
            envelope_id: envelope_id.to_owned(),
            crypto_profile: origin.crypto_profile,
            sender_did: origin.sender_did,
            device_id: origin.device_id,
            thread_id: origin.thread_id,
            seq_no: 0,
            prev_hash: None,
            lamport: 1,
            timestamp: timestamp.to_owned(),
            routing_tags: Vec::new(),
            object,
            checkpoint: None,
            authentication: origin.authentication,
            signature: None,
        }
    }

    /// Next payload of the same stream, linked to `self` by `seq_no` and `prev_hash`.
    /// Call [`InnerPayload::observe_lamport`] for messages seen from others, then sign last.
    pub fn successor(
        &self,
        envelope_id: &str,
        timestamp: &str,
        object: TypedObject,
    ) -> Result<Self, EnvelopeError> {
        Ok(Self {
            unio_version: UNIO_VERSION.to_owned(),
            envelope_id: envelope_id.to_owned(),
            seq_no: self.seq_no + 1,
            prev_hash: Some(self.chain_digest()?),
            lamport: self.lamport + 1,
            timestamp: timestamp.to_owned(),
            routing_tags: Vec::new(),
            object,
            checkpoint: None,
            signature: None,
            ..self.clone()
        })
    }

    /// Lamport rule: after seeing a message with clock `seen`, the next local event is `> seen`.
    pub fn observe_lamport(&mut self, seen: u64) {
        self.lamport = self.lamport.max(seen + 1);
    }

    pub fn chain_key(&self) -> ChainKey {
        ChainKey {
            sender_did: self.sender_did.clone(),
            device_id: self.device_id.clone(),
            thread_id: self.thread_id.clone(),
        }
    }

    /// Canonical bytes with `signature` removed: the exact input to signing and chaining.
    pub fn unsigned_canonical_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        let unsigned = Self {
            signature: None,
            ..self.clone()
        };
        Ok(to_canonical_cbor(&unsigned)?)
    }

    /// Canonical bytes of the whole payload: what MLS seals and what travels as `payload`.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EnvelopeError> {
        Ok(to_canonical_cbor(self)?)
    }

    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        ciborium::from_reader(bytes).map_err(|error| {
            EnvelopeError::Canonical(CanonicalError::Unrepresentable(error.to_string()))
        })
    }

    /// Digest the next payload stores as `prev_hash`. It excludes the signature, so the chain
    /// is identical for deniable and signed streams.
    pub fn chain_digest(&self) -> Result<Digest, EnvelopeError> {
        let message =
            domain_separated(INNER_CHAIN_DIGEST_DOMAIN, &self.unsigned_canonical_bytes()?);
        Ok(self.crypto_profile.hash().digest(&[&message]))
    }

    pub fn sign(&mut self, signer: &IdentitySigner) -> Result<(), EnvelopeError> {
        if self.authentication == Authentication::Deniable {
            return Err(EnvelopeError::DeniabilityViolated);
        }
        if signer.profile() != self.crypto_profile {
            return Err(SignatureError::ProfileMismatch {
                signed_with: signer.profile().id(),
                key_profile: self.crypto_profile.id(),
            }
            .into());
        }
        self.signature =
            Some(signer.sign(INNER_SIGNATURE_DOMAIN, &self.unsigned_canonical_bytes()?));
        Ok(())
    }

    /// Checks the sender's authentication according to the payload's mode and profile.
    /// Deniable payloads are authenticated by MLS when they are opened, not here.
    pub fn verify_authentication(
        &self,
        sender_keys: &IdentityPublicKeys,
    ) -> Result<(), EnvelopeError> {
        match self.authentication {
            Authentication::Deniable if self.crypto_profile == CryptoProfile::PqStrict1 => Err(
                EnvelopeError::IdentitySignatureRequired(self.crypto_profile.id()),
            ),
            Authentication::Deniable if self.signature.is_some() => {
                Err(EnvelopeError::DeniabilityViolated)
            }
            Authentication::Deniable => Ok(()),
            Authentication::IdentitySignature => {
                let signature = self.signature.as_ref().ok_or(SignatureError::Missing)?;
                sender_keys.verify(
                    INNER_SIGNATURE_DOMAIN,
                    &self.unsigned_canonical_bytes()?,
                    signature,
                )?;
                Ok(())
            }
        }
    }

    /// After opening the payload: it must belong to the outer header it arrived in.
    pub fn check_matches(&self, outer: &OuterHeader) -> Result<(), EnvelopeError> {
        if self.envelope_id != outer.envelope_id {
            return Err(EnvelopeError::HeaderMismatch {
                field: "envelope_id",
            });
        }
        if self.crypto_profile != outer.crypto_profile {
            return Err(EnvelopeError::HeaderMismatch {
                field: "crypto_profile",
            });
        }
        if self.unio_version != outer.unio_version {
            return Err(EnvelopeError::HeaderMismatch {
                field: "unio_version",
            });
        }
        Ok(())
    }
}
