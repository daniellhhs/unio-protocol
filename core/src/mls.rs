// SPDX-License-Identifier: Apache-2.0
//! MLS (RFC 9420) group state on `openmls`, implementing [`PayloadSealer`] (ADR 0001).
//!
//! Each device is one MLS member whose credential is [`member_identity`]. Hybrid profiles use
//! the X-Wing ciphersuite available in stable `openmls`; the strict profile waits for a stable
//! ML-KEM-1024 ciphersuite and fails with [`SealError::SuitePending`].

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, KeyPackageIn, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    ProcessedMessageContent, ProtocolMessage, ProtocolVersion, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;
use openmls_traits::OpenMlsProvider;

use crate::profile::CryptoProfile;
use crate::seal::{is_valid_member_identity, member_identity, Opened, PayloadSealer, SealError};

/// MLS ciphersuite that carries `profile` today (ADR 0001).
pub fn ciphersuite_for(profile: CryptoProfile) -> Result<Ciphersuite, SealError> {
    match profile {
        // shortcut: interim X-Wing suite 0x004D (ChaCha20-Poly1305, SHA-256 inside MLS); move
        // UNIO-PQ-HYBRID-1 to 0x0011 once openmls ships the draft PQ suites as stable.
        CryptoProfile::PqHybrid1 | CryptoProfile::ChachaHybrid1 => {
            Ok(Ciphersuite::MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519)
        }
        CryptoProfile::PqStrict1 => Err(SealError::SuitePending(profile.id())),
    }
}

/// One device's MLS state for one conversation.
pub struct MlsMember {
    profile: CryptoProfile,
    ciphersuite: Ciphersuite,
    provider: Provider,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl MlsMember {
    /// New device identity for the group; keys come from the provider's CSPRNG.
    pub fn new(
        profile: CryptoProfile,
        sender_did: &str,
        device_id: &str,
    ) -> Result<Self, SealError> {
        let ciphersuite = ciphersuite_for(profile)?;
        let identity = member_identity(sender_did, device_id);
        if !is_valid_member_identity(&identity) {
            return Err(SealError::InvalidMemberIdentity(identity));
        }
        let provider = Provider::new().map_err(mls)?;
        let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm()).map_err(mls)?;
        signer.store(provider.storage()).map_err(mls)?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(identity.into_bytes()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Self {
            profile,
            ciphersuite,
            provider,
            signer,
            credential,
            group: None,
        })
    }

    pub fn profile(&self) -> CryptoProfile {
        self.profile
    }

    pub fn ciphersuite(&self) -> Ciphersuite {
        self.ciphersuite
    }

    /// A fresh, signed KeyPackage that others use to add this device (RFC 0003 §5.1).
    pub fn key_package(&self) -> Result<Vec<u8>, SealError> {
        let bundle = KeyPackage::builder()
            .build(
                self.ciphersuite,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .map_err(mls)?;
        bundle.key_package().tls_serialize_detached().map_err(mls)
    }

    pub fn create_group(&mut self) -> Result<(), SealError> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(self.ciphersuite)
            .use_ratchet_tree_extension(true)
            .build();
        let group = MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential.clone(),
        )
        .map_err(mls)?;
        self.group = Some(group);
        Ok(())
    }

    /// Adds devices by their KeyPackages, merges the commit and returns the Welcome for them.
    /// shortcut: the commit is not returned, so existing members other than the committer
    /// cannot follow yet; US-006 adds commit processing.
    pub fn add_members(&mut self, key_packages: &[Vec<u8>]) -> Result<Vec<u8>, SealError> {
        let key_packages = key_packages
            .iter()
            .map(|bytes| self.validated_key_package(bytes))
            .collect::<Result<Vec<_>, _>>()?;
        let group = self.group.as_mut().ok_or(SealError::NoGroup)?;
        // ADR 0002 only holds if each `did#device` is a single, unambiguous leaf.
        let mut identities: Vec<Vec<u8>> = group
            .members()
            .map(|member| member.credential.serialized_content().to_vec())
            .collect();
        for key_package in &key_packages {
            let identity = key_package.leaf_node().credential().serialized_content();
            let text = String::from_utf8_lossy(identity).into_owned();
            if !is_valid_member_identity(&text) || identities.iter().any(|known| known == identity)
            {
                return Err(SealError::InvalidMemberIdentity(text));
            }
            identities.push(identity.to_vec());
        }
        let (_commit, welcome, _group_info) = group
            .add_members(&self.provider, &self.signer, &key_packages)
            .map_err(mls)?;
        group.merge_pending_commit(&self.provider).map_err(mls)?;
        welcome.tls_serialize_detached().map_err(mls)
    }

    /// Joins from a Welcome and refuses a group whose ciphersuite is not this profile's.
    pub fn join(&mut self, welcome: &[u8]) -> Result<(), SealError> {
        let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(welcome)
            .map_err(mls)?
            .extract()
        else {
            return Err(SealError::Mls("expected a Welcome message".to_owned()));
        };
        let config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let group = StagedWelcome::new_from_welcome(&self.provider, &config, welcome, None)
            .map_err(mls)?
            .into_group(&self.provider)
            .map_err(mls)?;
        if group.ciphersuite() != self.ciphersuite {
            return Err(SealError::WrongCiphersuite {
                profile: self.profile.id(),
                group: group.ciphersuite() as u16,
                expected: self.ciphersuite as u16,
            });
        }
        self.group = Some(group);
        Ok(())
    }

    fn validated_key_package(&self, bytes: &[u8]) -> Result<KeyPackage, SealError> {
        KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(mls)?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(mls)
    }
}

impl PayloadSealer for MlsMember {
    fn profile(&self) -> CryptoProfile {
        self.profile
    }

    fn epoch(&self) -> u64 {
        self.group
            .as_ref()
            .map_or(0, |group| group.epoch().as_u64())
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealError> {
        let group = self.group.as_mut().ok_or(SealError::NoGroup)?;
        group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(mls)?
            .tls_serialize_detached()
            .map_err(mls)
    }

    fn open(&mut self, epoch: u64, ciphertext: &[u8]) -> Result<Opened, SealError> {
        let group = self.group.as_mut().ok_or(SealError::NoGroup)?;
        let message = MlsMessageIn::tls_deserialize_exact(ciphertext)
            .map_err(mls)?
            .try_into_protocol_message()
            .map_err(mls)?;
        // Application data is only accepted encrypted (MLS PrivateMessage, RFC 0003 §4).
        if !matches!(message, ProtocolMessage::PrivateMessage(_)) {
            return Err(SealError::NotApplicationMessage);
        }
        let message_epoch = message.epoch().as_u64();
        if message_epoch != epoch {
            return Err(SealError::EpochMismatch {
                header: epoch,
                message: message_epoch,
            });
        }
        let processed = group
            .process_message(&self.provider, message)
            .map_err(mls)?;
        let sender = BasicCredential::try_from(processed.credential().clone()).map_err(mls)?;
        let sender_identity = String::from_utf8(sender.identity().to_vec()).map_err(mls)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(message) => Ok(Opened {
                plaintext: message.into_bytes(),
                sender_identity,
            }),
            // shortcut: staged Commits/Proposals are dropped, leaving this member on the old
            // epoch; US-006 merges them.
            _ => Err(SealError::UnexpectedHandshake),
        }
    }
}

fn mls(error: impl std::fmt::Debug) -> SealError {
    SealError::Mls(format!("{error:?}"))
}
