// SPDX-License-Identifier: Apache-2.0
mod common;

use common::{origin, signer, ALICE, THREAD};
use unio_core::envelope::{RoutingInfo, StreamOrigin};
use unio_core::{
    ciphersuite_for, open_envelope, seal_envelope, Authentication, ChainError, ChainTracker,
    Checkpoint, Confidentiality, CryptoProfile, IdentityPublicKeys, InnerPayload, MlsMember,
    PayloadSealer, SealError, SealedEnvelope, TypedObject,
};

const BOB: &str = "did:web:bob.example.net";
const PROFILE: CryptoProfile = CryptoProfile::PqHybrid1;

/// Alice's two devices and Bob's phone in one MLS group created by Alice's laptop.
fn group() -> (MlsMember, MlsMember, MlsMember) {
    let mut laptop = MlsMember::new(PROFILE, ALICE, "dev_laptop").unwrap();
    let mut phone = MlsMember::new(PROFILE, ALICE, "dev_phone").unwrap();
    let mut bob = MlsMember::new(PROFILE, BOB, "dev_bob").unwrap();
    laptop.create_group().unwrap();
    let welcome = laptop
        .add_members(&[phone.key_package().unwrap(), bob.key_package().unwrap()])
        .unwrap();
    phone.join(&welcome).unwrap();
    bob.join(&welcome).unwrap();
    (laptop, phone, bob)
}

/// Alice's laptop signs with seed 1; every other device has its own key (seed 9), so a lookup
/// for the wrong device fails signature checks.
fn keys(did: &str, device: &str) -> Option<IdentityPublicKeys> {
    let seed = if (did, device) == (ALICE, "dev_laptop") {
        1
    } else {
        9
    };
    Some(signer(PROFILE, seed).public_keys())
}

fn deniable(device_id: &str, body: &str) -> InnerPayload {
    InnerPayload::genesis(
        origin(PROFILE, device_id, Authentication::Deniable),
        "env_7c1d9a",
        "2026-12-09T15:00:00Z",
        TypedObject::text_message(body),
    )
}

fn seal(member: &mut MlsMember, payload: &InnerPayload) -> SealedEnvelope {
    seal_envelope(member, "rt_bob_7f3a", payload, None).unwrap()
}

#[test]
fn hybrid_profiles_use_the_x_wing_suite_and_strict_waits_for_one() {
    for profile in [CryptoProfile::PqHybrid1, CryptoProfile::ChachaHybrid1] {
        assert_eq!(ciphersuite_for(profile).unwrap() as u16, 0x004D);
    }
    assert_eq!(
        MlsMember::new(CryptoProfile::PqStrict1, ALICE, "dev_01").err(),
        Some(SealError::SuitePending("UNIO-PQ-STRICT-1"))
    );
}

#[test]
fn every_member_opens_authenticates_and_chains_the_same_message() {
    let (mut laptop, mut phone, mut bob) = group();
    let payload = deniable("dev_laptop", "oi, Bob");
    let envelope = seal(&mut laptop, &payload);
    assert_eq!(envelope.outer.epoch, laptop.epoch());

    for receiver in [&mut phone, &mut bob] {
        let mut tracker = ChainTracker::new();
        let opened = open_envelope(receiver, &envelope, keys, &mut tracker).unwrap();
        assert_eq!(opened, payload);
        assert_eq!(tracker.head_seq_no(&payload.chain_key()), Some(0));
    }
}

#[test]
fn outer_header_reveals_nothing_about_sender_thread_or_content() {
    let (mut laptop, _, _) = group();
    let mut payload = deniable("dev_laptop", "segredo");
    payload.routing_tags = vec!["tag_financeiro".to_owned()];
    let header = serde_json::to_string(&seal(&mut laptop, &payload).outer).unwrap();
    for secret in [
        ALICE,
        "dev_laptop",
        THREAD,
        "tag_financeiro",
        "chat.message",
        "segredo",
    ] {
        assert!(!header.contains(secret), "outer header leaks {secret}");
    }
}

#[test]
fn a_member_cannot_send_in_someone_elses_name() {
    let (_, mut phone, mut bob) = group();
    // Bob seals a payload that claims to come from Alice's laptop.
    let forged = seal(&mut bob, &deniable("dev_laptop", "sou a Alice"));
    let result = open_envelope(&mut phone, &forged, keys, &mut ChainTracker::new());
    assert!(
        matches!(result, Err(SealError::SenderMismatch { .. })),
        "{result:?}"
    );
}

#[test]
fn header_epoch_must_match_the_mls_message() {
    let (mut laptop, _, mut bob) = group();
    let mut envelope = seal(&mut laptop, &deniable("dev_laptop", "oi"));
    envelope.outer.epoch += 1;
    assert_eq!(
        open_envelope(&mut bob, &envelope, keys, &mut ChainTracker::new()),
        Err(SealError::EpochMismatch {
            header: envelope.outer.epoch,
            message: envelope.outer.epoch - 1
        })
    );
}

#[test]
fn a_device_outside_the_group_cannot_open() {
    let (mut laptop, _, _) = group();
    let envelope = seal(&mut laptop, &deniable("dev_laptop", "oi"));
    let mut eve = MlsMember::new(PROFILE, "did:web:eve.example", "dev_eve").unwrap();
    assert_eq!(
        open_envelope(&mut eve, &envelope, keys, &mut ChainTracker::new()),
        Err(SealError::NoGroup)
    );
    eve.create_group().unwrap();
    let result = open_envelope(&mut eve, &envelope, keys, &mut ChainTracker::new());
    assert!(matches!(result, Err(SealError::Mls(_))), "{result:?}");
}

#[test]
fn tampered_ciphertext_is_refused_before_opening() {
    let (mut laptop, _, mut bob) = group();
    let mut envelope = seal(&mut laptop, &deniable("dev_laptop", "oi"));
    let last = envelope.payload.len() - 1;
    envelope.payload[last] ^= 1;
    let result = open_envelope(&mut bob, &envelope, keys, &mut ChainTracker::new());
    assert!(matches!(result, Err(SealError::Envelope(_))), "{result:?}");
}

#[test]
fn unknown_sender_keys_are_refused() {
    let (mut laptop, _, mut bob) = group();
    let envelope = seal(&mut laptop, &deniable("dev_laptop", "oi"));
    assert_eq!(
        open_envelope(&mut bob, &envelope, |_, _| None, &mut ChainTracker::new()),
        Err(SealError::UnknownSender(format!("{ALICE}#dev_laptop")))
    );
}

#[test]
fn signed_payload_with_a_wrong_key_is_refused() {
    let (mut laptop, _, mut bob) = group();
    let mut payload = InnerPayload::genesis(
        origin(PROFILE, "dev_laptop", Authentication::IdentitySignature),
        "env_signed",
        "2026-12-09T15:00:00Z",
        TypedObject::text_message("assinado"),
    );
    payload.sign(&signer(PROFILE, 1)).unwrap();
    let envelope = seal(&mut laptop, &payload);
    let wrong = |_: &str, _: &str| Some(signer(PROFILE, 2).public_keys());
    let result = open_envelope(&mut bob, &envelope, wrong, &mut ChainTracker::new());
    assert!(matches!(result, Err(SealError::Envelope(_))), "{result:?}");
}

#[test]
fn embedded_checkpoint_from_another_stream_is_refused() {
    let (mut laptop, _, mut bob) = group();
    let alice = signer(PROFILE, 1);
    let other = InnerPayload::genesis(
        StreamOrigin {
            thread_id: "thr_other".to_owned(),
            ..origin(PROFILE, "dev_laptop", Authentication::Deniable)
        },
        "env_other",
        "2026-12-09T15:00:00Z",
        TypedObject::text_message("outra thread"),
    );
    let mut payload = deniable("dev_laptop", "oi");
    payload.checkpoint =
        Some(Checkpoint::for_head(&other, "2026-12-09T15:00:01Z", &alice).unwrap());
    let envelope = seal(&mut laptop, &payload);
    let mut tracker = ChainTracker::new();
    assert_eq!(
        open_envelope(&mut bob, &envelope, keys, &mut tracker),
        Err(SealError::Chain(ChainError::WrongStream))
    );
    // A rejected envelope must not consume the seq_no.
    assert_eq!(tracker.head_seq_no(&payload.chain_key()), None);
}

#[test]
fn payload_profile_must_be_the_group_profile() {
    let (mut laptop, _, mut bob) = group();
    let mut chacha = deniable("dev_laptop", "outro perfil");
    chacha.crypto_profile = CryptoProfile::ChachaHybrid1;
    assert_eq!(
        seal_envelope(&mut laptop, "rt", &chacha, None).err(),
        Some(SealError::ProfileMismatch {
            group: "UNIO-PQ-HYBRID-1",
            payload: "UNIO-CHACHA-HYBRID-1"
        })
    );
    // A sender that bypasses seal_envelope is caught on open.
    let ciphertext = laptop.seal(&chacha.canonical_bytes().unwrap()).unwrap();
    let routing = RoutingInfo {
        envelope_id: chacha.envelope_id.clone(),
        routing_token: "rt".to_owned(),
        epoch: laptop.epoch(),
        crypto_profile: CryptoProfile::ChachaHybrid1,
        confidentiality: Confidentiality::EndToEnd,
        downgrade_notice: None,
    };
    let envelope = SealedEnvelope::assemble(routing, ciphertext).unwrap();
    let mut tracker = ChainTracker::new();
    assert!(matches!(
        open_envelope(&mut bob, &envelope, keys, &mut tracker),
        Err(SealError::ProfileMismatch { .. })
    ));
    assert_eq!(tracker.head_seq_no(&chacha.chain_key()), None);
}

#[test]
fn public_envelopes_are_not_opened_as_conversation_messages() {
    let (mut laptop, _, mut bob) = group();
    // Bob re-wraps a private payload he opened as if Alice had published it.
    let sealed = seal(&mut laptop, &deniable("dev_laptop", "privado"));
    let payload = deniable("dev_laptop", "privado").canonical_bytes().unwrap();
    let routing = RoutingInfo {
        envelope_id: sealed.outer.envelope_id.clone(),
        routing_token: "rt".to_owned(),
        epoch: sealed.outer.epoch,
        crypto_profile: PROFILE,
        confidentiality: Confidentiality::Public,
        downgrade_notice: None,
    };
    let rewrapped = SealedEnvelope::assemble(routing, payload).unwrap();
    assert_eq!(
        open_envelope(&mut bob, &rewrapped, keys, &mut ChainTracker::new()),
        Err(SealError::PublicEnvelope)
    );
}

#[test]
fn member_identities_must_be_unambiguous_and_unique() {
    assert!(matches!(
        MlsMember::new(PROFILE, ALICE, "dev#x").err(),
        Some(SealError::InvalidMemberIdentity(_))
    ));
    let (mut laptop, _, _) = group();
    // Eve publishes a KeyPackage that claims to be Alice's laptop.
    let eve = MlsMember::new(PROFILE, ALICE, "dev_laptop").unwrap();
    assert!(matches!(
        laptop.add_members(&[eve.key_package().unwrap()]),
        Err(SealError::InvalidMemberIdentity(_))
    ));
}
