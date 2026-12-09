// SPDX-License-Identifier: Apache-2.0
mod common;

use common::{origin, signed_stream, signer};
use unio_core::envelope::{DeliveryTarget, RoutingInfo};
use unio_core::{
    Authentication, Confidentiality, CryptoProfile, DowngradeNotice, EnvelopeError, InnerPayload,
    SealedEnvelope, SignatureError, TypedObject,
};

fn routing(
    profile: CryptoProfile,
    envelope_id: &str,
    notice: Option<DowngradeNotice>,
) -> RoutingInfo {
    RoutingInfo {
        envelope_id: envelope_id.to_owned(),
        routing_token: "rt_opaque_7f3a".to_owned(),
        epoch: 4,
        crypto_profile: profile,
        confidentiality: Confidentiality::EndToEnd,
        downgrade_notice: notice,
    }
}

fn email_notice() -> DowngradeNotice {
    DowngradeNotice {
        target_adapter: "adapter.email".to_owned(),
        reason: "recipient has no UNIO client".to_owned(),
        consented_by: common::ALICE.to_owned(),
        consented_at: "2026-12-09T13:59:00Z".to_owned(),
    }
}

#[test]
fn every_profile_signs_and_verifies() {
    for profile in CryptoProfile::ALL {
        let alice = signer(profile, 1);
        let payload = &signed_stream(&alice, "dev_01", 1)[0];
        assert_eq!(
            payload.verify_authentication(&alice.public_keys()),
            Ok(()),
            "{}",
            profile.id()
        );
    }
}

#[test]
fn hybrid_signature_needs_both_components() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let keys = alice.public_keys();
    let payload = signed_stream(&alice, "dev_01", 1).remove(0);

    let mut without_ed25519 = payload.clone();
    without_ed25519.signature.as_mut().unwrap().ed25519 = None;
    assert_eq!(
        without_ed25519.verify_authentication(&keys),
        Err(SignatureError::MissingComponent("Ed25519").into())
    );

    let mut broken_ml_dsa = payload.clone();
    broken_ml_dsa.signature.as_mut().unwrap().ml_dsa[10] ^= 0x01;
    assert_eq!(
        broken_ml_dsa.verify_authentication(&keys),
        Err(SignatureError::Invalid("ML-DSA-65").into())
    );

    let mut broken_ed25519 = payload;
    broken_ed25519
        .signature
        .as_mut()
        .unwrap()
        .ed25519
        .as_mut()
        .unwrap()[0] ^= 0x01;
    assert_eq!(
        broken_ed25519.verify_authentication(&keys),
        Err(SignatureError::Invalid("Ed25519").into())
    );
}

#[test]
fn any_change_to_the_payload_breaks_the_signature() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mut payload = signed_stream(&alice, "dev_01", 1).remove(0);
    payload.routing_tags.push("financeiro".to_owned());
    assert!(payload.verify_authentication(&alice.public_keys()).is_err());
}

#[test]
fn wrong_key_and_wrong_profile_are_rejected() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mallory = signer(CryptoProfile::PqHybrid1, 2);
    let payload = signed_stream(&alice, "dev_01", 1).remove(0);
    assert!(payload
        .verify_authentication(&mallory.public_keys())
        .is_err());

    let strict_keys = signer(CryptoProfile::PqStrict1, 1).public_keys();
    assert!(matches!(
        payload.verify_authentication(&strict_keys),
        Err(EnvelopeError::Signature(
            SignatureError::ProfileMismatch { .. }
        ))
    ));
}

#[test]
fn signing_input_does_not_depend_on_json_key_order() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mut first = signed_stream(&alice, "dev_01", 1).remove(0);
    let mut second = first.clone();
    first.object.native = Some(serde_json::from_str(r#"{"body":"oi","format":"plain"}"#).unwrap());
    second.object.native = Some(serde_json::from_str(r#"{"format":"plain","body":"oi"}"#).unwrap());
    assert_eq!(
        first.unsigned_canonical_bytes(),
        second.unsigned_canonical_bytes()
    );

    first.sign(&alice).unwrap();
    second.signature = first.signature.clone();
    assert_eq!(second.verify_authentication(&alice.public_keys()), Ok(()));
}

#[test]
fn deniable_payloads_carry_no_identity_signature() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mut payload = InnerPayload::genesis(
        origin(CryptoProfile::PqHybrid1, "dev_01", Authentication::Deniable),
        "env_1",
        "2026-12-09T14:00:00Z",
        TypedObject::text_message("off the record"),
    );
    assert_eq!(
        payload.sign(&alice),
        Err(EnvelopeError::DeniabilityViolated)
    );
    assert_eq!(payload.verify_authentication(&alice.public_keys()), Ok(()));

    payload.signature = signed_stream(&alice, "dev_01", 1)[0].signature.clone();
    assert_eq!(
        payload.verify_authentication(&alice.public_keys()),
        Err(EnvelopeError::DeniabilityViolated)
    );
}

#[test]
fn strict_profile_requires_non_repudiation() {
    let institution = signer(CryptoProfile::PqStrict1, 7);
    let payload = InnerPayload::genesis(
        origin(CryptoProfile::PqStrict1, "dev_01", Authentication::Deniable),
        "env_1",
        "2026-12-09T14:00:00Z",
        TypedObject::text_message("notice"),
    );
    assert_eq!(
        payload.verify_authentication(&institution.public_keys()),
        Err(EnvelopeError::IdentitySignatureRequired("UNIO-PQ-STRICT-1"))
    );
}

#[test]
fn sealed_envelope_detects_altered_or_resized_payload() {
    // Stands in for the MLS ciphertext: the outer header must not depend on what is inside.
    let ciphertext = b"opaque-mls-ciphertext".to_vec();
    let envelope =
        SealedEnvelope::assemble(routing(CryptoProfile::PqHybrid1, "env_1", None), ciphertext)
            .unwrap();
    assert_eq!(envelope.verify_transport_integrity(), Ok(()));

    let mut altered = envelope.clone();
    altered.payload[0] ^= 0x01;
    assert_eq!(
        altered.verify_transport_integrity(),
        Err(EnvelopeError::PayloadHashMismatch)
    );

    let mut truncated = envelope;
    truncated.payload.pop();
    assert!(matches!(
        truncated.verify_transport_integrity(),
        Err(EnvelopeError::PayloadSizeMismatch { .. })
    ));
}

#[test]
fn outer_header_reveals_nothing_from_the_inner_payload() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mut payload = signed_stream(&alice, "dev_01", 1).remove(0);
    payload.routing_tags = vec!["financeiro".to_owned()];
    payload.envelope_id = "0194f3a2-7c1b-7000-8a12-9f8e7d6c5b4a".to_owned();
    let envelope = SealedEnvelope::assemble(
        routing(CryptoProfile::PqHybrid1, &payload.envelope_id, None),
        b"opaque-mls-ciphertext".to_vec(),
    )
    .unwrap();
    let outer_json = serde_json::to_string(&envelope.outer).unwrap();
    for secret in [
        common::ALICE,
        common::THREAD,
        "financeiro",
        "message 0",
        "dev_01",
    ] {
        assert!(!outer_json.contains(secret), "outer header leaks {secret}");
    }
}

#[test]
fn inner_payload_round_trips_and_must_match_its_header() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let payload = signed_stream(&alice, "dev_01", 1).remove(0);
    let bytes = payload.canonical_bytes().unwrap();
    let decoded = InnerPayload::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(decoded, payload);
    assert_eq!(decoded.verify_authentication(&alice.public_keys()), Ok(()));

    let envelope =
        SealedEnvelope::assemble(routing(CryptoProfile::PqHybrid1, "another_id", None), bytes)
            .unwrap();
    assert_eq!(
        decoded.check_matches(&envelope.outer),
        Err(EnvelopeError::HeaderMismatch {
            field: "envelope_id"
        })
    );
}

#[test]
fn leaving_e2ee_needs_consent_for_that_exact_adapter() {
    let email = DeliveryTarget {
        adapter: "adapter.email".to_owned(),
        supports_unio_e2ee: false,
    };
    let sms = DeliveryTarget {
        adapter: "adapter.sms".to_owned(),
        supports_unio_e2ee: false,
    };
    let native = DeliveryTarget {
        adapter: "unio.native".to_owned(),
        supports_unio_e2ee: true,
    };

    let silent =
        SealedEnvelope::assemble(routing(CryptoProfile::PqHybrid1, "env_1", None), vec![1])
            .unwrap();
    assert_eq!(silent.authorize_delivery(&native), Ok(()));
    assert_eq!(
        silent.authorize_delivery(&email),
        Err(EnvelopeError::DowngradeNotConsented(
            "adapter.email".to_owned()
        ))
    );

    let consented = SealedEnvelope::assemble(
        routing(CryptoProfile::PqHybrid1, "env_1", Some(email_notice())),
        vec![1],
    )
    .unwrap();
    assert_eq!(consented.authorize_delivery(&email), Ok(()));
    assert!(consented.authorize_delivery(&sms).is_err());
}

#[test]
fn strict_profile_never_downgrades() {
    assert_eq!(
        SealedEnvelope::assemble(
            routing(CryptoProfile::PqStrict1, "env_1", Some(email_notice())),
            vec![1]
        ),
        Err(EnvelopeError::DowngradeForbidden("UNIO-PQ-STRICT-1"))
    );
    let strict =
        SealedEnvelope::assemble(routing(CryptoProfile::PqStrict1, "env_1", None), vec![1])
            .unwrap();
    let email = DeliveryTarget {
        adapter: "adapter.email".to_owned(),
        supports_unio_e2ee: false,
    };
    assert_eq!(
        strict.authorize_delivery(&email),
        Err(EnvelopeError::DowngradeForbidden("UNIO-PQ-STRICT-1"))
    );
}

#[test]
fn public_envelopes_go_anywhere_but_cannot_claim_a_downgrade() {
    let mut public = routing(CryptoProfile::PqStrict1, "alert_1", None);
    public.confidentiality = Confidentiality::Public;
    let alert = SealedEnvelope::assemble(public.clone(), b"public alert".to_vec()).unwrap();
    let sms = DeliveryTarget {
        adapter: "adapter.sms".to_owned(),
        supports_unio_e2ee: false,
    };
    assert_eq!(alert.authorize_delivery(&sms), Ok(()));

    public.crypto_profile = CryptoProfile::PqHybrid1;
    public.downgrade_notice = Some(email_notice());
    assert_eq!(
        SealedEnvelope::assemble(public, vec![1]),
        Err(EnvelopeError::UnexpectedDowngradeNotice)
    );
}
