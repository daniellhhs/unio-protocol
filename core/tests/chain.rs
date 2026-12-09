// SPDX-License-Identifier: Apache-2.0
mod common;

use common::{signed_stream, signer};
use unio_core::ordering::sort_for_display;
use unio_core::{ChainError, ChainTracker, Checkpoint, CryptoProfile, TypedObject};

#[test]
fn accepts_an_intact_stream_and_links_each_payload_to_the_previous_one() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 4);
    assert_eq!(stream[1].prev_hash, Some(stream[0].chain_digest().unwrap()));

    let mut tracker = ChainTracker::new();
    for payload in &stream {
        assert_eq!(tracker.accept(payload), Ok(()));
    }
    assert_eq!(tracker.head_seq_no(&stream[0].chain_key()), Some(3));
}

#[test]
fn detects_gap_replay_and_bad_genesis() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 3);
    let mut tracker = ChainTracker::new();

    assert_eq!(tracker.accept(&stream[1]), Err(ChainError::BadGenesis(1)));
    tracker.accept(&stream[0]).unwrap();
    assert_eq!(
        tracker.accept(&stream[2]),
        Err(ChainError::Gap {
            expected: 1,
            got: 2
        })
    );
    tracker.accept(&stream[1]).unwrap();
    assert_eq!(
        tracker.accept(&stream[1]),
        Err(ChainError::Replay {
            expected: 2,
            got: 1
        })
    );
}

#[test]
fn detects_a_swapped_message_in_the_middle() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 2);
    // A relay replaced message 0 with different content at the same position.
    let mut replaced = stream[0].clone();
    replaced.object = TypedObject::text_message("replaced by the relay");

    let mut tracker = ChainTracker::new();
    tracker.accept(&replaced).unwrap();
    assert_eq!(tracker.accept(&stream[1]), Err(ChainError::BrokenChain));
}

#[test]
fn checkpoint_exposes_a_truncated_tail() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 5);
    let checkpoint = Checkpoint::for_head(&stream[4], "2026-12-09T14:05:00Z", &alice).unwrap();
    checkpoint.verify(&alice.public_keys()).unwrap();

    // The relay delivered only the first three messages.
    let mut tracker = ChainTracker::new();
    for payload in &stream[..3] {
        tracker.accept(payload).unwrap();
    }
    assert_eq!(
        tracker.reconcile(&checkpoint),
        Err(ChainError::TailTruncated {
            announced: 4,
            received: Some(2)
        })
    );

    for payload in &stream[3..] {
        tracker.accept(payload).unwrap();
    }
    assert_eq!(tracker.reconcile(&checkpoint), Ok(()));
}

#[test]
fn checkpoint_for_a_stream_never_received_is_truncation() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 1);
    let checkpoint = Checkpoint::for_head(&stream[0], "2026-12-09T14:05:00Z", &alice).unwrap();
    assert_eq!(
        ChainTracker::new().reconcile(&checkpoint),
        Err(ChainError::TailTruncated {
            announced: 0,
            received: None
        })
    );
}

#[test]
fn checkpoint_exposes_a_fork() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let stream = signed_stream(&alice, "dev_01", 2);
    let mut other_branch = stream[0]
        .successor(
            "dev_01-1b",
            "2026-12-09T14:00:01Z",
            TypedObject::text_message("branch b"),
        )
        .unwrap();
    other_branch.sign(&alice).unwrap();
    let checkpoint = Checkpoint::for_head(&other_branch, "2026-12-09T14:05:00Z", &alice).unwrap();

    let mut tracker = ChainTracker::new();
    tracker.accept(&stream[0]).unwrap();
    tracker.accept(&stream[1]).unwrap();
    assert_eq!(
        tracker.reconcile(&checkpoint),
        Err(ChainError::ForkDetected { seq_no: 1 })
    );
}

#[test]
fn forged_or_unsigned_checkpoints_are_rejected() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mallory = signer(CryptoProfile::PqHybrid1, 2);
    let stream = signed_stream(&alice, "dev_01", 3);

    let mut lowered = Checkpoint::for_head(&stream[2], "2026-12-09T14:05:00Z", &alice).unwrap();
    lowered.head_seq_no = 1;
    assert!(lowered.verify(&alice.public_keys()).is_err());

    let by_mallory = Checkpoint::for_head(&stream[2], "2026-12-09T14:05:00Z", &mallory).unwrap();
    assert!(by_mallory.verify(&alice.public_keys()).is_err());

    let mut unsigned = by_mallory;
    unsigned.signature = None;
    assert!(unsigned.verify(&alice.public_keys()).is_err());
}

#[test]
fn devices_keep_independent_streams_in_the_same_thread() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let phone = signed_stream(&alice, "dev_phone", 3);
    let laptop = signed_stream(&alice, "dev_laptop", 3);

    let mut tracker = ChainTracker::new();
    for (from_phone, from_laptop) in phone.iter().zip(&laptop) {
        tracker.accept(from_laptop).unwrap();
        tracker.accept(from_phone).unwrap();
    }
    assert_eq!(tracker.head_seq_no(&phone[0].chain_key()), Some(2));
    assert_eq!(tracker.head_seq_no(&laptop[0].chain_key()), Some(2));
}

#[test]
fn concurrent_devices_get_the_same_order_on_every_client() {
    let alice = signer(CryptoProfile::PqHybrid1, 1);
    let mut phone = signed_stream(&alice, "dev_phone", 2);
    let laptop = signed_stream(&alice, "dev_laptop", 2);
    // The phone saw the laptop's second message before writing its own second one.
    phone[1].observe_lamport(laptop[1].lamport);
    // Lying about the clock does not change the order.
    phone[1].timestamp = "1999-01-01T00:00:00Z".to_owned();

    let expected = ["dev_laptop-0", "dev_phone-0", "dev_laptop-1", "dev_phone-1"];
    let mut client_a = vec![
        phone[1].clone(),
        laptop[0].clone(),
        phone[0].clone(),
        laptop[1].clone(),
    ];
    let mut client_b = vec![
        laptop[1].clone(),
        phone[0].clone(),
        laptop[0].clone(),
        phone[1].clone(),
    ];
    sort_for_display(&mut client_a);
    sort_for_display(&mut client_b);

    let ids = |payloads: &[unio_core::InnerPayload]| {
        payloads
            .iter()
            .map(|p| p.envelope_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(ids(&client_a), expected);
    assert_eq!(ids(&client_b), expected);
}

#[test]
fn strict_profile_chains_with_sha384() {
    let institution = signer(CryptoProfile::PqStrict1, 7);
    let stream = signed_stream(&institution, "dev_01", 2);
    assert!(stream[1]
        .prev_hash
        .as_ref()
        .unwrap()
        .to_string()
        .starts_with("sha384:"));
    let mut tracker = ChainTracker::new();
    tracker.accept(&stream[0]).unwrap();
    tracker.accept(&stream[1]).unwrap();
}
