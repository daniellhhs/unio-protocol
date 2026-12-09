// SPDX-License-Identifier: Apache-2.0
//! Deterministic display order for a thread that mixes several device streams.
//!
//! Every client must show the same order, so the key uses only signed or chained fields:
//! `(lamport, sender_did, device_id, envelope_id)`. Sender timestamps are shown to people but
//! never used for ordering, because a sender can set any clock it likes.

use crate::envelope::InnerPayload;

pub fn sort_for_display(payloads: &mut [InnerPayload]) {
    payloads.sort_by(|left, right| {
        (
            left.lamport,
            &left.sender_did,
            &left.device_id,
            &left.envelope_id,
        )
            .cmp(&(
                right.lamport,
                &right.sender_did,
                &right.device_id,
                &right.envelope_id,
            ))
    });
}
