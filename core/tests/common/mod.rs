// SPDX-License-Identifier: Apache-2.0
#![allow(dead_code)]

use unio_core::envelope::StreamOrigin;
use unio_core::{Authentication, CryptoProfile, IdentitySigner, InnerPayload, TypedObject};

pub const ALICE: &str = "did:web:alice.example.org";
pub const THREAD: &str = "thr_9f8e7d6c5b4a";

/// Fixed seeds keep the tests reproducible; real keys come from a CSPRNG.
pub fn signer(profile: CryptoProfile, label: u8) -> IdentitySigner {
    IdentitySigner::from_seeds(profile, [label; 32], [label.wrapping_add(100); 32])
}

pub fn origin(
    profile: CryptoProfile,
    device_id: &str,
    authentication: Authentication,
) -> StreamOrigin {
    StreamOrigin {
        sender_did: ALICE.to_owned(),
        device_id: device_id.to_owned(),
        thread_id: THREAD.to_owned(),
        crypto_profile: profile,
        authentication,
    }
}

/// A signed stream of `count` text messages from one device.
pub fn signed_stream(signer: &IdentitySigner, device_id: &str, count: usize) -> Vec<InnerPayload> {
    let mut payloads: Vec<InnerPayload> = Vec::with_capacity(count);
    for index in 0..count {
        let envelope_id = format!("{device_id}-{index}");
        let object = TypedObject::text_message(&format!("message {index}"));
        let mut payload = match payloads.last() {
            None => InnerPayload::genesis(
                origin(
                    signer.profile(),
                    device_id,
                    Authentication::IdentitySignature,
                ),
                &envelope_id,
                "2026-12-09T14:00:00Z",
                object,
            ),
            Some(previous) => previous
                .successor(&envelope_id, "2026-12-09T14:00:01Z", object)
                .unwrap(),
        };
        payload.sign(signer).unwrap();
        payloads.push(payload);
    }
    payloads
}
