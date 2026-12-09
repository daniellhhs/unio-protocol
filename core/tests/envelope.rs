// SPDX-License-Identifier: Apache-2.0
use ed25519_dalek::SigningKey;
use serde_json::json;
use unio_core::{UnioEnvelope, UnioError};

fn msg(prev: Option<&UnioEnvelope>, body: &str) -> UnioEnvelope {
    UnioEnvelope::new("id", "2026-12-09T14:00:00Z", "thr_1", "did:unio:alice.example.org",
        json!({"type":"chat.message","native":{"body":body}}), prev)
}

#[test]
fn create_chain_and_sign() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut a = msg(None, "oi");
    a.sign(&key);
    let mut b = msg(Some(&a), "tudo bem?");
    b.sign(&key);

    assert_eq!(a.seq_no, 0);
    assert_eq!(b.seq_no, 1);
    assert_eq!(b.prev_hash.as_deref(), Some(a.digest().as_str()));
    assert!(a.verify(&key.verifying_key()).is_ok());
    assert!(b.verify(&key.verifying_key()).is_ok());
    assert!(b.verify_follows(&a).is_ok());
}

#[test]
fn detects_tamper_omission_and_wrong_key() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut a = msg(None, "1");
    a.sign(&key);
    let mut b = msg(Some(&a), "2");
    b.sign(&key);
    let mut c = msg(Some(&b), "3");
    c.sign(&key);

    // omitted message: c does not follow a
    assert_eq!(c.verify_follows(&a), Err(UnioError::BadSeq { expected: 1, got: 2 }));

    // altered history: a2 differs from a, so b's prev_hash no longer matches
    let mut a2 = msg(None, "1-alterado");
    a2.sign(&key);
    assert_eq!(b.verify_follows(&a2), Err(UnioError::BrokenChain));

    // tampered payload
    let mut t = b.clone();
    t.object = json!({"type":"chat.message","native":{"body":"x"}});
    assert_eq!(t.verify(&key.verifying_key()), Err(UnioError::PayloadHash));

    // wrong key
    let other = SigningKey::generate(&mut rand::rngs::OsRng);
    assert_eq!(a.verify(&other.verifying_key()), Err(UnioError::BadSignature));
}
