# RFC 0003 — Hybrid Post-Quantum Security and Integrity

- Status: Draft
- Version: 0.1
- License: Apache-2.0

## 1. Scope

How UNIO envelopes are encrypted, signed and chained so that loss, omission, reordering or tampering is detectable, and so that recorded traffic stays confidential against a future quantum adversary ("harvest now, decrypt later").

## 2. Crypto profiles

| Profile | KEM | Signature | AEAD | Hash / KDF |
|---|---|---|---|---|
| `UNIO-PQ-HYBRID-1` (default) | X25519 + ML-KEM-768 | Ed25519 + ML-DSA-65 | ChaCha20-Poly1305 or AES-256-GCM | BLAKE3 (or SHA-384), HKDF-SHA-384 |
| `UNIO-PQ-STRICT-1` | X25519 + ML-KEM-1024 | Ed25519 + ML-DSA-87 | AES-256-GCM | SHA-384, HKDF-SHA-384 |
| `UNIO-CONSTRAINED-1` | X25519 | Ed25519 | ChaCha20-Poly1305 | BLAKE3 |

Negotiation: the sender reads the recipient's manifest (`delivery.require_pq`, per-channel `min_crypto_profile`). A sender MUST NOT use a profile weaker than the recipient requires. Downgrade is an error, never a silent fallback.

## 3. Hybrid key exchange (X25519 + ML-KEM-768)

Initiator A, responder B. B publishes `x25519` and `mlkem768` public keys in its manifest.

1. A generates ephemeral X25519 key `(ea, EA)` and computes `ss_c = X25519(ea, B.x25519)`.
2. A encapsulates to B's ML-KEM-768 key: `(ct, ss_pq) = ML-KEM-768.Encaps(B.mlkem768)`.
3. A derives the session secret:
   `prk = HKDF-Extract(salt = "UNIO-v0.1/" || profile, IKM = ss_c || ss_pq)`
   `key = HKDF-Expand(prk, info = transcript_hash, L = 32)`
   where `transcript_hash` = hash of `EA || ct || A.did || B.did || thread_id`.
4. A sends `EA` and `ct` in the first envelope of the thread. B recomputes both secrets and the same `key`.

The session is secure if **either** X25519 or ML-KEM-768 holds. Concatenation order and the transcript binding are fixed to avoid KEM-substitution attacks.

## 4. Groups (epochs)

Groups use an MLS-style ratchet tree. Each membership change starts a new `epoch`; epoch secrets are derived from the tree using the hybrid KEM above for leaf updates. This gives forward secrecy and post-compromise security. Detailed tree format: RFC 0004.

## 5. Dual signatures

Under PQ profiles an envelope carries **both** `classical_ed25519` and the PQ signature (`pq_mldsa65` / `pq_mldsa87`). Both sign the same bytes (§6.1). A verifier MUST accept only if **all** signatures required by the profile verify. Signatures are detached and excluded from the signed bytes.

## 6. Integrity chain

### 6.1 Canonical bytes and digest
Signed bytes = canonical JSON (RFC 8785 JCS: sorted keys, no insignificant whitespace) of the envelope with `signatures` removed. `digest(env) = BLAKE3(signed bytes)`, written `blake3:<hex>`.

### 6.2 `seq_no` and `prev_hash`
Per `(sender.did, thread_id)`:
- first envelope: `seq_no = 0`, `prev_hash = null`;
- next envelope: `seq_no = prev.seq_no + 1`, `prev_hash = digest(prev)`.

A receiver tracks the last accepted `(seq_no, digest)` and rejects:
- `seq_no` lower or equal → duplicate/replay;
- `seq_no` skipped → gap: request the missing range, do not accept silently;
- `prev_hash` mismatch → omission, reorder or history rewrite.

### 6.3 Payload binding
`security.payload_hash = BLAKE3(canonical JSON of object)`. It is checked before decryption results are trusted and again after decryption. `header_mac` is the AEAD tag over the header fields used as associated data.

### 6.4 Merkle chunk tree (attachments, media, backups)
Blobs are split into fixed 256 KiB chunks. Leaf = `BLAKE3(0x00 || chunk)`, node = `BLAKE3(0x01 || left || right)`; an odd last node is promoted unchanged. `merkle_root` goes in the envelope (signed); each chunk travels with its leaf index and sibling path, so a receiver verifies and re-requests only the corrupted or missing chunk.

### 6.5 Institutional signatures
`gov.*` and `org.verified` objects are signed by a key bound to a domain (`/.well-known/unio.json` plus DNSSEC or PKI) and carry `timestamp_proof` (RFC 3161 or equivalent), allowing offline verification.

## 7. Open questions

- Final ML-DSA / ML-KEM library choices per platform (FIPS 203/204 conformance).
- Encoding of PQ public keys in the DID Document.
- CBOR (deterministic) as an alternative to JCS for constrained links.
- Replay window policy across devices of the same DID.

## 8. Implementation status (core v0.1)

`unio-core` implements §6.1–6.3 and the Ed25519 half of §5 only. KEM, ML-DSA and Merkle trees are not implemented yet.
