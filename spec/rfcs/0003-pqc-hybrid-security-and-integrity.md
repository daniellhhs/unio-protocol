<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0003 — Post-Quantum Hybrid Security and Integrity

| Field | Value |
|---|---|
| Status | Draft |
| Version | 0.1 |
| Created | 2026-12-09 |
| Depends on | RFC 0001 (identity), RFC 0002 (envelope and objects) |
| Reference code | `core/` (`unio-core` crate) |

The key words MUST, MUST NOT, SHOULD and MAY are to be read as in RFC 2119 / RFC 8174.

> **Not audited.** This document and `unio-core` have not been reviewed by cryptographers. Do not protect real data with them yet.

## 1. Goals and threat model

UNIO protects conversations against:

1. **Harvest now, decrypt later.** Traffic recorded today must stay confidential if a large quantum computer appears later. Key agreement is therefore hybrid (classical + ML-KEM) from day one.
2. **Forged authorship.** Signatures stay secure while *either* the classical or the post-quantum algorithm is unbroken.
3. **Malicious or faulty relays** that read metadata, drop, reorder, replay, swap or truncate messages.
4. **Silent downgrades** to weaker cryptography or to channels without end-to-end encryption.
5. **Corrupted transfers** of large attachments and backups.

Out of scope for v0.1: traffic analysis by a global passive adversary (timing, volume), compromised endpoints, and key transparency (planned for v0.3).

## 2. Building blocks

UNIO does not design new cryptography. It composes published standards:

| Function | Standard |
|---|---|
| Group key agreement, forward secrecy, post-compromise security | MLS, RFC 9420 |
| Hybrid KEM | X-Wing (X25519 + ML-KEM-768), IETF CFRG draft `draft-connolly-cfrg-xwing-kem` |
| Post-quantum KEM | ML-KEM, FIPS 203 |
| Post-quantum signature | ML-DSA, FIPS 204 |
| Classical signature | Ed25519, RFC 8032 |
| KDF | HKDF, RFC 5869 |
| Canonical encoding | Deterministic CBOR, RFC 8949 §4.2.1 |

The MLS ciphersuites that carry X-Wing and ML-KEM are being standardised in the IETF MLS working group. Until a final codepoint exists, UNIO nodes negotiate them under the private-use range of the MLS ciphersuite registry and MUST NOT interoperate with non-UNIO MLS deployments on those codepoints.

**Interim suite (v0.1).** The reference implementation runs MLS on `openmls` 0.8 with the libcrux provider. Both hybrid profiles use `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D): the KEM is X-Wing as specified, while the AEAD and KDF *inside MLS* are ChaCha20-Poly1305 and SHA-256 until the draft suite matching `UNIO-PQ-HYBRID-1` (0x0011, ML-KEM-768 + X25519, AES-256-GCM, SHA-384) ships in a stable release. `UNIO-PQ-STRICT-1` has no stable MLS suite yet, so sealing under it fails. Chain, Merkle and identity signatures already follow each profile exactly. See `docs/adr/0001-mls-sealing-openmls-xwing.md`.

## 3. Cryptographic profiles

A profile fixes **exactly one** algorithm per function. There is no "or" inside a profile; a different algorithm means a different profile.

| Function | `UNIO-PQ-HYBRID-1` (default) | `UNIO-CHACHA-HYBRID-1` | `UNIO-PQ-STRICT-1` |
|---|---|---|---|
| KEM (inside MLS) | X-Wing (X25519 + ML-KEM-768) | X-Wing (X25519 + ML-KEM-768) | ML-KEM-1024 |
| Identity signature | Ed25519 **and** ML-DSA-65 | Ed25519 **and** ML-DSA-65 | ML-DSA-87 |
| AEAD | AES-256-GCM | ChaCha20-Poly1305 | AES-256-GCM |
| Hash (chain, Merkle, payload) | BLAKE3 | BLAKE3 | SHA-384 |
| KDF | HKDF-SHA-384 | HKDF-SHA-384 | HKDF-SHA-384 |
| Consented downgrade to non-E2EE adapters | allowed | allowed | **forbidden** |
| Deniable messages | allowed | allowed | **forbidden** (always signed) |

- `UNIO-PQ-HYBRID-1` is the default for people and companies.
- `UNIO-CHACHA-HYBRID-1` exists for phones and embedded devices without AES hardware acceleration. It is not weaker; it only changes the AEAD.
- `UNIO-PQ-STRICT-1` uses only FIPS-approved primitives at the levels of NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384). It is meant for governments, regulated sectors and audit trails. BLAKE3 is not FIPS-approved and therefore does not appear in it.

A conversation (MLS group) has one profile. Every member's manifest (RFC 0001) MUST list that profile in `privacy.accepted_profiles`; a client MUST refuse to join or create a group under a profile the user has not accepted.

## 4. Envelope: outer header and inner payload

RFC 0002 defines the fields; this section defines what is protected and how.

```
SealedEnvelope
├── outer   (visible to relays — minimal)
│     unio_version, envelope_id, routing_token, epoch, crypto_profile,
│     confidentiality, payload_size_bytes, payload_hash, [downgrade_notice]
└── payload = MLS_PrivateMessage( canonical_cbor(InnerPayload) )
                     │
                     └── InnerPayload (visible only to group members)
                           sender_did, device_id, thread_id, seq_no, prev_hash,
                           lamport, timestamp, routing_tags, object, [checkpoint],
                           authentication, [signature]
```

Rules:

1. When `confidentiality = end_to_end`, the outer header MUST NOT contain the sender, recipients' identifiers, `thread_id`, tags, object type or any part of the object. `routing_token` is an opaque mailbox token issued by the recipient's node.
2. When `confidentiality = public` (e.g. a civil-defence alert, RFC 0006), `payload` is the canonical inner payload in the clear. It is still signed and chained.
3. `payload_hash = H(payload)` and `payload_size_bytes` let every hop detect corruption without being able to read the payload. `H` is the profile's hash.
4. After opening the payload, the receiver MUST check that `envelope_id`, `crypto_profile` and `unio_version` in the inner payload equal those of the outer header. This stops a relay from moving a valid payload into a different header.
5. The receiver MUST check that the outer `epoch` equals the epoch of the MLS message.
6. The MLS credential of a device is `sender_did#device_id`. After opening, the receiver MUST check that the MLS-authenticated sender equals `sender_did#device_id` of the inner payload; otherwise one group member could write into another member's stream (see `docs/adr/0002-mls-credential-binds-sender.md`). A group MUST NOT hold two leaves with the same identity, and `device_id` MUST NOT contain `#`.
7. The inner payload's `crypto_profile` MUST equal the profile of the group it was opened in (§3). A payload under any other profile is rejected, even if its signature verifies.
8. A receiver MUST check every signature in the payload, including an embedded checkpoint's, before the payload advances the chain (§9.3), so a rejected envelope never consumes a `seq_no`.
9. `public` envelopes are never opened as conversation messages; they follow RFC 0006. Otherwise a member could re-wrap a private, signed payload as if its author had published it.

## 5. Key agreement and group state

1. Every device publishes MLS KeyPackages for each profile it accepts (`devices[].mls_key_package_uri` in the manifest), signed with its device identity key.
2. 1:1 conversations are MLS groups with two or more members (all devices of both people). Groups are MLS groups. There is no separate pairwise protocol.
3. Each Commit (member added or removed, key update) starts a new `epoch`. Forward secrecy and post-compromise security come from MLS: a client SHOULD send an Update at least every 7 days or every 1,000 messages, whichever comes first.
4. The outer header carries `epoch` so that a receiver can pick the right MLS epoch secret without trial decryption.

## 6. Identity signatures

### 6.1 Composite signature (hybrid profiles)

The signer computes two signatures over the same message:

```
canonical  = deterministic_cbor(object with `signature` removed)
ed25519    = Ed25519.Sign(sk_ed, tag || 0x00 || canonical)
ml_dsa     = ML-DSA-65.Sign(sk_mldsa, message = canonical, context = tag)
signature  = { profile, ed25519, ml_dsa }
```

A verifier MUST check **both** and accept only if both verify (AND composition). Accepting either one would make the pair only as strong as the weaker algorithm.

`tag` is a domain-separation string, so a signature for one purpose can never be replayed as another:

| Signed object | Domain tag |
|---|---|
| Inner payload | `UNIO/v0.1/inner-payload/signature` |
| Checkpoint | `UNIO/v0.1/checkpoint/signature` |
| Manifest | `UNIO/v0.1/manifest/signature` |

The wire format of this composite is UNIO-specific in v0.1. It will be aligned with the IETF LAMPS composite ML-DSA signature format once that is published as an RFC; the change will be a new profile, not an in-place change.

### 6.2 Strict profile

`UNIO-PQ-STRICT-1` signs with ML-DSA-87 alone, using the same message and context rules. The `ed25519` field MUST be absent.

### 6.3 Open items

- `unio-core` v0.1 uses the deterministic ML-DSA variant. FIPS 204 recommends the hedged (randomised) variant to resist fault attacks; the production signer SHOULD switch to it. Verification is the same for both.
- Device keys are generated from 32-byte seeds. Seeds MUST come from the operating system CSPRNG and SHOULD stay in a hardware keystore where one exists.

## 7. Authentication modes and deniability

Every inner payload states its `authentication`:

- `identity_signature`: signed with the sender's device identity key (§6). Anyone holding the payload and the public key can verify who wrote it. Use for institutions, contracts, payment requests and audit trails.
- `deniable`: no identity signature. MLS still proves to group members which member sent it, but no member can prove it to an outsider. Use for personal conversations.

Rules:

1. A `deniable` payload MUST NOT carry `signature`. Receivers MUST reject one that does, because it would silently remove the deniability the sender chose.
2. Under `UNIO-PQ-STRICT-1`, every payload MUST be `identity_signature`.
3. The default is per user (`privacy.default_authentication` in the manifest) and can be overridden per conversation.
4. Checkpoints (§9) are always signed. They reveal a count and a hash, not content, so they do not undo deniability of the messages themselves.

## 8. Canonical encoding

1. Every hash and signature is computed over **deterministic CBOR** (RFC 8949 §4.2.1): shortest-form integers and lengths, definite lengths only, map keys sorted by the bytewise order of their encoded form, no duplicate keys.
2. Floating-point values MUST NOT appear in canonical data. Amounts, distances and coordinates are strings or integers with a stated unit (`"amount": "150.00"`, `"distance_meters": 10040`).
3. The field `signature` is removed (not set to null) before encoding the bytes to sign and to chain.
4. JSON (RFC 8785 JCS) is used only to display and to validate with the JSON Schemas in `spec/schemas/v0.1/`. It is never the input to a hash or a signature. In the JSON form, byte strings are base64url without padding.

## 9. Integrity chain

### 9.1 Streams

A **stream** is identified by `(sender_did, device_id, thread_id)`. Each device writes its own stream in each thread. Two devices of the same person therefore never compete for the same `seq_no`.

### 9.2 Chain fields

For each payload in a stream:

- `seq_no` starts at 0 and grows by exactly 1;
- `prev_hash` is `null` when `seq_no = 0`, and otherwise the chain digest of the previous payload:

```
chain_digest(p) = H( "UNIO/v0.1/inner-payload/chain-digest" || 0x00 || canonical(p without signature) )
```

The chain digest excludes the signature, so signed and deniable streams chain the same way.

### 9.3 Receiver rules

For each stream, the receiver keeps the last accepted `(seq_no, chain_digest)` and, after authenticating the payload (§6 or MLS):

| Received | Verdict |
|---|---|
| first payload has `seq_no ≠ 0` or a `prev_hash` | reject: bad genesis |
| `seq_no < expected` | reject: replay or duplicate |
| `seq_no > expected` | hold and request the missing range: gap |
| `prev_hash ≠ chain_digest(previous)` | reject: history altered or message swapped |
| otherwise | accept and advance the head |

### 9.4 Checkpoints and heartbeats

`seq_no` and `prev_hash` cannot reveal that the **last** messages were dropped: nothing arrives after them. To close that gap, each device emits a signed **checkpoint**:

```
Checkpoint { chain_key, crypto_profile, head_seq_no, head_hash, issued_at, signature }
```

- A checkpoint MAY ride inside the next inner payload (`checkpoint` field) and MUST be sent on its own as a **heartbeat** 10 minutes after the last payload of a stream if nothing newer was sent, when a session closes, and when a batch or backup export finishes.
- On receipt the receiver verifies the signature, then compares it with its head for that stream:

| Local head vs. checkpoint | Verdict |
|---|---|
| no head, or `seq_no < head_seq_no` | **tail truncated**: request the missing range from the sender's node; alert the user if it does not arrive |
| same `seq_no`, different hash | **fork**: the device signed two different histories; alert the user and freeze the stream |
| same `seq_no`, same hash | in sync |
| `seq_no > head_seq_no` | stale checkpoint, ignore |

### 9.5 Ordering across devices

Display order in a thread is deterministic and identical on every client:

```
order by (lamport, sender_did, device_id, envelope_id)
```

`lamport` is a Lamport clock: a device sets it to `max(own + 1, highest seen + 1)` before signing. The sender's `timestamp` is shown to people but never used for ordering, because a sender can set any clock.

## 10. Downgrade and fallback

A message leaves end-to-end encryption only when the user knows it.

1. A node or adapter MUST NOT deliver an `end_to_end` envelope to an adapter that cannot keep UNIO E2EE (e-mail, SMS, external messengers) unless the outer header carries a `downgrade_notice` whose `target_adapter` is exactly that adapter.
2. The sender's client creates the notice only after showing the user which adapter will receive the plaintext and why, and records `consented_by` and `consented_at`.
3. Under `UNIO-PQ-STRICT-1` a downgrade notice is invalid and such delivery MUST be refused.
4. A `public` envelope needs no notice and MUST NOT carry one; it may use any route, including `public_alerts_only` SMS routes.
5. The adapter that receives a downgraded payload delivers `object.text_fallback` (or `rendered`) to the external channel. It MUST include a link back to the verifiable original when the channel allows.
6. Profile negotiation never falls back automatically from one profile to another. If no common profile exists, the send fails and the user is told.

## 11. Merkle chunk tree

Attachments, `rendered` layers, call recordings and backup bundles are split into fixed-size chunks (default 1 MiB, last chunk shorter):

```
leaf_i = H(0x00 || chunk_i)
node   = H(0x01 || left || right)        odd node is promoted unchanged, never duplicated
root   = H(0x02 || chunk_count as u64 big-endian || top)
```

- The signed inner payload carries only `merkle_root` (and size). The blob store keeps the leaf hashes.
- A receiver verifies each chunk with an inclusion proof as it arrives and requests again only the chunks that fail or are missing.
- Including `chunk_count` in the root and never duplicating the last node prevent two different chunk lists from sharing a root.
- Backup bundles (RFC 0005) use the same tree; the bundle manifest is signed like a checkpoint.

## 12. Conformance

`unio-core` implements §§3, 4, 5 (group creation, adding members by KeyPackage, sealing and opening; Commit processing by other members and periodic Updates are next), 6, 7, 8, 9, 10 and 11, and tests each rule in `core/tests/`. `cargo run -p unio-core --example demo_conversa` walks through §§4, 7, 9, 10 and 11 end to end.

## 13. References

- RFC 9420 — The Messaging Layer Security (MLS) Protocol
- FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard
- FIPS 204 — Module-Lattice-Based Digital Signature Standard
- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)
- RFC 8949 — Concise Binary Object Representation (CBOR), §4.2
- RFC 8785 — JSON Canonicalization Scheme (JCS)
- RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
- IETF CFRG — X-Wing: general-purpose hybrid post-quantum KEM (draft)
- IETF LAMPS — Composite ML-DSA signatures (draft)
- NSA — Commercial National Security Algorithm Suite 2.0
