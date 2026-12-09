# UNIO Protocol (`unio://`)

> An open, neutral protocol for end-to-end encrypted messaging, verifiable integrity and data portability, built to resist quantum computers from day one.

**Status:** v0.1 draft. Specification plus a tested Rust core. **Not audited. Do not protect real data with it yet.**

## Overview

UNIO lets people, companies and public institutions exchange typed, signed, end-to-end encrypted objects. Identity does not depend on a country, carrier, phone number or single vendor. When a recipient can only be reached through e-mail or SMS, UNIO says so openly and asks the sender first. It never downgrades silently.

v0.1 is deliberately small: identity and routing, a two-part envelope, MLS-based E2EE for 1:1 and groups, an integrity chain that exposes lost, swapped or truncated messages, portable backups, and one reference adapter (e-mail). Calls, payments, social feeds and government alerts are drafted as RFCs for later versions.

## Core Pillars

1. **Neutral identity.** `did:web` identities and `@user@domain` handles, with a user-signed manifest of devices, routes and backup targets.
2. **Nothing readable in transit.** Relays see only a minimal outer header. Sender, thread, tags and content travel inside the MLS-sealed inner payload.
3. **Post-quantum hybrid by default.** X-Wing (X25519 + ML-KEM-768) inside MLS, plus composite Ed25519 + ML-DSA-65 signatures.
4. **Verifiable history.** Per-device chains with signed checkpoints expose gaps, replays, swaps, forks and truncated tails.
5. **No silent downgrade.** Leaving E2EE needs an explicit, auditable notice for the exact adapter. The strict profile forbids it outright.
6. **Data sovereignty.** Signed, chunk-verified backup bundles written to the destinations the user chooses.
7. **Living objects that never break.** Every object has `native` → `rendered` → `text_fallback` layers.

## Architecture

```
 client ── SealedEnvelope ──► unio-node ──► unio-node ──► client
            │                      │
            │ outer header         └─► adapter.email (only with a consented downgrade_notice)
            │ (routing_token, epoch, profile, payload hash/size)
            │
            └ payload = MLS( canonical_cbor(InnerPayload) )
                         sender_did, device_id, thread_id, seq_no, prev_hash,
                         lamport, tags, typed object, checkpoint, signature
```

| Layer | v0.1 |
|---|---|
| Identity & routing | `did:web`, handles, signed manifest (`manifest.schema.json`) |
| Envelope & objects | Outer header + sealed inner payload; deterministic CBOR (RFC 8949 §4.2) |
| Security | MLS (RFC 9420) with hybrid PQ ciphersuites; composite signatures; integrity chain |
| Transport | `unio-node` over HTTP/3 (QUIC) with TLS 1.3 |
| Connectors | E-mail reference adapter |

## Security & Post-Quantum Cryptography

Each profile fixes exactly one algorithm per function. Full specification: [RFC 0003](spec/rfcs/0003-pqc-hybrid-security-and-integrity.md).

| | `UNIO-PQ-HYBRID-1` (default) | `UNIO-CHACHA-HYBRID-1` | `UNIO-PQ-STRICT-1` |
|---|---|---|---|
| KEM | X-Wing (X25519 + ML-KEM-768) | X-Wing | ML-KEM-1024 |
| Signature | Ed25519 **and** ML-DSA-65 | Ed25519 **and** ML-DSA-65 | ML-DSA-87 |
| AEAD | AES-256-GCM | ChaCha20-Poly1305 | AES-256-GCM |
| Hash | BLAKE3 | BLAKE3 | SHA-384 |
| KDF | HKDF-SHA-384 | HKDF-SHA-384 | HKDF-SHA-384 |
| Consented downgrade | allowed | allowed | forbidden |
| Deniable messages | allowed | allowed | forbidden |

`UNIO-PQ-STRICT-1` uses only FIPS-approved primitives at CNSA 2.0 levels, for institutions and audit trails.

**Integrity chain.** Each `(sender_did, device_id, thread_id)` stream has a `seq_no` that grows by one and a `prev_hash` that links to the previous payload. Signed checkpoints announce each stream's head, which exposes a dropped tail or a forked history. Display order uses `(lamport, sender_did, device_id, envelope_id)`, never the sender's clock.

**Deniability is a choice.** Personal conversations can be `deniable`: authenticated by MLS but carrying no identity signature anyone could show to outsiders. Institutional messages are always `identity_signature`.

**Merkle chunk tree.** Attachments and backups are verified chunk by chunk against a signed root, so only damaged chunks are sent again.

## Typed Objects & Progressive Fallback

| Layer | For |
|---|---|
| `native` | Clients that understand the object type |
| `rendered` | Clients that do not: an image or document by Merkle root |
| `text_fallback` | Required. SMS, e-mail and minimal clients |

v0.1 ships `chat.message`. `payment.request` (intent only; settlement stays with a regulated provider), `board.interactive`, `social.activity`, `call.signal` and `gov.*` are drafted in RFCs 0002, 0004 and 0006.

## Repository Layout

```
unio-protocol/
├── LICENSE                 Apache License 2.0
├── spec/
│   ├── rfcs/               0001 identity · 0002 envelope/objects · 0003 security (full draft)
│   │                       0004 calls · 0005 backups · 0006 public alerts (outlines)
│   ├── schemas/v0.1/       outer-envelope · inner-payload · manifest (JSON Schema 2020-12)
│   ├── examples/v0.1/      valid documents, plus invalid/ documents that must be rejected
│   └── scripts/            validate_examples.py
├── core/                   unio-core (Rust): canonical CBOR, profiles, composite signatures,
│                           envelope, integrity chain, checkpoints, ordering, Merkle tree
├── node/                   (next) routing, federation, delivery queues: Rust, axum + quinn
├── connectors/             (next) adapter SDK and the e-mail reference adapter
└── hub/                    (later) unified inbox client
```

### Stack

- **`core/`: Rust.** Memory safety and one codebase for every platform: Android and iOS through `uniffi`, web through `wasm`, desktop and servers natively. Crypto from the RustCrypto and dalek crates (`ml-dsa`, `ed25519-dalek`, `blake3`, `sha2`); MLS through `openmls` with the libcrux provider.
- **`node/`: Rust** with `axum` (HTTP) and `quinn` (QUIC / HTTP/3). It shares the envelope, profile and chain validation code with `core/`.

## Quickstart

```bash
cargo run -p unio-core --example demo_conversa   # end-to-end demo (see below)
cargo test -p unio-core                          # 44 tests: canonical CBOR, signatures, downgrade, chain, Merkle, MLS sealing
cargo clippy -p unio-core --all-targets -- -D warnings
pip install "jsonschema[format]" && python3 spec/scripts/validate_examples.py
```

`demo_conversa` runs, with an assertion at every step:

1. Alice (laptop + phone) and Bob form an MLS group under `UNIO-PQ-HYBRID-1` (X-Wing KEM; interim MLS suite 0x004D, [ADR 0001](docs/adr/0001-mls-sealing-openmls-xwing.md));
2. sealed messages: the relay sees only the outer header; each device opens, authenticates (deniable or Ed25519 + ML-DSA-65) and chains the payload, and all clients show the same order;
3. a relay drops the tail of Alice's stream and her signed checkpoint exposes it;
4. delivery to `adapter.email` is refused without consent, allowed with a `downgrade_notice`, and refused under `UNIO-PQ-STRICT-1` even with one;
5. an attachment is split into chunks, one is corrupted in transit and only that chunk is fetched again.

Rust ≥ 1.89. On Windows, see [CONTRIBUTING](CONTRIBUTING.md#contributing).

## Roadmap

| Version | Content |
|---|---|
| **v0.1** | Spec draft, schemas, `unio-core`: canonical CBOR, profiles, composite signatures, envelope, chain, checkpoints, Merkle tree ✅ · MLS sealing on `openmls` (X-Wing) + `demo_conversa` ✅ · Commit processing, hedged ML-DSA, signed manifest · backup bundle format |
| **v0.2** | `unio-node`: mailboxes, routing tokens, federation over HTTP/3, delivery receipts |
| **v0.3** | E-mail reference adapter with consented downgrade · key transparency for manifests · `uniffi`/`wasm` bindings |
| **v0.4** | `call.signal`, WebRTC + SFrame group calls (RFC 0004) |
| **v0.5** | `hub` client · `payment.request` intents · `gov.*` alerts (RFC 0006) |
| **v1.0** | External cryptographic audit, frozen wire format, conformance test suite |

Detailed plan (2-week sprints, backlog, risks): [docs/planning/](docs/planning/ROADMAP.md). GitHub milestones and issues mirror it.

## Contributing

Protocol changes go through an RFC. Code changes need tests. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE). Every source file carries `SPDX-License-Identifier: Apache-2.0`.
