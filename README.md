# UNIO Protocol (`unio://`)

> Open, neutral, sovereign protocol for unified messaging, real-time calls, verifiable institutional communication and inclusive social feeds with interactive objects.

**Status:** v0.1 draft — specification and a minimal Rust core. Not audited, not production-ready.

## Overview

UNIO lets people, organizations and governments exchange typed, signed, end-to-end encrypted objects across native clients and external channels (e-mail, SMS, webhooks, federated networks) without depending on a country, carrier, phone number or single vendor.

## Core Pillars

1. **Neutral and global** — identities are DIDs (`did:unio:…`) or federated handles (`@user@domain`); the user-signed routing manifest defines channel priority, including SMS/E.164 and e-mail as universal fallbacks.
2. **Data sovereignty** — the user owns state, social graph, filters and history, exportable as signed, versioned, partial or full backup bundles to several targets at once (local, S3/MinIO, Drive, OneDrive, own VPS).
3. **Multichannel interoperability** — hybrid groups across native clients and adapters, translating events to each destination's capabilities.
4. **Living objects with layered fallback** — `native` → `rendered` → `text_fallback`, so no client ever breaks.
5. **AI-era and post-quantum security** — hybrid classical + PQC cryptography with negotiable profiles.
6. **Apache-2.0** — all components.

## Architecture

| Layer | Responsibility |
|---|---|
| Identity & Routing Manifest | Hybrid identity keys, DID document / `.well-known/unio.json`, per-device delegated keys |
| Canonical Envelope & Objects | Deterministic JSON (JCS) so every node computes the same digest |
| Transport & RTC | HTTPS/3 or HTTP/2 + TLS 1.3 between nodes; `call.signal` + WebRTC DTLS-SRTP (P2P or SFU) for audio/video/group calls |
| Connectors | Isolated bidirectional adapters: SMTP/IMAP, SMS, webhooks, payments, Strava-like sources, ActivityPub/AT Protocol |

## Security & Post-Quantum Cryptography

Profiles (details in [RFC 0003](spec/rfcs/0003-pqc-hybrid-security-and-integrity.md)):

- `UNIO-PQ-HYBRID-1` (default): X25519 + ML-KEM-768, Ed25519 + ML-DSA-65, AEAD, BLAKE3/HKDF-SHA-384.
- `UNIO-PQ-STRICT-1`: X25519 + ML-KEM-1024, Ed25519 + ML-DSA-87, AES-256-GCM, SHA-384.
- `UNIO-CONSTRAINED-1`: X25519, Ed25519, ChaCha20-Poly1305, BLAKE3 — downgrade is blocked when the recipient requires PQ.

Integrity: per-thread monotonic `seq_no`, `prev_hash` chain (BLAKE3), `payload_hash`, Merkle chunk tree for blobs and backups, and domain-bound institutional signatures with timestamp proof. Groups use an MLS-style epoch tree for forward secrecy and post-compromise security.

## Typed Objects & Progressive Fallback

`chat.message`, `call.signal`, `payment.request`, `board.interactive`, `social.activity`, `gov.alert`, `gov.notice`. Every object carries a `text_fallback`, so even an SMS gateway can deliver it.

## Repository Layout

```
LICENSE  README.md  CONTRIBUTING.md  SECURITY.md
spec/    RFCs and JSON Schemas (Draft 2020-12) — schemas/v0.1/{envelope,manifest}.schema.json
core/    Rust crate unio-core: envelope, hash chain, signatures
node/    (planned) routing, federation, signaling, queues
connectors/ (planned) adapter SDK and first connectors
hub/     (planned) unified inbox client
```

Core stack: **Rust** (memory safety, one codebase compiled to WASM, Android/iOS via FFI, desktop). `node/` is planned in Rust (tokio + axum + quinn).

## Quickstart

```
cargo test -p unio-core
```

## Roadmap

- **v0.1** — spec draft, envelope + manifest schemas, core hash chain and Ed25519 signing.
- **v0.2** — hybrid KEM, ML-DSA dual signatures, Merkle chunk tree, backup bundle format.
- **v0.3** — `unio-node` with federation and delivery queues.
- **v0.4** — connectors (e-mail, SMS, webhook) and `call.signal` with SFU.
- **v0.5** — `hub` client, MLS-style groups, payments and `gov.*` verification.
- **v1.0** — security audit, stable wire format, conformance suite.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilities: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0 — see [LICENSE](LICENSE).
