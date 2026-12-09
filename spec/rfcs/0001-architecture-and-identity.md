<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0001 — Architecture and Identity

| Field | Value |
|---|---|
| Status | Draft (outline) |
| Version | 0.1 |
| Created | 2026-12-09 |

## Scope

- Layers: identity & routing, envelope & typed objects (RFC 0002), security & integrity (RFC 0003), transport, connectors.
- Identifiers that depend on no country, carrier or phone number.

## Decisions so far

1. **`did:web` first.** v0.1 identities are `did:web` (resolved over HTTPS + DNS, no new infrastructure). A `did:unio` method is reserved and will get its own method specification before any implementation; it is not required to ship v0.1.
2. **Handles** `@user@domain` resolve to a DID through `https://<domain>/.well-known/unio.json`.
3. **Manifest** (`spec/schemas/v0.1/manifest.schema.json`): signed by the identity key; lists device keys, ordered delivery routes with their E2EE capability, privacy defaults (accepted profiles, default authentication) and backup targets. `manifest_version` only grows; receivers reject rollbacks.
4. **Devices** have their own keys, listed in the manifest. Revocation sets `revoked_at`; streams from a revoked device are not accepted after that instant.

## Open questions

- Key transparency log for manifests (to detect a malicious domain serving different keys to different people).
- Account recovery when every device is lost.
- Migration from one `did:web` domain to another without losing threads.
