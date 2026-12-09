<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0002 — Canonical Envelope and Typed Objects

| Field | Value |
|---|---|
| Status | Draft (outline) |
| Version | 0.1 |
| Created | 2026-12-09 |

## Envelope

Two parts, defined in `spec/schemas/v0.1/outer-envelope.schema.json` and `inner-payload.schema.json`; protection rules in RFC 0003 §4. Canonical encoding: deterministic CBOR (RFC 0003 §8).

## Typed objects

Every object has `type`, `version`, optional `capabilities_required`, and three layers:

1. `native` — the full structured object, for clients that support the type;
2. `rendered` — an image or document (`unio-blob://` + Merkle root) for clients that do not;
3. `text_fallback` — **mandatory** plain text and an optional `action_url`, for SMS, e-mail and minimal clients.

## Types

| Type | v0.1 status |
|---|---|
| `chat.message` | in scope: plain/markdown body, replies, reactions, attachments by Merkle root |
| `payment.request` | draft: carries the **intent** to charge (amount as string, currency, rails). Settlement always happens in an external regulated provider (PSP, Pix, card network); UNIO never moves money |
| `board.interactive` | later: CRDT board with snapshot fallback |
| `social.activity` | later: feed objects (e.g. imported workouts) |
| `call.signal` | later: RFC 0004 |
| `gov.alert`, `gov.notice` | later: RFC 0006 |

## Open questions

- Registry and versioning rules for third-party object types.
- Size limits per layer.
