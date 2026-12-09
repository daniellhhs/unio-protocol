<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0006 — Public and Institutional Alerts

| Field | Value |
|---|---|
| Status | Draft (outline) — target v0.5 |
| Created | 2026-12-09 |

## Direction

- `gov.alert` and `gov.notice` travel as `confidentiality = public` envelopes under `UNIO-PQ-STRICT-1`, always identity-signed and chained, so anyone can verify them offline.
- They may use any route, including SMS routes marked `public_alerts_only`; downgrade notices do not apply (RFC 0003 §10).
- Fields: authority DID, jurisdiction (ISO 3166-2), category, severity, issued/expires, headline, instruction; mapping to CAP (Common Alerting Protocol) to be defined.

## Governance, not code

Who may sign as an authority is a trust question. UNIO will not run a root of trust. Clients will accept authority keys published by each jurisdiction (e.g. under a government `did:web` domain) and lists curated by the user. This RFC will define the format of such trust lists, not their contents.
