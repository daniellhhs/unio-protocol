<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0004 — Real-time Calls and Hybrid Groups

| Field | Value |
|---|---|
| Status | Draft (outline) — target v0.4 |
| Created | 2026-12-09 |

## Direction

- Signalling as `call.signal` objects inside the MLS group (offer, answer, ICE candidates, hang-up). Relays never see SDP.
- Media over WebRTC (DTLS-SRTP); 1:1 peer-to-peer when possible, SFU for groups.
- End-to-end media keys for SFU calls derived from the MLS epoch secret (SFrame, RFC 9605), so the SFU forwards media it cannot decrypt.
- Hybrid groups: members reached through adapters receive only text fallbacks and are shown to everyone as "not end-to-end encrypted" (RFC 0003 §10).

## Open questions

- Post-quantum protection of DTLS handshakes (depends on WebRTC stacks).
- Bridging calls to the phone network.
