<!-- SPDX-License-Identifier: Apache-2.0 -->
# RFC 0005 — Sovereign Backups and Portability

| Field | Value |
|---|---|
| Status | Draft (outline) — in scope for v0.1 |
| Created | 2026-12-09 |

## Bundle

A backup bundle is a set of chunks plus a signed bundle manifest:

- `scope`: `full` or selectors (`thread:<id>`, `tag:<name>`, `since:<date-time>`), as in the routing manifest's `backup_targets`;
- for each thread: the inner payloads (already chained, RFC 0003 §9) and the latest checkpoints;
- blobs referenced by Merkle root;
- user rules and filters;
- the Merkle root of the whole bundle (RFC 0003 §11), signed with the identity key under `UNIO/v0.1/backup-bundle/signature`.

The bundle is encrypted with a key derived from a user-held backup secret (not from any device key), so it can be restored on a brand-new device.

## Targets

Written to several targets at once: local disk, synced folder, S3/MinIO, Google Drive, OneDrive, WebDAV, own VPS. Each target only stores ciphertext chunks.

## Restore

Verify the bundle signature and Merkle root, re-fetch only the chunks that fail, then replay each stream through the chain rules so that any gap or truncation is visible.

## Open questions

- Format of the user backup secret (recovery phrase vs. hardware key).
- Incremental bundles.
