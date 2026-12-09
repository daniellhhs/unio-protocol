<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 03 — Bundle de backup exportável

| Campo | Valor |
|---|---|
| Janela | 2027-01-06 → 2027-01-19 |
| Marco | v0.1 |
| Status | Planejada |

## Objetivo

Bundle de backup exportável.

## Entregável demonstrável

Export cifrado de uma thread para pasta local, com manifest do bundle assinado.

## Histórias

### US-010 — Formato do bundle de backup

Épico E3 · Sprint 03 · Marco v0.1 · Depende de: US-008

Critérios de aceite:

- [ ] Manifest do bundle com `scope`, streams, checkpoints, raízes de blobs e raiz Merkle total
- [ ] Assinado em `UNIO/v0.1/backup-bundle/signature` (teste de adulteração)
- [ ] JSON Schema + exemplo válido e inválido

### US-011 — Cifragem do bundle com segredo do usuário

Épico E3 · Sprint 03 · Marco v0.1 · Depende de: US-010

Critérios de aceite:

- [ ] Chave derivada do segredo do usuário por KDF publicado (Argon2id, RFC 9106) e HKDF-SHA-384; AEAD do perfil
- [ ] Segredo errado falha sem vazar qual bloco (teste)
- [ ] ADR com parâmetros do KDF

### US-012 — Export do bundle

Épico E3 · Sprint 03 · Marco v0.1 · Depende de: US-011

Critérios de aceite:

- [ ] Exporta streams de uma ou mais threads com checkpoint final
- [ ] Blocos com tamanho padrão 1 MiB
- [ ] Emite checkpoint ao terminar o export (RFC 0003 §9.4)

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
