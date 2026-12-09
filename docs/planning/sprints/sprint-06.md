<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 06 — Nó confiável

| Campo | Valor |
|---|---|
| Janela | 2027-02-17 → 2027-03-02 |
| Marco | v0.2 |
| Status | Planejada |

## Objetivo

Nó confiável.

## Entregável demonstrável

Reinício do nó preserva mailbox; recibo de entrega chega ao remetente.

## Histórias

### US-022 — Emissão e rotação de `routing_token`

Épico E4 · Sprint 06 · Marco v0.2 · Depende de: US-021

Critérios de aceite:

- [ ] Tokens opacos, rotacionáveis, sem DID em claro
- [ ] Token antigo aceita entrega por janela configurável (teste)

### US-023 — Persistência e retenção

Épico E4 · Sprint 06 · Marco v0.2 · Depende de: US-021

Critérios de aceite:

- [ ] Armazenamento em disco (SQLite) com retenção configurável
- [ ] Reinício do nó não perde envelopes não confirmados (teste)

### US-024 — Recibos de entrega

Épico E4 · Sprint 06 · Marco v0.2 · Depende de: US-021

Critérios de aceite:

- [ ] Recibo de entrega como objeto selado no grupo; o nó só vê envelope
- [ ] Teste ponta a ponta com recibo

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
