<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 07 — Federação

| Campo | Valor |
|---|---|
| Janela | 2027-03-03 → 2027-03-16 |
| Marco | v0.2 |
| Status | Planejada |

## Objetivo

Federação.

## Entregável demonstrável

Dois nós locais trocam envelopes por HTTP/3.

## Histórias

### US-025 — Federação nó a nó por HTTP/3 (quinn)

Épico E4 · Sprint 07 · Marco v0.2 · Depende de: US-022, US-023

Critérios de aceite:

- [ ] Nó A entrega em nó B via HTTP/3 com TLS 1.3
- [ ] Resolução do nó destino via manifest `did:web`
- [ ] Teste com dois nós locais

### US-026 — Fila de reentrega e backoff

Épico E4 · Sprint 07 · Marco v0.2 · Depende de: US-025

Critérios de aceite:

- [ ] Falha temporária no nó B é reentregue com backoff (teste)
- [ ] Recusa permanente vira erro visível ao remetente

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
