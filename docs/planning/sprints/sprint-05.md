<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 05 — Nó recebe e guarda

| Campo | Valor |
|---|---|
| Janela | 2027-02-03 → 2027-02-16 |
| Marco | v0.2 |
| Status | Planejada |

## Objetivo

Nó recebe e guarda.

## Entregável demonstrável

`curl` entrega um envelope selado ao nó; envelope adulterado é recusado.

## Histórias

### US-020 — Esqueleto do `unio-node` (axum)

Épico E4 · Sprint 05 · Marco v0.2 · Depende de: US-016

Critérios de aceite:

- [ ] Crate `node` no workspace
- [ ] `POST /v0/envelopes` valida com `verify_transport_integrity` do core e guarda na mailbox do `routing_token`
- [ ] Envelope adulterado devolve 4xx (teste)

### US-021 — Mailbox: busca e confirmação

Épico E4 · Sprint 05 · Marco v0.2 · Depende de: US-020

Critérios de aceite:

- [ ] Cliente busca e confirma (ack) envelopes da sua mailbox
- [ ] Só o dono do token busca (autenticação por chave do dispositivo; teste)

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
