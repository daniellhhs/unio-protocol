<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 19 — Alertas públicos

| Campo | Valor |
|---|---|
| Janela | 2027-08-18 → 2027-08-31 |
| Marco | v0.5 |
| Status | Planejada |

## Objetivo

Alertas públicos.

## Entregável demonstrável

`gov.alert` verificado offline.

## Histórias

### US-052 — `gov.alert` e `gov.notice` públicos

Épico E10 · Sprint 19 · Marco v0.5 · Depende de: US-037

Critérios de aceite:

- [ ] Envelopes `public` sob perfil estrito, assinados e encadeados
- [ ] Verificação offline (teste)
- [ ] Formato de lista de confiança de autoridades (RFC 0006)
- [ ] `confidentiality` coberta pela assinatura (ou domínio de assinatura próprio para payloads públicos), para que um payload privado assinado não possa ser republicado como público

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
