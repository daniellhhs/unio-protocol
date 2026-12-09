<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 09 — E-mail de saída com consentimento

| Campo | Valor |
|---|---|
| Janela | 2027-03-31 → 2027-04-13 |
| Marco | v0.3 |
| Status | Planejada |

## Objetivo

E-mail de saída com consentimento.

## Entregável demonstrável

Mensagem chega a uma caixa SMTP local só com `downgrade_notice`.

## Histórias

### US-030 — SDK de adapters

Épico E5 · Sprint 09 · Marco v0.3 · Depende de: US-028

Critérios de aceite:

- [ ] Trait de adapter com `authorize_delivery` obrigatório antes de qualquer envio
- [ ] Adapter sem aviso consentido não recebe plaintext (teste)

### US-031 — Adapter de e-mail: saída (SMTP)

Épico E5 · Sprint 09 · Marco v0.3 · Depende de: US-030

Critérios de aceite:

- [ ] Entrega `text_fallback` (ou `rendered`) com link para o original verificável
- [ ] Perfil estrito recusa (teste)
- [ ] Teste com servidor SMTP local

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
