<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 13 — Transparência e release v0.3

| Campo | Valor |
|---|---|
| Janela | 2027-05-26 → 2027-06-08 |
| Marco | v0.3 |
| Status | Planejada |

## Objetivo

Transparência e release v0.3.

## Entregável demonstrável

Cliente rejeita manifest fora do log; suíte de conformidade v0; tag v0.3.0.

## Histórias

### US-035 — Log de transparência de manifests

Épico E7 · Sprint 13 · Marco v0.3 · Depende de: US-008

Critérios de aceite:

- [ ] ADR do desenho (log Merkle append-only, provas de inclusão e consistência)
- [ ] Cliente rejeita manifest sem prova de inclusão (teste)
- [ ] Detecção de visão dividida entre dois clientes (teste)

### US-036 — Suíte de conformidade v0

Épico E8 · Sprint 13 · Marco v0.3 · Depende de: US-015

Critérios de aceite:

- [ ] Executável que roda os vetores contra uma implementação externa via CLI
- [ ] Core de referência passa 100%

### US-037 — Release v0.3.0

Épico E0 · Sprint 13 · Marco v0.3 · Depende de: US-032, US-033, US-034, US-035, US-036

Critérios de aceite:

- [ ] Notas de versão
- [ ] Demo de e-mail e apps de exemplo

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
