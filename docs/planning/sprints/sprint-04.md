<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 04 — Restore soberano e release v0.1

| Campo | Valor |
|---|---|
| Janela | 2027-01-20 → 2027-02-02 |
| Marco | v0.1 |
| Status | Planejada |

## Objetivo

Restore soberano e release v0.1.

## Entregável demonstrável

`demo_backup` restaura num dispositivo novo; tag v0.1.0.

## Histórias

### US-013 — Restore com verificação Merkle e replay da cadeia

Épico E3 · Sprint 04 · Marco v0.1 · Depende de: US-012

Critérios de aceite:

- [ ] Restaura num dispositivo novo só com o segredo
- [ ] Bloco corrompido é identificado e pedido de novo sozinho (teste)
- [ ] Replay pelo `ChainTracker` acusa lacuna e cauda cortada (teste)

### US-014 — Exemplo `demo_backup` e RFC 0005 completa

Épico E3 · Sprint 04 · Marco v0.1 · Depende de: US-013

Critérios de aceite:

- [ ] `cargo run -p unio-core --example demo_backup` exporta, corrompe um bloco e restaura
- [ ] RFC 0005 passa de esboço a rascunho

### US-015 — Vetores de teste v0.1

Épico E8 · Sprint 04 · Marco v0.1 · Depende de: US-008

Critérios de aceite:

- [ ] `spec/test-vectors/v0.1/` com CBOR canônico, assinaturas, cadeia e Merkle
- [ ] Teste no core que lê os vetores

### US-016 — Release v0.1.0

Épico E0 · Sprint 04 · Marco v0.1 · Depende de: US-014, US-015

Critérios de aceite:

- [ ] Tag `v0.1.0`, CHANGELOG, README atualizado
- [ ] Verificação de MSRV declarada na CI

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
