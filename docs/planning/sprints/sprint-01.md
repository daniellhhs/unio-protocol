<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 01 — Algo funcionando de ponta a ponta

| Campo | Valor |
|---|---|
| Janela | 2026-12-09 → 2026-12-22 |
| Marco | v0.1 |
| Status | Em andamento |

## Objetivo

Algo funcionando de ponta a ponta.

## Entregável demonstrável

`demo_conversa`: grupo MLS X-Wing com 3 dispositivos, mensagens seladas, corte de cauda, downgrade e retransmissão de bloco.

## Histórias

### US-001 — Interface `PayloadSealer` e erro `SealError`

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [ ] Trait `PayloadSealer` com `seal(plaintext) -> ciphertext`, `open(epoch, ciphertext) -> Opened { plaintext, sender_identity }` e `epoch()`
- [ ] Erros com `thiserror`; nenhum `unwrap` fora de testes

### US-002 — `MlsMember` sobre `openmls` com a suite X-Wing

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-001

Critérios de aceite:

- [ ] Perfis híbridos mapeiam para `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D), conforme ADR 0001
- [ ] `UNIO-PQ-STRICT-1` devolve `SealError::SuitePending` (teste)
- [ ] Alice cria grupo, adiciona dois membros por KeyPackage; todos abrem a mesma mensagem (teste)
- [ ] Quem não é membro não abre (teste)

### US-003 — Selar e abrir envelope completo

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-002

Critérios de aceite:

- [ ] `seal_envelope` produz `SealedEnvelope` com `epoch` do grupo e `payload_hash` do ciphertext
- [ ] `open_envelope` verifica transporte, abre, confere cabeçalho (§4.4), vincula a credencial MLS a `sender_did#device_id`, autentica e encadeia
- [ ] Payload com `sender_did` forjado por outro membro é rejeitado (teste)
- [ ] `epoch` do cabeçalho diferente da mensagem MLS é rejeitado (teste)
- [ ] JSON do cabeçalho externo não contém DID, `thread_id`, tags nem tipo do objeto (teste)

### US-004 — Exemplo `demo_conversa` ponta a ponta

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-003

Critérios de aceite:

- [ ] `cargo run -p unio-core --example demo_conversa` termina com código 0
- [ ] Mostra: grupo com 3 dispositivos, mensagens seladas, corte de cauda detectado, downgrade bloqueado/liberado, retransmissão de 1 bloco
- [ ] CI roda o exemplo

### US-005 — Toolchain Windows documentada

Épico E0 · Sprint 01 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [ ] CONTRIBUTING explica GNU + WinLibs (ADR 0003)
- [ ] Gates rodam no Windows e na CI Linux

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
