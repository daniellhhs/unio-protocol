<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 01 — Algo funcionando de ponta a ponta

| Campo | Valor |
|---|---|
| Janela | 2026-12-09 → 2026-12-22 |
| Marco | v0.1 |
| Status | Concluída (PR `sprint-01`) |

## Objetivo

Algo funcionando de ponta a ponta.

## Entregável demonstrável

`demo_conversa`: grupo MLS X-Wing com 3 dispositivos, mensagens seladas, corte de cauda, downgrade e retransmissão de bloco.

## Histórias

### US-001 (#2) — Interface `PayloadSealer` e erro `SealError`

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [x] Trait `PayloadSealer` com `seal(plaintext) -> ciphertext`, `open(epoch, ciphertext) -> Opened { plaintext, sender_identity }` e `epoch()`
- [x] Erros com `thiserror`; nenhum `unwrap` fora de testes

### US-002 (#3) — `MlsMember` sobre `openmls` com a suite X-Wing

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-001

Critérios de aceite:

- [x] Perfis híbridos mapeiam para `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` (0x004D), conforme ADR 0001
- [x] `UNIO-PQ-STRICT-1` devolve `SealError::SuitePending` (teste)
- [x] Alice cria grupo, adiciona dois membros por KeyPackage; todos abrem a mesma mensagem (teste)
- [x] Quem não é membro não abre (teste)

### US-003 (#4) — Selar e abrir envelope completo

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-002

Critérios de aceite:

- [x] `seal_envelope` produz `SealedEnvelope` com `epoch` do grupo e `payload_hash` do ciphertext
- [x] `open_envelope` verifica transporte, abre, confere cabeçalho (§4.4), vincula a credencial MLS a `sender_did#device_id`, autentica e encadeia
- [x] Payload com `sender_did` forjado por outro membro é rejeitado (teste)
- [x] `epoch` do cabeçalho diferente da mensagem MLS é rejeitado (teste)
- [x] JSON do cabeçalho externo não contém DID, `thread_id`, tags nem tipo do objeto (teste)

### US-004 (#5) — Exemplo `demo_conversa` ponta a ponta

Épico E1 · Sprint 01 · Marco v0.1 · Depende de: US-003

Critérios de aceite:

- [x] `cargo run -p unio-core --example demo_conversa` termina com código 0
- [x] Mostra: grupo com 3 dispositivos, mensagens seladas, corte de cauda detectado, downgrade bloqueado/liberado, retransmissão de 1 bloco
- [x] CI roda o exemplo

### US-005 (#6) — Toolchain Windows documentada

Épico E0 · Sprint 01 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [x] CONTRIBUTING explica GNU + WinLibs (ADR 0003)
- [x] Gates rodam no Windows e na CI Linux

## Entregue

- `core/src/seal.rs`: `PayloadSealer`, `SealError`, `seal_envelope` e `open_envelope` (transporte → abrir → cabeçalho → vínculo do remetente MLS → autenticação → cadeia → checkpoint embutido).
- `core/src/mls.rs`: `MlsMember` sobre `openmls` 0.8.3 + libcrux; perfis híbridos → suite X-Wing 0x004D; perfil estrito → `SuitePending` (ADR 0001). Vínculo credencial ↔ `sender_did#device_id` (ADR 0002).
- `core/tests/seal.rs`: 13 testes novos (47 no total). O teste de vínculo do remetente foi conferido por mutação: falha sem a regra.
- Revisão read-only (`revisor`) achou 7 problemas, todos corrigidos neste PR: checkpoint validado antes de avançar a cadeia; perfil do payload igual ao do grupo; `open_envelope` recusa envelopes `public` (caminho próprio na US-052); identidade MLS única e sem ambiguidade; erro próprio para mensagens de handshake; testes para cada regra.
- `core/examples/demo_conversa.rs`: as 5 cenas pedidas, cada uma com `assert`; roda na CI.
- RFC 0003 §§2, 4 e 12 atualizadas (suite interina, regras 4.5 e 4.6). CONTRIBUTING com a toolchain Windows (ADR 0003). README com Quickstart e Roadmap novos.
- `rust-version` corrigido para 1.89 (o `sha2` 0.11 já exigia 1.88 e o libcrux puxa `uuid` 1.89).

Como rodar:

```bash
cargo run -p unio-core --example demo_conversa
```

## Fora desta sprint (já no backlog)

- Outros membros processarem Commits e Updates periódicos: US-006 (Sprint 02). Hoje só quem cria o grupo adiciona membros, todos de uma vez.
- Heartbeat de checkpoint como mensagem própria no grupo: na demo, o checkpoint é verificado direto pelo receptor.
- Padding das mensagens MLS para esconder o tamanho do payload: sem história ainda; candidato para a Sprint 02.

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
