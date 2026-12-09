<!-- SPDX-License-Identifier: Apache-2.0 -->

# Backlog — UNIO Protocol

Épicos → histórias. Cada critério de aceite é verificável por teste, comando ou documento. Fonte única: este arquivo, os `sprints/` e `issues.json` saem dos mesmos dados.

| Épico | Label | Nome | Escopo |
|---|---|---|---|
| E0 | `epic:devex` | Fundação e DevEx | CI, toolchain, MSRV, processo. |
| E1 | `epic:mls` | Selagem MLS | Grupo MLS (RFC 9420) selando o payload interno, vinculado à identidade UNIO. |
| E2 | `epic:assinaturas` | Assinaturas e manifest | ML-DSA hedged, assinatura e verificação do manifest, revogação de dispositivo. |
| E3 | `epic:backup` | Backup soberano | Bundle RFC 0005: formato, cifragem com segredo do usuário, export/restore. |
| E4 | `epic:node` | unio-node | Mailboxes, entrega, recibos e federação HTTP/3 (axum + quinn). |
| E5 | `epic:email` | Adapter de e-mail | Adapter de referência com downgrade consentido. |
| E6 | `epic:bindings` | Bindings | `uniffi` (Android/iOS) e `wasm` (web). |
| E7 | `epic:transparencia` | Transparência de chaves | Log verificável de manifests (RFC 0001, questão aberta). |
| E8 | `epic:conformidade` | Conformidade e auditoria | Vetores de teste, suíte de conformidade, congelamento do formato e auditoria externa. |
| E9 | `epic:chamadas` | Chamadas | RFC 0004: `call.signal`, WebRTC, SFU + SFrame. |
| E10 | `epic:objetos` | Objetos de negócio | `payment.request` e `gov.*` (RFCs 0002 e 0006). |
| E11 | `epic:hub` | Cliente hub | Caixa de entrada unificada de referência. |

## E0 — Fundação e DevEx

### US-005 — Toolchain Windows documentada

Épico E0 · Sprint 01 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [ ] CONTRIBUTING explica GNU + WinLibs (ADR 0003)
- [ ] Gates rodam no Windows e na CI Linux

### US-016 — Release v0.1.0

Épico E0 · Sprint 04 · Marco v0.1 · Depende de: US-014, US-015

Critérios de aceite:

- [ ] Tag `v0.1.0`, CHANGELOG, README atualizado
- [ ] Verificação de MSRV declarada na CI

### US-028 — Release v0.2.0

Épico E0 · Sprint 08 · Marco v0.2 · Depende de: US-026, US-027

Critérios de aceite:

- [ ] Imagem Docker do nó
- [ ] Demo de dois nós documentada

### US-037 — Release v0.3.0

Épico E0 · Sprint 13 · Marco v0.3 · Depende de: US-032, US-033, US-034, US-035, US-036

Critérios de aceite:

- [ ] Notas de versão
- [ ] Demo de e-mail e apps de exemplo

### US-054 — Release v0.5.0

Épico E0 · Sprint 20 · Marco v0.5 · Depende de: US-053

Critérios de aceite:

- [ ] Tag `v0.5.0`
- [ ] RFC 0006 completa

### US-064 — Release v1.0.0

Épico E0 · Sprint 24 · Marco v1.0 · Depende de: US-061, US-063

Critérios de aceite:

- [ ] Tag `v1.0.0`
- [ ] SECURITY.md com política de suporte


## E1 — Selagem MLS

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

### US-006 — Commits de grupo: adicionar/remover membro e Update periódico

Épico E1 · Sprint 02 · Marco v0.1 · Depende de: US-003

Critérios de aceite:

- [ ] Membro existente processa Commit de adição e de remoção e avança de epoch (teste)
- [ ] Removido não abre mensagens do epoch seguinte (teste)
- [ ] Política de Update: 7 dias ou 1.000 mensagens (RFC 0003 §5.3), com teste do gatilho


## E2 — Assinaturas e manifest

### US-007 — ML-DSA hedged (FIPS 204)

Épico E2 · Sprint 02 · Marco v0.1 · Depende de: —

Critérios de aceite:

- [ ] Assinador usa `sign_randomized` com o CSPRNG do sistema
- [ ] Duas assinaturas da mesma mensagem diferem e ambas verificam (teste)
- [ ] RFC 0003 §6.3 atualizada; verificação inalterada

### US-008 — Assinar e verificar o manifest

Épico E2 · Sprint 02 · Marco v0.1 · Depende de: US-007

Critérios de aceite:

- [ ] Domínio `UNIO/v0.1/manifest/signature`; assinatura composta sobre CBOR canônico sem `signature`
- [ ] Manifest com campo alterado não verifica (teste)
- [ ] `manifest_version` menor que o último aceito é rejeitado (teste de rollback)
- [ ] Exemplos de schema atualizados e válidos

### US-009 — Revogação de dispositivo

Épico E2 · Sprint 02 · Marco v0.1 · Depende de: US-008

Critérios de aceite:

- [ ] Payload de dispositivo com `revoked_at` anterior ao recebimento é rejeitado (teste)
- [ ] Perfil do grupo precisa estar em `privacy.accepted_profiles` de cada membro (teste)


## E3 — Backup soberano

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


## E4 — unio-node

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

### US-027 — Endurecimento do nó

Épico E4 · Sprint 08 · Marco v0.2 · Depende de: US-025

Critérios de aceite:

- [ ] Limites de tamanho e taxa por token
- [ ] Testes de abuso: envelope gigante, flood


## E5 — Adapter de e-mail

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

### US-032 — Adapter de e-mail: entrada

Épico E5 · Sprint 10 · Marco v0.3 · Depende de: US-031

Critérios de aceite:

- [ ] Resposta por e-mail vira payload marcado como não-E2EE na thread
- [ ] Interface mostra o rebaixamento a todos os membros


## E6 — Bindings

### US-033 — Bindings `uniffi` (Android/iOS)

Épico E6 · Sprint 11 · Marco v0.3 · Depende de: US-016

Critérios de aceite:

- [ ] Core exposto: identidade, grupo, selar/abrir, cadeia
- [ ] Teste Kotlin e Swift de ida e volta

### US-034 — Bindings `wasm` (web)

Épico E6 · Sprint 12 · Marco v0.3 · Depende de: US-016

Critérios de aceite:

- [ ] Pacote npm com selar/abrir
- [ ] Teste em navegador headless


## E7 — Transparência de chaves

### US-035 — Log de transparência de manifests

Épico E7 · Sprint 13 · Marco v0.3 · Depende de: US-008

Critérios de aceite:

- [ ] ADR do desenho (log Merkle append-only, provas de inclusão e consistência)
- [ ] Cliente rejeita manifest sem prova de inclusão (teste)
- [ ] Detecção de visão dividida entre dois clientes (teste)


## E8 — Conformidade e auditoria

### US-015 — Vetores de teste v0.1

Épico E8 · Sprint 04 · Marco v0.1 · Depende de: US-008

Critérios de aceite:

- [ ] `spec/test-vectors/v0.1/` com CBOR canônico, assinaturas, cadeia e Merkle
- [ ] Teste no core que lê os vetores

### US-036 — Suíte de conformidade v0

Épico E8 · Sprint 13 · Marco v0.3 · Depende de: US-015

Critérios de aceite:

- [ ] Executável que roda os vetores contra uma implementação externa via CLI
- [ ] Core de referência passa 100%

### US-060 — Congelamento do formato de fio

Épico E8 · Sprint 21 · Marco v1.0 · Depende de: US-054

Critérios de aceite:

- [ ] Suites MLS PQ finais da IETF adotadas (substituem 0x004D se houver codepoint final)
- [ ] Assinatura composta alinhada ao LAMPS (novo perfil)
- [ ] Schemas v1

### US-061 — Suíte de conformidade completa

Épico E8 · Sprint 22 · Marco v1.0 · Depende de: US-060

Critérios de aceite:

- [ ] Cobre todas as regras MUST das RFCs 0001–0006
- [ ] Uma implementação independente passa

### US-062 — Preparação para auditoria externa

Épico E8 · Sprint 22 · Marco v1.0 · Depende de: US-060

Critérios de aceite:

- [ ] Modelo de ameaças atualizado, documentação de escopo, fuzzing do parser CBOR e do open
- [ ] Contrato com auditor (decisão pendente)

### US-063 — Auditoria e correções

Épico E8 · Sprint 23 · Marco v1.0 · Depende de: US-062

Critérios de aceite:

- [ ] Achados críticos e altos corrigidos e retestados
- [ ] Relatório publicado


## E9 — Chamadas

### US-040 — Objeto `call.signal` no grupo MLS

Épico E9 · Sprint 14 · Marco v0.4 · Depende de: US-037

Critérios de aceite:

- [ ] offer/answer/ICE/hang-up como objetos tipados com `text_fallback`
- [ ] Relay não vê SDP (teste do cabeçalho)

### US-041 — Chamada 1:1 WebRTC

Épico E9 · Sprint 15 · Marco v0.4 · Depende de: US-040

Critérios de aceite:

- [ ] Dois navegadores conectam usando a sinalização UNIO
- [ ] Teste automatizado headless

### US-042 — SFU com SFrame (RFC 9605)

Épico E9 · Sprint 16 · Marco v0.4 · Depende de: US-041

Critérios de aceite:

- [ ] Chaves de mídia derivadas do segredo de epoch MLS
- [ ] SFU de teste só registra quadros cifrados

### US-043 — RFC 0004 completa e release v0.4.0

Épico E9 · Sprint 16 · Marco v0.4 · Depende de: US-042

Critérios de aceite:

- [ ] RFC sai de esboço
- [ ] Tag `v0.4.0`


## E10 — Objetos de negócio

### US-051 — `payment.request` (só intenção)

Épico E10 · Sprint 18 · Marco v0.5 · Depende de: US-037

Critérios de aceite:

- [ ] Schema com valor em string, moeda e trilhos; UNIO nunca move dinheiro
- [ ] Fallback de texto com link do provedor regulado

### US-052 — `gov.alert` e `gov.notice` públicos

Épico E10 · Sprint 19 · Marco v0.5 · Depende de: US-037

Critérios de aceite:

- [ ] Envelopes `public` sob perfil estrito, assinados e encadeados
- [ ] Verificação offline (teste)
- [ ] Formato de lista de confiança de autoridades (RFC 0006)
- [ ] `confidentiality` coberta pela assinatura (ou domínio de assinatura próprio para payloads públicos), para que um payload privado assinado não possa ser republicado como público


## E11 — Cliente hub

### US-050 — Hub: caixa de entrada unificada (web)

Épico E11 · Sprint 17 · Marco v0.5 · Depende de: US-034

Critérios de aceite:

- [ ] Lista threads, abre e envia mensagens usando os bindings wasm
- [ ] Indicador visível de conversa não-E2EE

### US-053 — Hub: objetos ricos

Épico E11 · Sprint 20 · Marco v0.5 · Depende de: US-050, US-051, US-052

Critérios de aceite:

- [ ] Renderiza `payment.request` e `gov.alert` com fallback
