<!-- SPDX-License-Identifier: Apache-2.0 -->
# Kickoff — UNIO Protocol (`unio://`)

| Campo | Valor |
|---|---|
| Data | 2026-12-09 |
| Equipe | 1 desenvolvedor/arquiteto (Daniel) + agentes de IA, método SDD (Spec-Driven Development) |
| Cadência | Sprints de 2 semanas ([ROADMAP](ROADMAP.md), [BACKLOG](BACKLOG.md), [sprints/](sprints/)) |
| Fonte de verdade | `README.md` e RFCs 0001–0006 em `spec/rfcs/` |

## 1. Visão

Um protocolo aberto e neutro (Apache 2.0) para trocar objetos tipados, assinados e cifrados de ponta a ponta entre pessoas, empresas e instituições, resistente a computadores quânticos desde o primeiro dia, com histórico verificável e dados portáveis. A identidade não depende de país, operadora, número de telefone ou fornecedor. Nada sai da criptografia de ponta a ponta sem que o usuário saiba.

## 2. Ponto de partida (v0.1 parcial, já na `main`)

- CBOR determinístico (RFC 8949 §4.2) para todo hash e assinatura.
- Os 3 perfis criptográficos (`UNIO-PQ-HYBRID-1`, `UNIO-CHACHA-HYBRID-1`, `UNIO-PQ-STRICT-1`).
- Assinatura composta Ed25519 + ML-DSA-65 e ML-DSA-87 no perfil estrito.
- Envelope em duas partes (cabeçalho externo mínimo + payload interno).
- Cadeia por `(sender_did, device_id, thread_id)` com checkpoints, detecção de fork e ordenação Lamport.
- Downgrade consentido e negabilidade.
- Árvore Merkle de blocos.
- JSON Schemas com exemplos válidos e inválidos; CI (fmt, clippy, testes, schemas).
- 34 testes passando.

## 3. Objetivos por marco

| Marco | Objetivo | Critério de sucesso mensurável |
|---|---|---|
| v0.1 | Núcleo selado: MLS + identidade assinada + backup | `demo_conversa` e `demo_backup` rodam na CI com código 0; 100% das regras MUST da RFC 0003 §§4–11 com teste; RFC 0005 em rascunho completo |
| v0.2 | `unio-node` federado | Teste de integração com 2 nós entrega envelope com recibo em < 1 s localmente; 0 envelopes adulterados aceitos nos testes de abuso |
| v0.3 | E-mail, transparência, bindings | Nenhum caminho de código envia plaintext ao adapter sem `downgrade_notice` (teste); bindings Kotlin/Swift/wasm passam o mesmo teste de ida e volta; suíte de conformidade v0 publicada |
| v0.4 | Chamadas | Chamada em grupo via SFU em que o SFU só vê quadros cifrados (teste automatizado) |
| v0.5 | Hub e objetos de negócio | Hub mostra conversa, `payment.request` e `gov.alert` verificável offline |
| v1.0 | Conformidade e auditoria | Auditoria externa concluída, achados críticos/altos = 0 abertos; uma implementação independente passa na suíte |

## 4. Fora de escopo (até a v1.0)

- Mover dinheiro: `payment.request` carrega só a intenção; liquidação fica com provedor regulado.
- Proteção contra análise de tráfego de adversário passivo global (tempo, volume).
- Proteção de endpoints comprometidos.
- Método `did:unio` (reservado; `did:web` primeiro).
- Ponte de chamadas com a rede telefônica.
- Raiz de confiança própria para autoridades (`gov.*` usa listas publicadas por cada jurisdição).
- Criptografia nova: só composição de padrões publicados (RFC 0003 §2).

## 5. Premissas

1. Capacidade de ~1 história média por 2–3 dias úteis com agentes de IA; cada sprint compromete 3–5 histórias.
2. `openmls` estável mantém a suite X-Wing `0x004D` até a IETF publicar codepoints finais (ADR 0001).
3. A CI pública do GitHub (ubuntu) é a referência; Windows é ambiente de desenvolvimento (ADR 0003).
4. Bibliotecas RustCrypto, dalek, libcrux e openmls continuam mantidas.
5. A auditoria externa (v1.0) depende de orçamento ainda não definido (decisão pendente).

## 6. Riscos e mitigação

| # | Risco | Prob. | Impacto | Mitigação |
|---|---|---|---|---|
| R1 | Suite MLS PQ ainda em draft; codepoint muda | Alta | Médio | `PayloadSealer` isola o MLS; troca de suite = novo mapeamento de perfil (ADR 0001); suite congelada só na v1.0 |
| R2 | Suite interina (0x004D) não casa 1:1 com o perfil (AEAD ChaCha20 e KDF SHA-256 dentro do MLS) | Certa | Médio | Documentado na ADR 0001 e no `demo`; migrar para 0x0011/0x0017 assim que `openmls` 0.10 sair estável; nenhuma alegação de conformidade total até lá |
| R3 | Perfil estrito sem suite MLS estável | Alta | Médio | `SuitePending` explícito; envelopes `public` (gov) não precisam de MLS |
| R4 | Uma pessoa só: gargalo e fator ônibus | Alta | Alto | SDD com RFC antes do código, ADRs, DoD rígida, histórias pequenas; decisões de governança (DECISOES-PENDENTES) |
| R5 | Erro criptográfico sutil | Média | Crítico | Só composição de padrões; testes por regra; vetores de teste; fuzzing; auditoria externa antes de “use com dados reais” |
| R6 | Escopo amplo (chamadas, pagamentos, gov) dilui o núcleo | Alta | Alto | Ordem por dependência; v0.4+ só começa com v0.3 entregue |
| R7 | Ambiente Windows sem MSVC | Média | Baixo | Toolchain GNU + WinLibs documentada (ADR 0003); CI Linux é a referência |
| R8 | Feriados de fim de ano na Sprint 01–02 | Certa | Baixo | Sprint 01 com escopo mínimo (demo); folga absorvida na Sprint 02 |
| R9 | Marca/domínio “UNIO” indisponível ou em conflito | Média | Médio | Decisão pendente registrada; o código usa só o prefixo técnico `UNIO/v0.1/…` e é fácil de renomear antes da v1.0 |

## 7. Critérios de sucesso do projeto

- Cada marco fecha com a demonstração descrita no [ROADMAP](ROADMAP.md) rodando de forma reproduzível.
- Toda mudança de comportamento tem RFC atualizada e teste que falha sem a mudança ([DoD](DEFINITION-OF-DONE.md)).
- Zero regressões na CI da `main`.
- v1.0: auditoria externa publicada e formato de fio congelado.

## 8. Ritos

- **Planejamento** no 1º dia do sprint: escolher histórias do [BACKLOG](BACKLOG.md) respeitando dependências.
- **Fatias** pequenas: implementar → `revisor` read-only → gates → `bs-brain map .`.
- **Revisão** no último dia: rodar a demo do sprint e atualizar `sprints/sprint-NN.md`.
- **Retro** com `bs-retro-learn`: aprendizados viram script, hook, ADR ou uma linha de skill.

## 9. Decisões

- Técnicas: ADRs em [`docs/adr/`](../adr/).
- De negócio, que dependem do Daniel: [DECISOES-PENDENTES](DECISOES-PENDENTES.md).
