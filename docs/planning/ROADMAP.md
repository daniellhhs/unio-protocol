<!-- SPDX-License-Identifier: Apache-2.0 -->

# Roadmap — v0.1 → v1.0

Sprints de 2 semanas a partir de 2026-12-09. Capacidade: 1 desenvolvedor/arquiteto + agentes de IA (SDD). Datas são previsão; o marco só fecha quando a demonstração roda.

| Marco | Sprints | Janela | Entrega |
|---|---|---|---|
| **v0.1** Núcleo selado | 01–04 | 2026-12-09 → 2027-02-02 | MLS selando o payload de ponta a ponta, assinatura hedged, manifest assinado e backup soberano. |
| **v0.2** unio-node | 05–08 | 2027-02-03 → 2027-03-30 | Mailboxes por `routing_token`, entrega, recibos e federação HTTP/3 entre dois nós. |
| **v0.3** Adapter de e-mail, transparência e bindings | 09–13 | 2027-03-31 → 2027-06-08 | Adapter de e-mail com downgrade consentido, log de transparência de manifests, bindings `uniffi` e `wasm`, primeira versão da suíte de conformidade. |
| **v0.4** Chamadas | 14–16 | 2027-06-09 → 2027-07-20 | `call.signal` dentro do grupo MLS, WebRTC 1:1 e SFU com SFrame (RFC 0004). |
| **v0.5** Hub e objetos de negócio | 17–20 | 2027-07-21 → 2027-09-14 | Cliente `hub`, `payment.request` (intenção) e `gov.*` (RFC 0006). |
| **v1.0** Conformidade e auditoria | 21–24 | 2027-09-15 → 2027-11-09 | Formato de fio congelado, suíte de conformidade completa e auditoria criptográfica externa concluída. |

## v0.1 — Núcleo selado

**Entrega:** MLS selando o payload de ponta a ponta, assinatura hedged, manifest assinado e backup soberano.

**Como se demonstra:** `cargo run -p unio-core --example demo_conversa` e `--example demo_backup` rodam na CI; RFC 0005 sai de esboço para rascunho completo.

Histórias:

- US-001 Interface `PayloadSealer` e erro `SealError` (Sprint 01)
- US-002 `MlsMember` sobre `openmls` com a suite X-Wing (Sprint 01)
- US-003 Selar e abrir envelope completo (Sprint 01)
- US-004 Exemplo `demo_conversa` ponta a ponta (Sprint 01)
- US-005 Toolchain Windows documentada (Sprint 01)
- US-006 Commits de grupo: adicionar/remover membro e Update periódico (Sprint 02)
- US-007 ML-DSA hedged (FIPS 204) (Sprint 02)
- US-008 Assinar e verificar o manifest (Sprint 02)
- US-009 Revogação de dispositivo (Sprint 02)
- US-010 Formato do bundle de backup (Sprint 03)
- US-011 Cifragem do bundle com segredo do usuário (Sprint 03)
- US-012 Export do bundle (Sprint 03)
- US-013 Restore com verificação Merkle e replay da cadeia (Sprint 04)
- US-014 Exemplo `demo_backup` e RFC 0005 completa (Sprint 04)
- US-015 Vetores de teste v0.1 (Sprint 04)
- US-016 Release v0.1.0 (Sprint 04)

## v0.2 — unio-node

**Entrega:** Mailboxes por `routing_token`, entrega, recibos e federação HTTP/3 entre dois nós.

**Como se demonstra:** Teste de integração sobe dois `unio-node` locais e entrega um envelope selado de Alice (nó A) para Bob (nó B) com recibo.

Histórias:

- US-020 Esqueleto do `unio-node` (axum) (Sprint 05)
- US-021 Mailbox: busca e confirmação (Sprint 05)
- US-022 Emissão e rotação de `routing_token` (Sprint 06)
- US-023 Persistência e retenção (Sprint 06)
- US-024 Recibos de entrega (Sprint 06)
- US-025 Federação nó a nó por HTTP/3 (quinn) (Sprint 07)
- US-026 Fila de reentrega e backoff (Sprint 07)
- US-027 Endurecimento do nó (Sprint 08)
- US-028 Release v0.2.0 (Sprint 08)

## v0.3 — Adapter de e-mail, transparência e bindings

**Entrega:** Adapter de e-mail com downgrade consentido, log de transparência de manifests, bindings `uniffi` e `wasm`, primeira versão da suíte de conformidade.

**Como se demonstra:** Mensagem sai do nó para uma caixa de e-mail de teste só com `downgrade_notice`; app de exemplo Android/iOS e página web abrem uma conversa usando o mesmo core.

Histórias:

- US-030 SDK de adapters (Sprint 09)
- US-031 Adapter de e-mail: saída (SMTP) (Sprint 09)
- US-032 Adapter de e-mail: entrada (Sprint 10)
- US-033 Bindings `uniffi` (Android/iOS) (Sprint 11)
- US-034 Bindings `wasm` (web) (Sprint 12)
- US-035 Log de transparência de manifests (Sprint 13)
- US-036 Suíte de conformidade v0 (Sprint 13)
- US-037 Release v0.3.0 (Sprint 13)

## v0.4 — Chamadas

**Entrega:** `call.signal` dentro do grupo MLS, WebRTC 1:1 e SFU com SFrame (RFC 0004).

**Como se demonstra:** Chamada de vídeo entre dois navegadores via SFU de teste; o SFU registra só quadros cifrados.

Histórias:

- US-040 Objeto `call.signal` no grupo MLS (Sprint 14)
- US-041 Chamada 1:1 WebRTC (Sprint 15)
- US-042 SFU com SFrame (RFC 9605) (Sprint 16)
- US-043 RFC 0004 completa e release v0.4.0 (Sprint 16)

## v0.5 — Hub e objetos de negócio

**Entrega:** Cliente `hub`, `payment.request` (intenção) e `gov.*` (RFC 0006).

**Como se demonstra:** Hub web mostra uma conversa, um pedido de pagamento com fallback de texto e um alerta público verificável offline.

Histórias:

- US-050 Hub: caixa de entrada unificada (web) (Sprint 17)
- US-051 `payment.request` (só intenção) (Sprint 18)
- US-052 `gov.alert` e `gov.notice` públicos (Sprint 19)
- US-053 Hub: objetos ricos (Sprint 20)
- US-054 Release v0.5.0 (Sprint 20)

## v1.0 — Conformidade e auditoria

**Entrega:** Formato de fio congelado, suíte de conformidade completa e auditoria criptográfica externa concluída.

**Como se demonstra:** Relatório de auditoria publicado com achados críticos/altos resolvidos; implementação de terceiros passa na suíte de conformidade.

Histórias:

- US-060 Congelamento do formato de fio (Sprint 21)
- US-061 Suíte de conformidade completa (Sprint 22)
- US-062 Preparação para auditoria externa (Sprint 22)
- US-063 Auditoria e correções (Sprint 23)
- US-064 Release v1.0.0 (Sprint 24)
