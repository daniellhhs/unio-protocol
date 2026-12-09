<!-- SPDX-License-Identifier: Apache-2.0 -->

# Sprint 02 — Grupo vivo e identidade assinada

| Campo | Valor |
|---|---|
| Janela | 2026-12-23 → 2027-01-05 |
| Marco | v0.1 |
| Status | Planejada |

## Objetivo

Grupo vivo e identidade assinada.

## Entregável demonstrável

Teste mostra membro removido sem acesso; manifest assinado e rollback rejeitado; ML-DSA hedged.

## Histórias

### US-006 — Commits de grupo: adicionar/remover membro e Update periódico

Épico E1 · Sprint 02 · Marco v0.1 · Depende de: US-003

Critérios de aceite:

- [ ] Membro existente processa Commit de adição e de remoção e avança de epoch (teste)
- [ ] Removido não abre mensagens do epoch seguinte (teste)
- [ ] Política de Update: 7 dias ou 1.000 mensagens (RFC 0003 §5.3), com teste do gatilho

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

## Definition of Done

Vale a [Definition of Done](../DEFINITION-OF-DONE.md) do projeto, sem exceções.
