<!-- SPDX-License-Identifier: Apache-2.0 -->
# ADR 0002 — Credencial MLS vincula o remetente do payload interno

| Campo | Valor |
|---|---|
| Status | Aceita |
| Data | 2026-12-09 |
| Relacionadas | RFC 0003 §§4, 7; US-003 |

## Contexto

Payloads `deniable` não têm assinatura de identidade: só o MLS prova quem enviou. Mas `sender_did` e `device_id` estão **dentro** do payload, escritos pelo próprio remetente. Sem um vínculo, um membro do grupo poderia selar um payload dizendo ser outro membro, e o receptor o aceitaria e encadearia no stream errado.

## Decisão

- Cada dispositivo entra no grupo MLS com uma `BasicCredential` cuja identidade é a string `"{sender_did}#{device_id}"`.
- `open_envelope` compara a identidade da credencial do remetente MLS (devolvida por `PayloadSealer::open`) com `sender_did#device_id` do payload aberto e rejeita com `SealError::SenderMismatch` se diferirem. Vale para `deniable` e para `identity_signature`.
- A verificação acontece antes da autenticação de identidade e antes do `ChainTracker`, para que um payload forjado nunca avance a cadeia.

## Consequências

- Vincular a chave de assinatura MLS à chave de identidade UNIO do dispositivo (via manifest) fica para a US-009/US-035; até lá, o vínculo é por credencial do grupo, que é o que o MLS autentica.
- Teste dedicado: Bob sela um payload que diz ser de Alice → rejeitado.
