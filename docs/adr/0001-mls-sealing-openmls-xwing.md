<!-- SPDX-License-Identifier: Apache-2.0 -->
# ADR 0001 — Selagem MLS com `openmls` 0.8 + libcrux e suite X-Wing interina

| Campo | Valor |
|---|---|
| Status | Aceita |
| Data | 2026-12-09 |
| Relacionadas | RFC 0003 §§2, 3, 5; US-001, US-002, US-003 |

## Contexto

A RFC 0003 pede MLS (RFC 9420) com KEM híbrido pós-quântico. Investigação feita no kickoff (código-fonte dos crates no registry):

| Versão | Suites PQ disponíveis | Situação |
|---|---|---|
| `openmls` **0.8.3** (estável) + `openmls_libcrux_crypto` 0.3.1 | `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519` = **0x004D** (KEM X-Wing draft-06) | Estável; testado no Windows (probe Alice→Bob OK) |
| `openmls` 0.10.0-rc.2, feature `draft-ietf-mls-pq-ciphersuites` | 0x0011 `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`, 0x0017 `MLS_192_MLKEM1024_AES256GCM_SHA384_P384`, 0x0906 `MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87` e outras | Release candidate; MSRV 1.94 |

0x0011 é exatamente o que `UNIO-PQ-HYBRID-1` pede (MLKEM768-X25519 = X-Wing, AES-256-GCM, SHA-384), mas só existe em RC. Nenhuma versão estável tem suite para `UNIO-PQ-STRICT-1`.

## Decisão

1. **Interface `PayloadSealer`** em `unio-core` (`core/src/seal.rs`): `seal`, `open(epoch, ciphertext) → Opened { plaintext, sender_identity }`, `epoch`. O resto do core (envelope, cadeia, downgrade) não conhece MLS.
2. **Implementação `MlsMember`** (`core/src/mls.rs`) sobre `openmls` **0.8.3** estável com o provider **libcrux**.
3. **Mapeamento de perfil → suite MLS:**

   | Perfil UNIO | Suite usada agora | Suite alvo |
   |---|---|---|
   | `UNIO-PQ-HYBRID-1` | 0x004D (interina) | 0x0011 |
   | `UNIO-CHACHA-HYBRID-1` | 0x004D | 0x004D ou sucessora ChaCha na RFC final |
   | `UNIO-PQ-STRICT-1` | **nenhuma**: `SealError::SuitePending` | 0x0017 ou 0x0906 |

4. **O KEM é PQ híbrido hoje** (X-Wing) em todos os perfis híbridos, que é a proteção contra *harvest now, decrypt later*. A diferença interina está só dentro do MLS: AEAD ChaCha20-Poly1305 e KDF SHA-256 em vez de AES-256-GCM e HKDF-SHA-384 para `UNIO-PQ-HYBRID-1`. Hash da cadeia, Merkle e assinatura de identidade UNIO continuam exatamente como no perfil.
5. Quando `openmls` 0.10 sair estável, a troca é só o mapeamento acima, mais testes; o formato do envelope não muda (o `crypto_profile` continua o mesmo; o MLS negocia a suite no grupo).

## Alternativas descartadas

- **Usar 0.10.0-rc.2 já.** Conformidade exata, mas dependência central em RC e MSRV mais alto. Fica como decisão D7 para revisar na Sprint 02.
- **Suite clássica (0x0001/0x0003) atrás da interface, PQ “pendente”.** Desnecessário: a suite X-Wing estável existe e já dá o KEM pós-quântico.
- **Implementar HPKE/X-Wing próprio.** Proibido pela RFC 0003 §2 (não inventar criptografia).

## Consequências

- `openmls` (MIT) e libcrux (Apache-2.0/MIT) entram como dependências do core; ambas compatíveis com Apache-2.0.
- O demo e os testes deixam explícita a suite usada (`ciphersuite_for`).
- RFC 0003 §2/§12 registram a suite interina.
