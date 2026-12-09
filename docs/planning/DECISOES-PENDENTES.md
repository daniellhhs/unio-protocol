<!-- SPDX-License-Identifier: Apache-2.0 -->
# Decisões pendentes (dependem do Daniel)

Nenhuma destas foi tomada pelo kickoff. Enquanto estiverem abertas, o trabalho técnico segue sem depender delas.

| # | Decisão | Por que importa | Prazo sugerido | Efeito enquanto aberta |
|---|---|---|---|---|
| D1 | **Nome/marca “UNIO”** (busca de marca, registro) | Conflito de marca obriga renomear protocolo, crates e prefixos `UNIO/v0.1/…` | Antes da v0.3 (bindings publicados em lojas/npm) | Código segue com “UNIO”; renomear antes da v1.0 é barato |
| D2 | **Domínio para `did:web`** do projeto e dos exemplos | Define DIDs de referência, `/.well-known/unio.json` e o nó de demonstração | Antes da Sprint 07 (federação) | Exemplos usam `did:web:*.example` |
| D3 | **Repositório pessoal ou organização no GitHub** | Governança, permissões, nome dos pacotes e transferência de issues/milestones | Antes da v0.2 | Repositório fica em `daniellhhs/unio-protocol` |
| D4 | **Política de governança do projeto open source** (quem aprova RFCs, código de conduta, CLA/DCO, mantenedores) | Contribuições externas e confiança de instituições | Antes de divulgar publicamente | CONTRIBUTING atual vale; só o Daniel faz merge |
| D5 | **Formato do segredo de backup** (frase de recuperação vs. chave de hardware vs. ambos) | Define UX e a ADR de KDF da US-011 (RFC 0005, questão aberta) | Início da Sprint 03 | US-011 implementa a derivação a partir de bytes; formato de entrada fica plugável |
| D6 | **Orçamento e escolha do auditor externo** | A v1.0 depende da auditoria | Até a v0.5 | US-062/063 ficam sem data firme |
| D7 | **Adotar `openmls` 0.10 em RC antes do estável?** para ter a suite exata do perfil (0x0011) | Troca estabilidade da dependência por conformidade exata ao perfil | Revisar na Sprint 02 | ADR 0001 vale: estável 0.8.3 + suite 0x004D |
