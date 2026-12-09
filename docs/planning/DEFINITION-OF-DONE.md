<!-- SPDX-License-Identifier: Apache-2.0 -->
# Definition of Done

Uma história só está pronta quando **todos** os itens abaixo valem. Não há exceção por pressa.

## Código

- [ ] `cargo fmt --all --check` limpo.
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` limpo.
- [ ] `cargo test --workspace --locked` verde.
- [ ] Cada regra nova tem um teste, e esse teste **falha sem a mudança** (verificado revertendo a mudança ou descrito no PR).
- [ ] Erros com `thiserror`; sem `unwrap`/`expect` fora de testes e exemplos, salvo invariante comentada.
- [ ] Nomes do domínio em inglês; funções pequenas.
- [ ] Todo arquivo novo começa com `SPDX-License-Identifier: Apache-2.0`.
- [ ] Nenhuma criptografia nova: só composição de padrões publicados (RFC 0003 §2).

## Especificação

- [ ] Se o comportamento observável mudou, a RFC correspondente foi atualizada no mesmo PR.
- [ ] Se um schema mudou: exemplo válido em `spec/examples/v0.1/` e, para cada regra nova, um inválido em `invalid/`; `python3 spec/scripts/validate_examples.py` passa.
- [ ] Decisão técnica nova registrada como ADR em `docs/adr/`.

## Entrega

- [ ] PR pequeno, commits descritivos em inglês, CI verde.
- [ ] Revisão read-only (`revisor` / `bs-revisao-codigo`) sem achado crítico ou alto aberto.
- [ ] Demo do sprint atualizada quando a história faz parte dela.
- [ ] `sprints/sprint-NN.md` atualizado com o que foi entregue.
